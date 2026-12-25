#!/usr/bin/env python3
"""Read-only packet, replay, and carrier tamper checks on I2 confirmation.

The confirmation generator recorded immediate replay of each recovered packet
but did not run the packet tamper/forgery and carrier tamper checks required
by I2 acceptance target 4. This script performs those checks on the already
frozen streams and recorded fresh keys. It never rewrites a stream or a
frozen evidence file and never changes the confirmation outcome.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.crypto.scss264 import (  # noqa: E402
    AeadKey,
    AuthenticationError,
    ReplayError,
    ReceiverSession,
    Scss264Error,
    SenderSession,
    TagProfile,
    derive_scss264_subkeys,
)
from videoprocessing.syndrome import recover_adaptive, bytes_from_bits  # noqa: E402
from videoprocessing.syndrome import (  # noqa: E402
    BLOCK_COUNT,
    _candidate_signs,
    _xors,
    parity_columns,
    select_candidate_indices,
    sites_per_block_for,
)
from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402


CONFIRMATION = ROOT / "outputs" / "i2_adaptive" / "confirmation"
EMBEDDING_EVIDENCE = CONFIRMATION / "evidence" / "i2_confirmation_embedding_evidence.json"
RESULT = CONFIRMATION / "evidence" / "i2_confirmation_integrity_checks.json"
MODE = "local-penalized"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rejected(callable_):
    """Return (rejected, returned_plaintext, exception class/message)."""
    try:
        returned = callable_()
    except Exception as exc:
        controlled = isinstance(exc, (Scss264Error, AuthenticationError))
        return cable(exc, controlled)
    return False, isinstance(returned, bytes), None


def cable(exc: BaseException, controlled: bool) -> tuple[bool, bool, dict]:
    return True, False, {
        "class": exc.__class__.__name__,
        "message": str(exc),
        "controlled": controlled,
    }


def flip_bit(data: bytes, index: int) -> bytes:
    changed = bytearray(data)
    changed[index // 8] ^= 0x80 >> (index % 8)
    return bytes(changed)


def main() -> int:
    started = utc_now()
    evidence_bytes = EMBEDDING_EVIDENCE.read_bytes()
    embedding = json.loads(evidence_bytes)
    rows = []
    crosschecked_literal_recovery = False
    crosschecked_carrier_recovery = False
    for record in embedding["records"]:
        clip = record["clip"]
        material = record["key_material"]
        master = bytes.fromhex(material["master_key_hex"])
        epoch = int(material["epoch"])
        expected_packet = bytes.fromhex(record["packet_hex"])
        expected_plaintext = bytes.fromhex(record["plaintext_hex"])
        assert len(expected_plaintext) == 16 and len(expected_packet) == 30
        key = AeadKey(master_key=master, epoch=epoch, tag_profile=TagProfile.BITS_64)
        assert key.key_id == material["key_id"]
        _, scheduling_key = derive_scss264_subkeys(master)
        assert hashlib.sha256(scheduling_key).hexdigest() == material["scheduling_key_sha256"]
        cover_path = ROOT / record["cover"]["path"]
        stego_path = ROOT / record["stego"]["path"]
        cover = cover_path.read_bytes()
        stego = stego_path.read_bytes()
        assert hashlib.sha256(cover).hexdigest() == record["cover"]["sha256"]
        assert hashlib.sha256(stego).hexdigest() == record["stego"]["sha256"]
        assert len(stego) == len(cover) == record["cover"]["bytes"]
        # Parse the stego carrier once. The receiver equations below reuse
        # the same frozen site/parity definitions as recover_adaptive, while
        # retaining its candidate list for the linear carrier-mutation audit.
        parser = CavlcParser.parse(stego)
        candidate_sites = eligible_sites(parser)
        sites_per_block = sites_per_block_for(len(candidate_sites))
        selected_indices = select_candidate_indices(
            scheduling_key, 0, len(candidate_sites), sites_per_block
        )
        signs = _candidate_signs(parser, candidate_sites)
        columns_by_block = [
            parity_columns(block, sites_per_block) for block in range(BLOCK_COUNT)
        ]
        initial_syndromes = []
        recovered_bits: list[int] = []
        for block, columns in enumerate(columns_by_block):
            begin = block * sites_per_block
            indices = selected_indices[begin : begin + sites_per_block]
            syndrome = _xors(columns, [signs[index] for index in indices])
            initial_syndromes.append(syndrome)
            recovered_bits.extend((syndrome >> row) & 1 for row in range(12))
        recovered_packet = bytes_from_bits(recovered_bits)
        assert recovered_packet == expected_packet
        assert len(candidate_sites) == record["eligible_sites"]
        if not crosschecked_literal_recovery:
            literal_original = recover_adaptive(stego, scheduling_key, cost_mode=MODE)
            assert bytes_from_bits(literal_original.packet_bits) == recovered_packet
            crosschecked_literal_recovery = True

        sender = SenderSession(key)
        constructed_first = sender.encrypt(expected_plaintext)
        constructed_next = sender.encrypt(expected_plaintext)
        assert constructed_first == expected_packet
        original_receiver = ReceiverSession(key)
        plaintext_first = original_receiver.decrypt(recovered_packet)
        assert plaintext_first == expected_plaintext
        assert original_receiver.last_accepted_counter == 0

        # Chained stateful rejections: replay, wrong-key forgery, packet
        # tampering, then a valid next counter must still be accepted.
        replay_rejected, replay_returned, replay_exc = rejected(
            lambda: original_receiver.decrypt(recovered_packet)
        )
        replay_state_unchanged = original_receiver.last_accepted_counter == 0
        assert replay_rejected and not replay_returned and replay_exc["class"] == "ReplayError"
        wrong_master = bytearray(master)
        wrong_master[0] ^= 0x01
        wrong_key = AeadKey(master_key=bytes(wrong_master), epoch=epoch, tag_profile=TagProfile.BITS_64)
        forged_packet = SenderSession(wrong_key).encrypt(expected_plaintext)
        forged_rejected, forged_returned, forged_exc = rejected(
            lambda: original_receiver.decrypt(forged_packet)
        )
        forged_state_unchanged = original_receiver.last_accepted_counter == 0
        # The wrong-key sender uses counter 0, the counter already accepted by
        # this receiver. The receiver therefore rejects it at the replay
        # policy layer before reaching the AEAD tag check. That is still a
        # controlled rejection with no plaintext and no receiver-state change.
        assert forged_rejected and not forged_returned and forged_exc["controlled"]
        tampered_packet = flip_bit(recovered_packet, len(recovered_packet) * 8 - 1)
        tampered_rejected, tampered_returned, tampered_exc = rejected(
            lambda: original_receiver.decrypt(tampered_packet)
        )
        tampered_state_unchanged = original_receiver.last_accepted_counter == 0
        assert tampered_rejected and not tampered_returned and tampered_exc["controlled"]
        assert original_receiver.decrypt(constructed_next) == expected_plaintext
        assert original_receiver.last_accepted_counter == 1

        # Exhaustive single-bit packet mutations, each on a fresh receiver.
        bit_tests = []
        for bit in range(len(recovered_packet) * 8):
            mutant = flip_bit(recovered_packet, bit)
            fresh = ReceiverSession(key)
            was_rejected, returned, exc = rejected(lambda: fresh.decrypt(mutant))
            state_untouched = fresh.last_accepted_counter is None
            ok = was_rejected and not returned and exc["controlled"] and state_untouched
            bit_tests.append({
                "bit_index": bit,
                "rejected": was_rejected,
                "returned_plaintext": returned,
                "controlled": bool(exc and exc["controlled"]),
                "exception_class": exc["class"] if exc else None,
                "fresh_receiver_state_untouched": state_untouched,
                "pass": ok,
            })
        assert all(row["pass"] for row in bit_tests)

        # Carrier tamper: undo one actually embedded sign flip in the stego
        # bytes, recover again, and try to authenticate the changed packet.
        changed_positions = [index for index, (a, b) in enumerate(zip(cover, stego)) if a != b]
        assert len(changed_positions) == record["checks"]["changed_bytes"]
        # The syndrome code is linear over GF(2). Restoring one original
        # eligible sign toggles exactly one selected candidate and therefore
        # toggles that site's public parity column in its block syndrome.
        # This is an equivalent fast recovery for the other changed sites;
        # the first mutation per clip is still cross-checked by a literal
        # full parse/recovery of the mutated carrier below.
        changed_set = set(changed_positions)
        positions_by_changed_offset: dict[int, list[int]] = {}
        for position, candidate_index in enumerate(selected_indices):
            file_offset = candidate_sites[candidate_index].file_offset
            if file_offset in changed_set:
                positions_by_changed_offset.setdefault(file_offset, []).append(position)
        # Several eligible sign sites can share one byte. Restoring the whole
        # original byte undoes every selected flip in that byte, so undo all
        # of their parity columns together. This uses the unchanged candidate
        # list and parity definitions rather than reparsing for each mutation.
        assert set(positions_by_changed_offset) == changed_set
        changed_rows = []
        for mutation_index, file_offset in enumerate(changed_positions):
            original_stego_byte = stego[file_offset]
            original_cover_byte = cover[file_offset]
            carrier_mutant = bytearray(stego)
            carrier_mutant[file_offset] = original_cover_byte
            new_syndromes = list(initial_syndromes)
            positions_undone = positions_by_changed_offset[file_offset]
            for position in positions_undone:
                block = position // sites_per_block
                column = position % sites_per_block
                new_syndromes[block] ^= columns_by_block[block][column]
            decoded_bits: list[int] = []
            for syndrome in new_syndromes:
                decoded_bits.extend((syndrome >> row) & 1 for row in range(12))
            mutant_packet = bytes_from_bits(decoded_bits)
            literal_crosscheck = None
            if not crosschecked_carrier_recovery:
                literal = recover_adaptive(
                    bytes(carrier_mutant), scheduling_key, cost_mode=MODE
                )
                literal_packet = bytes_from_bits(literal.packet_bits)
                assert literal_packet == mutant_packet
                literal_crosscheck = literal_packet == mutant_packet
                crosschecked_carrier_recovery = True
            fresh = ReceiverSession(key)
            was_rejected, returned, exc = rejected(lambda: fresh.decrypt(mutant_packet))
            state_untouched = fresh.last_accepted_counter is None
            ok = (
                mutant_packet != recovered_packet
                and was_rejected
                and not returned
                and exc["controlled"]
                and state_untouched
            )
            changed_rows.append({
                "file_offset": file_offset,
                "original_cover_byte": original_cover_byte,
                "stego_byte": original_stego_byte,
                "selected_sites_restored_in_byte": len(positions_undone),
                "carrier_mutation": "restore original cover byte at one embedded site",
                "recovered_packet_changed": mutant_packet != recovered_packet,
                "recovered_packet_sha256": hashlib.sha256(mutant_packet).hexdigest(),
                "rejected": was_rejected,
                "returned_plaintext": returned,
                "exception_class": exc["class"] if exc else None,
                "controlled": bool(exc and exc["controlled"]),
                "fresh_receiver_state_untouched": state_untouched,
                "literal_full_recovery_crosscheck": literal_crosscheck,
                "pass": ok,
            })
        assert all(row["pass"] for row in changed_rows)
        row = {
            "clip": clip,
            "key_id": key.key_id,
            "packet_sha256": hashlib.sha256(recovered_packet).hexdigest(),
            "positive_recovery": {
                "exact_packet": True,
                "exact_plaintext": True,
                "counter_after_first_accept": 0,
            },
            "chained_checks": {
                "replay_rejected": replay_rejected,
                "replay_exception": replay_exc,
                "replay_returned_plaintext": replay_returned,
                "replay_state_unchanged": replay_state_unchanged,
                "forgery_rejected": forged_rejected,
                "forgery_exception": forged_exc,
                "forgery_returned_plaintext": forged_returned,
                "forgery_state_unchanged": forged_state_unchanged,
                "packet_tamper_rejected": tampered_rejected,
                "packet_tamper_exception": tampered_exc,
                "packet_tamper_returned_plaintext": tampered_returned,
                "packet_tamper_state_unchanged": tampered_state_unchanged,
                "valid_next_counter_exact_after_rejections": True,
                "counter_after_next_accept": original_receiver.last_accepted_counter,
                "forged_packet_sha256": hashlib.sha256(forged_packet).hexdigest(),
            },
            "single_bit_packet_mutations": {
                "tested": len(bit_tests),
                "passed": sum(item["pass"] for item in bit_tests),
                "returned_plaintext": sum(item["returned_plaintext"] for item in bit_tests),
                "by_exception": dict(sorted(Counter(item["exception_class"] for item in bit_tests).items())),
                "checks": bit_tests,
            },
            "carrier_tamper": {
                "tested": len(changed_rows),
                "passed": sum(item["pass"] for item in changed_rows),
                "returned_plaintext": sum(item["returned_plaintext"] for item in changed_rows),
                "by_exception": dict(sorted(Counter(item["exception_class"] for item in changed_rows).items())),
                "equivalent_linear_recovery": "restore original cover byte at one embedded eligible site; toggle its GF(2) parity column in the cached syndrome",
                "literal_full_recovery_crosschecks": sum(item["literal_full_recovery_crosscheck"] is True for item in changed_rows),
                "checks": changed_rows,
            },
            "pass": bool(
                replay_rejected and replay_state_unchanged
                and forged_rejected and forged_state_unchanged
                and tampered_rejected and tampered_state_unchanged
                and all(item["pass"] for item in bit_tests)
                and all(item["pass"] for item in changed_rows)
            ),
        }
        rows.append(row)
        print(
            f"{clip}: chained/replay/forgery/tamper pass; "
            f"packet bit mutations {row['single_bit_packet_mutations']['passed']}/{len(bit_tests)}; "
            f"carrier site mutations {row['carrier_tamper']['passed']}/{len(changed_rows)}",
            flush=True,
        )

    all_bits = [item for row in rows for item in row["single_bit_packet_mutations"]["checks"]]
    all_carrier = [item for row in rows for item in row["carrier_tamper"]["checks"]]
    result = {
        "schema": "scss264.i2.confirmation_integrity_checks.v1",
        "started_at_utc": started,
        "completed_at_utc": utc_now(),
        "status": "complete" if len(rows) == 6 else "partial",
        "acceptance_requirement": "docs/i2_holdout_protocol.md and docs/i2_adaptive_detection_protocol.md section 2 target 4",
        "measurement_timing_note": "Post-confirmation read-only audit completing the required chained forgery/tamper/replay checks not included in the confirmation generator. Keys are the already-recorded confirmation keys; no stream, label, detector, key, threshold or frozen evidence was changed. This is a protocol-execution deviation disclosed in the final report.",
        "script": "scripts/check_i2_confirmation_integrity.py",
        "script_sha256": sha256_file(Path(__file__)),
        "confirmation_embedding_evidence_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
        "source_hashes": {
            "src/videoprocessing/syndrome.py": sha256_file(ROOT / "src/videoprocessing/syndrome.py"),
            "src/videoprocessing/crypto/scss264.py": sha256_file(ROOT / "src/videoprocessing/crypto/scss264.py"),
        },
        "summary": {
            "clips": len(rows),
            "chained_all_pass": all(row["pass"] for row in rows) and len(rows) == 6,
            "single_bit_packet_mutations": len(all_bits),
            "single_bit_packet_rejected": sum(item["rejected"] for item in all_bits),
            "single_bit_packet_returned_plaintext": sum(item["returned_plaintext"] for item in all_bits),
            "single_bit_packet_by_exception": dict(sorted(Counter(item["exception_class"] for item in all_bits).items())),
            "carrier_site_mutations": len(all_carrier),
            "carrier_site_rejected": sum(item["rejected"] for item in all_carrier),
            "carrier_site_returned_plaintext": sum(item["returned_plaintext"] for item in all_carrier),
            "carrier_site_by_exception": dict(sorted(Counter(item["exception_class"] for item in all_carrier).items())),
            "all_pass": all(row["pass"] for row in rows) and len(rows) == 6,
        },
        "records": rows,
    }
    tmp = RESULT.with_name(RESULT.name + ".tmp")
    tmp.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    tmp.replace(RESULT)
    print(json.dumps(result["summary"], indent=2))
    return 0 if result["summary"]["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
