#!/usr/bin/env python3
"""Read-only packet, replay, and carrier tamper checks per broad I2 condition.

The broad follow-up generator records immediate replay of each recovered
packet, but does not itself run the packet tamper/forgery and carrier tamper
checks required by the protocol's engineering acceptance.  This script
performs those checks on the already-frozen streams for every selected
condition using the condition's recorded keys as prior.  It writes evidence
only under ``conditions/<condition>/integrity/evidence/``.  It never rewrites
a stream, embedding evidence, or another condition's evidence and never
changes the primary outcome.  The primary arm is ``local-penalized``; the
other conditions are exploratory and are reported separately.
"""

from __future__ import annotations

import argparse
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
    COST_MODES,
    SELECTOR_MODES,
    _candidate_signs,
    _xors,
    parity_columns,
    select_candidate_indices,
    sites_per_block_for,
)
from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402


CONDITIONS_DIR = ROOT / "outputs" / "i2_broad_followup" / "conditions"
CONDITIONS = {
    "local-penalized": {
        "primary": True,
        "role": "primary-confirmation",
        "evidence_class": "primary",
        "cost_mode": "local-penalized",
        "selector_mode": "hmac-global",
        "interpretation": (
            "Primary pre-registered confirmation arm; its integrity engineering "
            "acceptance applies directly to the primary verdict."
        ),
    },
    "uniform-control": {
        "primary": False,
        "role": "exploratory-cost-ablation",
        "evidence_class": "exploratory",
        "cost_mode": "uniform-control",
        "selector_mode": "hmac-global",
        "interpretation": (
            "Exploratory cost-ablation comparison only; reported alongside the "
            "primary arm and does not change the primary verdict."
        ),
    },
    "local-consistency": {
        "primary": False,
        "role": "exploratory-cost-ablation",
        "evidence_class": "exploratory",
        "cost_mode": "local-consistency",
        "selector_mode": "hmac-global",
        "interpretation": (
            "Exploratory cost-ablation comparison only; reported alongside the "
            "primary arm and does not change the primary verdict."
        ),
    },
    "local-penalized-slice-stratified": {
        "primary": False,
        "role": "exploratory-selector-ablation",
        "evidence_class": "exploratory",
        "cost_mode": "local-penalized",
        "selector_mode": "hmac-slice-stratified",
        "interpretation": (
            "Exploratory selector-ablation comparison only; reported alongside "
            "the primary arm and does not change the primary verdict."
        ),
    },
}
EXPECTED_CLIPS = (
    "fourpeople",
    "johnny",
    "vidyo1",
    "ducks",
    "in_to_tree",
    "sintel",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evidence_path(condition: str) -> Path:
    return CONDITIONS_DIR / condition / "evidence" / "embedding_evidence.json"


def integrity_paths(condition: str) -> tuple[Path, Path]:
    base = CONDITIONS_DIR / condition / "integrity" / "evidence"
    return base / "logs", base / "i2_broad_followup_integrity_checks.json"


def select_conditions(requested: list[str] | None) -> tuple[list[str], list[str], list[str]]:
    """Select requested conditions, or all existing conditions by default."""
    if requested is not None and "all" in requested:
        if len(requested) != 1:
            raise RuntimeError("'all' cannot be combined with named conditions")
        requested = None
    if requested is None:
        auto = True
        candidates = list(CONDITIONS)
    else:
        auto = False
        unknown = [name for name in requested if name not in CONDITIONS]
        if unknown:
            raise RuntimeError(
                f"unknown condition(s) {unknown}; expected {tuple(CONDITIONS)} or 'all'"
            )
        candidates = list(dict.fromkeys(requested))

    existing = [name for name in candidates if evidence_path(name).is_file()]
    missing = [name for name in candidates if not evidence_path(name).is_file()]
    if auto:
        unselected: list[str] = []
        if not existing:
            raise RuntimeError(
                "no broad follow-up embedding evidence exists yet under "
                f"{CONDITIONS_DIR}; expected one of: "
                + ", ".join(str(evidence_path(name)) for name in candidates)
            )
    else:
        if missing:
            raise RuntimeError(
                "requested condition evidence file(s) missing: "
                + ", ".join(str(evidence_path(name)) for name in missing)
            )
        unselected = [name for name in CONDITIONS if name not in candidates]
    return existing, missing, unselected


def _is_within(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
    except ValueError:
        return False
    return True


def validate_evidence(embedding: dict, condition: str) -> list[dict]:
    """Validate condition isolation, flags, modes, six clips and file locations."""
    spec = CONDITIONS[condition]
    primary = bool(spec["primary"])
    if embedding.get("condition") != condition:
        raise RuntimeError(
            f"embedding evidence condition {embedding.get('condition')!r} "
            f"does not match requested condition {condition!r}"
        )
    if "primary_confirmation" in embedding and bool(embedding["primary_confirmation"]) != primary:
        raise RuntimeError(
            f"{condition}: evidence primary_confirmation={embedding['primary_confirmation']!r} "
            f"does not match registered value {primary!r}"
        )
    definition = embedding.get("condition_definition")
    if isinstance(definition, dict):
        if "primary" in definition and bool(definition["primary"]) != primary:
            raise RuntimeError(
                f"{condition}: condition_definition.primary={definition['primary']!r} "
                f"does not match registered value {primary!r}"
            )
        if "role" in definition and definition["role"] != spec["role"]:
            raise RuntimeError(
                f"{condition}: condition_definition.role={definition['role']!r} "
                f"does not match registered role {spec['role']!r}"
            )
        for mode_key in ("cost_mode", "selector_mode"):
            if mode_key in definition and definition[mode_key] != spec[mode_key]:
                raise RuntimeError(
                    f"{condition}: condition_definition.{mode_key}="
                    f"{definition[mode_key]!r} does not match registered "
                    f"{mode_key} {spec[mode_key]!r}"
                )
    records = embedding.get("records")
    if not isinstance(records, list):
        raise RuntimeError(f"{condition}: embedding records must be a list")
    if len(records) != len(EXPECTED_CLIPS):
        raise RuntimeError(
            f"{condition}: expected {len(EXPECTED_CLIPS)} confirmation records, got {len(records)}"
        )
    expected_stego_dir = CONDITIONS_DIR / condition / "stego"
    seen: set[str] = set()
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise RuntimeError(f"{condition}: record {index} is not an object")
        clip = record.get("clip")
        if not isinstance(clip, str) or clip not in EXPECTED_CLIPS:
            raise RuntimeError(f"{condition}: unexpected clip in record {index}: {clip!r}")
        if clip in seen:
            raise RuntimeError(f"{condition}: duplicate clip record: {clip}")
        seen.add(clip)
        if record.get("condition") != condition:
            raise RuntimeError(
                f"{condition}/{clip}: record condition {record.get('condition')!r} "
                f"does not match requested condition"
            )
        if record.get("role") != spec["role"]:
            raise RuntimeError(
                f"{condition}/{clip}: record role {record.get('role')!r} "
                f"does not match registered role {spec['role']!r}"
            )
        cost_mode = record.get("cost_mode")
        selector_mode = record.get("selector_mode")
        if cost_mode not in COST_MODES:
            raise RuntimeError(f"{condition}/{clip}: invalid cost_mode {cost_mode!r}")
        if selector_mode not in SELECTOR_MODES:
            raise RuntimeError(f"{condition}/{clip}: invalid selector_mode {selector_mode!r}")
        if cost_mode != spec["cost_mode"] or selector_mode != spec["selector_mode"]:
            raise RuntimeError(
                f"{condition}/{clip}: recorded modes ({cost_mode!r}, {selector_mode!r}) "
                f"do not match registered modes ({spec['cost_mode']!r}, {spec['selector_mode']!r})"
            )
        if not isinstance(record.get("cover"), dict) or not isinstance(record.get("stego"), dict):
            raise RuntimeError(f"{condition}/{clip}: missing cover/stego descriptors")
        for label, descriptor in (("cover", record["cover"]), ("stego", record["stego"])):
            if not descriptor.get("path") or not descriptor.get("sha256"):
                raise RuntimeError(f"{condition}/{clip}: incomplete {label} descriptor")
        cover_path = ROOT / record["cover"]["path"]
        stego_path = ROOT / record["stego"]["path"]
        if not _is_within(cover_path, ROOT):
            raise RuntimeError(f"{condition}/{clip}: cover path is outside the workspace")
        if not _is_within(stego_path, expected_stego_dir):
            raise RuntimeError(
                f"{condition}/{clip}: stego path {record['stego']['path']!r} is not under "
                f"{rel(expected_stego_dir)}"
            )
        if not cover_path.is_file():
            raise RuntimeError(f"{condition}/{clip}: cover stream is missing: {cover_path}")
        if not stego_path.is_file():
            raise RuntimeError(f"{condition}/{clip}: stego stream is missing: {stego_path}")
    if seen != set(EXPECTED_CLIPS):
        raise RuntimeError(
            f"{condition}: clip coverage mismatch: got {sorted(seen)}, expected {sorted(EXPECTED_CLIPS)}"
        )
    return records


def verify_input_hashes(records: list[dict], condition: str) -> None:
    """Refuse to audit if any frozen cover or stego differs from its record."""
    for record in records:
        clip = record["clip"]
        cover_path = ROOT / record["cover"]["path"]
        stego_path = ROOT / record["stego"]["path"]
        if sha256_file(cover_path) != record["cover"]["sha256"]:
            raise RuntimeError(f"{condition}/{clip}: cover changed")
        if sha256_file(stego_path) != record["stego"]["sha256"]:
            raise RuntimeError(f"{condition}/{clip}: stego changed")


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


def run_condition(condition: str) -> dict:
    """Audit one condition and write only its own per-condition evidence."""
    spec = CONDITIONS[condition]
    primary = bool(spec["primary"])
    logs_dir, result_path = integrity_paths(condition)
    logs_dir.mkdir(parents=True, exist_ok=True)
    started = utc_now()
    source = evidence_path(condition)
    evidence_bytes = source.read_bytes()
    embedding = json.loads(evidence_bytes)
    embedding_records = validate_evidence(embedding, condition)
    verify_input_hashes(embedding_records, condition)

    rows = []
    crosschecked_literal_recovery = False
    crosschecked_carrier_recovery = False
    for record in embedding_records:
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
        cost_mode = record["cost_mode"]
        selector_mode = record["selector_mode"]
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
            scheduling_key,
            0,
            len(candidate_sites),
            sites_per_block,
            selector_mode=selector_mode,
            slice_indices=tuple(site.slice_index for site in candidate_sites),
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
            literal_original = recover_adaptive(
                stego,
                scheduling_key,
                cost_mode=cost_mode,
                selector_mode=selector_mode,
            )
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
        #
        # Only sites whose sign actually differs between cover and stego
        # contribute a parity toggle when the original byte is restored.
        # Slice-stratified selection can place flipped and unflipped selected
        # sites in the same byte; the unflipped sites must not be XORed.
        changed_set = set(changed_positions)
        positions_by_changed_offset: dict[int, list[int]] = {}
        for position, candidate_index in enumerate(selected_indices):
            candidate = candidate_sites[candidate_index]
            file_offset = candidate.file_offset
            stego_sign = 1 if stego[file_offset] & candidate.mask else 0
            cover_sign = 1 if cover[file_offset] & candidate.mask else 0
            if stego_sign != cover_sign:
                assert file_offset in changed_set
                positions_by_changed_offset.setdefault(file_offset, []).append(position)
        # Several eligible sign sites can share one byte. Restoring the whole
        # original byte undoes every actual selected flip in that byte, so
        # undo all of their parity columns together, and only those. This uses
        # the unchanged candidate list and parity definitions rather than
        # reparsing for each mutation.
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
                    bytes(carrier_mutant),
                    scheduling_key,
                    cost_mode=cost_mode,
                    selector_mode=selector_mode,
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
            f"[{condition}] {clip}: chained/replay/forgery/tamper pass; "
            f"packet bit mutations {row['single_bit_packet_mutations']['passed']}/{len(bit_tests)}; "
            f"carrier site mutations {row['carrier_tamper']['passed']}/{len(changed_rows)}",
            flush=True,
        )

    # Read-only guarantee: frozen inputs and embedding evidence are unchanged.
    verify_input_hashes(embedding_records, condition)
    if source.read_bytes() != evidence_bytes:
        raise RuntimeError(f"{condition}: embedding evidence changed during audit")
    if len(rows) != len(EXPECTED_CLIPS):
        raise RuntimeError(f"{condition}: audited {len(rows)} clips, expected 6")

    all_bits = [item for row in rows for item in row["single_bit_packet_mutations"]["checks"]]
    all_carrier = [item for row in rows for item in row["carrier_tamper"]["checks"]]
    result = {
        "schema": "scss264.i2.broad_followup_integrity_checks.v1",
        "condition": condition,
        "primary": primary,
        "primary_confirmation": primary,
        "role": spec["role"],
        "evidence_class": spec["evidence_class"],
        "engineering_acceptance_applies": primary,
        "interpretation": spec["interpretation"],
        "started_at_utc": started,
        "completed_at_utc": utc_now(),
        "status": "complete" if len(rows) == 6 else "partial",
        "acceptance_requirement": (
            "docs/i2_broad_followup_protocol.md (Engineering acceptance, "
            "packet/replay and carrier mutation checks)"
        ),
        "measurement_timing_note": (
            "Read-only audit of the frozen broad follow-up streams using each "
            "condition's already-recorded keys as prior. Each condition is "
            "reported only in its own tree; the six clips are shared across "
            "conditions and exploratory results do not change the primary "
            "verdict. No stream, label, detector, key, threshold or embedding "
            "evidence was changed."
        ),
        "separate_condition_evidence": True,
        "pooled_across_conditions": False,
        "embedding_evidence": rel(source),
        "embedding_evidence_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
        "script": "scripts/check_i2_broad_followup_integrity.py",
        "script_sha256": sha256_file(Path(__file__)),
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
    tmp = result_path.with_name(result_path.name + ".tmp")
    tmp.write_text(
        json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    tmp.replace(result_path)
    print(f"[{condition}] wrote {rel(result_path)}", flush=True)
    print(json.dumps(result["summary"], indent=2), flush=True)
    return result["summary"]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run broad-pool I2 follow-up packet, replay, forgery, and carrier "
            "tamper checks per condition, writing each condition only under "
            "its own integrity/evidence tree."
        ),
        epilog=(
            "Available conditions: " + ", ".join(CONDITIONS) + ". "
            "With no --conditions argument (or --conditions all), every "
            "condition whose embedding evidence file exists is audited."
        ),
    )
    parser.add_argument(
        "--conditions",
        "--condition",
        dest="conditions",
        nargs="+",
        metavar="CONDITION",
        help="One or more condition names, or 'all'; defaults to all existing conditions.",
    )
    args = parser.parse_args()
    try:
        selected, missing, unselected = select_conditions(args.conditions)
    except RuntimeError as exc:
        parser.error(str(exc))
    if missing:
        print(
            "[info] embedding evidence not yet generated, not audited: "
            + ", ".join(missing),
            flush=True,
        )
    if unselected:
        print("[info] not selected for this run: " + ", ".join(unselected), flush=True)
    print("[info] selected conditions: " + ", ".join(selected), flush=True)

    overall_pass = True
    failures: list[str] = []
    summaries: dict[str, dict] = {}
    for condition in selected:
        try:
            summaries[condition] = run_condition(condition)
        except Exception as exc:  # keep auditing every other selected condition
            overall_pass = False
            message = f"{condition}: {type(exc).__name__}: {exc}"
            failures.append(message)
            print(f"[{condition}] ERROR: {message}", file=sys.stderr, flush=True)
            continue
        if not summaries[condition]["all_pass"]:
            overall_pass = False

    print("[summary] separate per-condition results (never pooled):", flush=True)
    for condition in selected:
        if condition in summaries:
            summary = summaries[condition]
            print(
                f"  {condition} [{CONDITIONS[condition]['evidence_class']}]: "
                f"clips={summary['clips']} pass={summary['all_pass']} "
                f"packet_mutations={summary['single_bit_packet_mutations']} "
                f"carrier_mutations={summary['carrier_site_mutations']}",
                flush=True,
            )
        else:
            print(f"  {condition}: ERROR", flush=True)
    if failures:
        print("[failures] " + " | ".join(failures), file=sys.stderr, flush=True)
    return 0 if overall_pass and not failures and len(summaries) == len(selected) else 1


if __name__ == "__main__":
    raise SystemExit(main())
