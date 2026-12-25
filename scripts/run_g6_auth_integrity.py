"""Execute the frozen G6 authentication and robustness protocol.

Stages:
    packet    exhaustive representative packet mutations and replay checks
    carrier   mutate actual embedded carrier signs, then recover and decrypt
    reencode  transcode G3 primary stego streams and try to recover packets
    aggregate combine the stage evidence and compute the G6 decision

Run from the project root:
    PYTHONPATH=src C:/Python314/python.exe scripts/run_g6_auth_integrity.py --stage packet
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if (ROOT / ".tools" / "pydeps").is_dir():
    sys.path.insert(0, str(ROOT / ".tools" / "pydeps"))
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.carrier import embed_bits, eligible_sites, recover_bits  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402
from videoprocessing.crypto.scss264 import (  # noqa: E402
    AeadKey,
    AuthenticationError,
    PacketFormatError,
    ReplayError,
    ReceiverSession,
    Scss264Error,
    SenderSession,
    TagProfile,
    TagProfileMismatchError,
)


PROTOCOL = ROOT / "docs" / "g6_auth_integrity_protocol.md"
G3_RESULT = ROOT / "outputs" / "g3" / "evidence" / "g3_visual_quality.json"
OUT = ROOT / "outputs" / "g6"
EVIDENCE = OUT / "evidence"
LOGS = EVIDENCE / "logs"
RAW_DIR = OUT / "reencoded" / "raw"
MP4_DIR = OUT / "reencoded" / "mp4"
PACKET_PATH = EVIDENCE / "g6_packet_integrity.json"
CARRIER_PATH = EVIDENCE / "g6_carrier_tampering.json"
REENCODE_PATH = EVIDENCE / "g6_reencoding.json"
MANIFEST_PATH = EVIDENCE / "g6_reencode_manifest.json"
PARTIAL_PATH = EVIDENCE / "g6_reencoding.partial.json"
AGGREGATE_PATH = EVIDENCE / "g6_auth_integrity.json"
PROTOCOL_SHA = hashlib.sha256(PROTOCOL.read_bytes()).hexdigest()

FFMPEG = "ffmpeg"
FFPROBE = "ffprobe"
X264_PARAMS = (
    "keyint=900:min-keyint=900:scenecut=0:open-gop=0:"
    "cabac=0:repeat-headers=1"
)
REPRESENTATIVES = ("uvg_bosphorus_1080p", "cctv_retail_720p")
CRFS = (18, 23, 28, 32)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def bits_from_bytes(data: bytes) -> list[int]:
    return [(byte >> shift) & 1 for byte in data for shift in range(7, -1, -1)]


def packet_from_bits(bits: list[int]) -> bytes:
    if len(bits) % 8:
        raise ValueError("packet bit count must be a multiple of eight")
    return bytes(
        sum(bits[start + offset] << (7 - offset) for offset in range(8))
        for start in range(0, len(bits), 8)
    )


def exception_summary(exc: BaseException) -> dict:
    return {"class": type(exc).__name__, "message": str(exc)[:600]}


def controlled_rejection(exc: BaseException) -> bool:
    return isinstance(exc, (Scss264Error, AuthenticationError))


# ---------------------------------------------------------------------------
# A. Packet integrity sweep
# ---------------------------------------------------------------------------


def run_packet_stage() -> dict:
    started = now()
    master = hashlib.sha256(b"SCSS-264/G6/packet-sweep/public-test/master").digest()[:16]
    epoch = int.from_bytes(
        hashlib.sha256(b"SCSS-264/G6/packet-sweep/public-test/epoch").digest()[:8],
        "little",
    )
    other_master = master[:-1] + bytes([master[-1] ^ 1])
    vectors = []
    for profile in (TagProfile.BITS_64, TagProfile.BITS_128):
        for length in (16, 64):
            key = AeadKey.generate(profile, master_key=master, epoch=epoch)
            plaintext = bytes((17 + i * 7) & 0xFF for i in range(length))
            sender = SenderSession(key)
            packet0 = sender.encrypt(plaintext)
            packet1 = sender.encrypt(plaintext)
            packet2 = sender.encrypt(plaintext)
            vector_id = f"{profile.name.lower()}__len{length}"
            entry: dict = {
                "id": vector_id,
                "profile": profile.name,
                "plaintext_bytes": length,
                "packet_bytes": len(packet0),
                "packet_bits": len(packet0) * 8,
                "packet_sha256": sha256(packet0),
                "packet_hex": packet0.hex(),
                "positive_control": {},
                "replay_and_stale": {},
                "mutations": [],
                "wrong_context": [],
                "boundary_inputs": [],
            }
            receiver = ReceiverSession(key)
            returned = receiver.decrypt(packet0)
            entry["positive_control"] = {
                "exact_plaintext": returned == plaintext,
                "last_accepted_counter": receiver.last_accepted_counter,
            }
            # Perform the replay and stale checks directly.
            r = ReceiverSession(key)
            assert r.decrypt(packet0) == plaintext
            try:
                r.decrypt(packet0)
            except Exception as exc:
                immediate_class = type(exc).__name__
                immediate_ok = isinstance(exc, ReplayError)
            else:
                immediate_class = None
                immediate_ok = False
            after_replay = r.last_accepted_counter
            r.decrypt(packet1)
            try:
                r.decrypt(packet0)
            except Exception as exc:
                stale_class = type(exc).__name__
                stale_ok = isinstance(exc, ReplayError)
            else:
                stale_class = None
                stale_ok = False
            after_stale = r.last_accepted_counter
            third_ok = r.decrypt(packet2) == plaintext and r.last_accepted_counter == 2
            entry["replay_and_stale"] = {
                "immediate_replay_rejected": immediate_ok,
                "immediate_replay_class": immediate_class,
                "counter_after_immediate_replay": after_replay,
                "stale_packet0_after_packet1_rejected": stale_ok,
                "stale_packet0_class": stale_class,
                "counter_after_stale_attempt": after_stale,
                "packet2_still_accepted_exactly": third_ok,
            }

            def mutation_attempt(data: bytes, category: str, detail: str) -> dict:
                attempt_receiver = ReceiverSession(key)
                exc_record = None
                returned_plaintext = None
                rejected = False
                try:
                    returned_plaintext = attempt_receiver.decrypt(data)
                except Exception as exc:
                    exc_record = exception_summary(exc)
                    rejected = controlled_rejection(exc)
                state_none = attempt_receiver.last_accepted_counter is None
                valid_after = False
                if state_none:
                    try:
                        valid_after = attempt_receiver.decrypt(packet0) == plaintext
                    except Exception:
                        valid_after = False
                record = {
                    "category": category,
                    "detail": detail,
                    "length": len(data),
                    "sha256": sha256(data),
                    "returned_plaintext": isinstance(returned_plaintext, bytes),
                    "exception": exc_record,
                    "controlled_rejection": rejected,
                    "state_unchanged_after_rejection": state_none,
                    "original_then_accepted_exactly": valid_after,
                    "pass": bool(
                        exc_record is not None
                        and rejected
                        and state_none
                        and valid_after
                    ),
                }
                return record

            mutations = entry["mutations"]
            nbytes = len(packet0)
            for bit_index in range(nbytes * 8):
                mutated = bytearray(packet0)
                mutated[bit_index // 8] ^= 0x80 >> (bit_index % 8)
                mutations.append(mutation_attempt(bytes(mutated), "bit_flip", f"bit {bit_index}"))
            identical_skips = []
            for position, original_byte in enumerate(packet0):
                for value in (0x00, 0xFF):
                    if original_byte == value:
                        identical_skips.append({
                            "category": "byte_substitution", "position": position,
                            "value": value, "reason": "identical to original byte",
                        })
                        continue
                    mutated = bytearray(packet0)
                    mutated[position] = value
                    mutations.append(mutation_attempt(
                        bytes(mutated), "byte_substitution",
                        f"byte {position} <- 0x{value:02x}",
                    ))
            for cut in range(nbytes):
                mutations.append(mutation_attempt(
                    packet0[:cut], "truncation", f"keep first {cut} of {nbytes} bytes",
                ))
            for position in range(nbytes + 1):
                for value in (0x00, 0xA5):
                    mutated = packet0[:position] + bytes([value]) + packet0[position:]
                    mutations.append(mutation_attempt(
                        mutated, "insertion", f"insert 0x{value:02x} at byte position {position}",
                    ))
            entry["identical_byte_substitutions_skipped"] = identical_skips

            wrong_cases = [
                ("wrong_key", key, AeadKey.generate(profile, master_key=other_master, epoch=epoch)),
                ("wrong_epoch", key, AeadKey.generate(profile, master_key=master, epoch=epoch ^ 1)),
                (
                    "wrong_profile",
                    key,
                    AeadKey.generate(
                        TagProfile.BITS_128 if profile is TagProfile.BITS_64 else TagProfile.BITS_64,
                        master_key=master, epoch=epoch,
                    ),
                ),
            ]
            for label, correct_key, wrong_key in wrong_cases:
                wrong_receiver = ReceiverSession(wrong_key)
                returned_wrong = None
                wrong_exc = None
                wrong_rejected = False
                try:
                    returned_wrong = wrong_receiver.decrypt(packet0)
                except Exception as exc:
                    wrong_exc = exception_summary(exc)
                    wrong_rejected = controlled_rejection(exc)
                entry["wrong_context"].append({
                    "case": label,
                    "correct_key_id": correct_key.key_id,
                    "used_key_id": wrong_key.key_id,
                    "returned_plaintext": isinstance(returned_wrong, bytes),
                    "exception": wrong_exc,
                    "controlled_rejection": wrong_rejected,
                    "state_unchanged": wrong_receiver.last_accepted_counter is None,
                    "pass": bool(
                        wrong_rejected
                        and not isinstance(returned_wrong, bytes)
                        and wrong_receiver.last_accepted_counter is None
                    ),
                })

            for label, value in (
                ("empty_bytes", b""),
                ("none", None),
                ("text", "not bytes"),
                ("list", ["not", "bytes"]),
            ):
                boundary_receiver = ReceiverSession(key)
                returned_boundary = None
                boundary_exc = None
                boundary_ok = False
                try:
                    returned_boundary = boundary_receiver.decrypt(value)
                except Exception as exc:
                    boundary_exc = exception_summary(exc)
                    boundary_ok = isinstance(exc, (TypeError, Scss264Error))
                after_valid = False
                if boundary_receiver.last_accepted_counter is None:
                    try:
                        after_valid = boundary_receiver.decrypt(packet0) == plaintext
                    except Exception:
                        after_valid = False
                entry["boundary_inputs"].append({
                    "case": label,
                    "returned_plaintext": isinstance(returned_boundary, bytes),
                    "exception": boundary_exc,
                    "controlled_rejection": boundary_ok,
                    "original_then_accepted_exactly": after_valid,
                    "state_unchanged_before_valid": boundary_receiver.last_accepted_counter == 0,
                    "pass": bool(
                        boundary_ok
                        and after_valid
                        and not isinstance(returned_boundary, bytes)
                    ),
                })

            entry["counts_by_category"] = dict(sorted(Counter(
                m["category"] for m in mutations
            ).items()))
            entry["exception_classes"] = dict(sorted(Counter(
                (m["exception"] or {}).get("class", "RETURNED") for m in mutations
            ).items()))
            entry["success"] = bool(
                entry["positive_control"]["exact_plaintext"]
                and entry["positive_control"]["last_accepted_counter"] == 0
                and immediate_ok
                and after_replay == 0
                and stale_ok
                and after_stale == 1
                and third_ok
                and all(m["pass"] for m in mutations)
                and all(c["pass"] for c in entry["wrong_context"])
                and all(b["pass"] for b in entry["boundary_inputs"])
            )
            vectors.append(entry)
            print(
                f"[packet] {vector_id}: mutations={len(mutations)} "
                f"classes={entry['exception_classes']} pass={entry['success']}",
                flush=True,
            )

    all_mutations = [m for v in vectors for m in v["mutations"]]
    document = {
        "schema": "scss264.g6.packet_integrity.v1",
        "gate": "G6",
        "scope": "section A of the frozen protocol",
        "protocol": "docs/g6_auth_integrity_protocol.md",
        "protocol_sha256": PROTOCOL_SHA,
        "started_at_utc": started,
        "completed_at_utc": now(),
        "test_key_material": {
            "note": "public deterministic G6 test material, never a real secret",
            "master_key_hex": master.hex(),
            "epoch": epoch,
        },
        "vectors": vectors,
        "summary": {
            "vectors": len(vectors),
            "profiles": ["BITS_64", "BITS_128"],
            "plaintext_lengths": [16, 64],
            "adversarial_mutations": len(all_mutations),
            "mutations_passed": sum(m["pass"] for m in all_mutations),
            "mutations_returned_plaintext": sum(m["returned_plaintext"] for m in all_mutations),
            "mutations_by_category": dict(sorted(Counter(
                m["category"] for m in all_mutations
            ).items())),
            "mutations_by_exception": dict(sorted(Counter(
                (m["exception"] or {}).get("class", "RETURNED") for m in all_mutations
            ).items())),
            "all_vectors_passed": all(v["success"] for v in vectors),
            "status": "PASS" if all(v["success"] for v in vectors) else "FAIL",
        },
    }
    write_json(PACKET_PATH, document)
    print(f"[packet] wrote {PACKET_PATH.relative_to(ROOT)} status={document['summary']['status']}", flush=True)
    return document


# ---------------------------------------------------------------------------
# B. Carrier-level tampering and replay
# ---------------------------------------------------------------------------


def run_carrier_stage() -> dict:
    started = now()
    g3 = json.loads(G3_RESULT.read_text(encoding="utf-8"))
    profile = g3["profiles"]["primary_default_30b"]
    plaintext = profile["plaintext_ascii"].encode("ascii")
    digest = PROTOCOL_SHA
    clips_out = []
    for clip in profile["clips"]:
        clip_started = time.time()
        name = clip["clip"]
        key_info = clip["packet"]["key"]
        key = AeadKey.generate(
            TagProfile.BITS_64,
            master_key=bytes.fromhex(key_info["master_key_hex"]),
            epoch=key_info["epoch"],
        )
        assert key.key_id == key_info["key_id"]
        cover = (ROOT / clip["cover_input"]["path"]).read_bytes()
        stego_path = ROOT / clip["stego_output"]["path"]
        stego = stego_path.read_bytes()
        assert sha256(cover) == clip["cover_input"]["sha256"]
        assert sha256(stego) == clip["stego_output"]["sha256"]
        parser = CavlcParser.parse(cover)
        candidates = eligible_sites(parser)
        if len(candidates) < 240:
            raise RuntimeError(f"{name}: cover has fewer than 240 sites")
        cover_bits = [
            int(bool(parser.nals[site.nal_index].payload_rbsp[site.rbsp_bit >> 3] & site.mask))
            for site in candidates
        ]
        original_packet = SenderSession(key).encrypt(plaintext)
        if len(original_packet) != 30:
            raise RuntimeError(f"{name}: reconstructed packet is not 30 bytes")
        original_packet_bits = bits_from_bytes(original_packet)
        desired = list(cover_bits)
        desired[:240] = original_packet_bits
        embedding = embed_bits(cover, desired)
        reconstruction_matches = (
            embedding.stego == stego
            and sha256(embedding.stego) == clip["stego_output"]["sha256"]
        )
        if not reconstruction_matches:
            raise RuntimeError(f"{name}: embedding the G3 bits did not reproduce G3 stego")
        selected_sites = embedding.sites[:240]
        assert len(selected_sites) == 240

        recovered_original = recover_bits(stego, 240)
        recovered_exact = recovered_original == original_packet_bits and packet_from_bits(
            recovered_original
        ) == original_packet
        pos_receiver = ReceiverSession(key)
        decrypted = pos_receiver.decrypt(original_packet)
        positive_exact = decrypted == plaintext and pos_receiver.last_accepted_counter == 0
        try:
            pos_receiver.decrypt(original_packet)
        except Exception as exc:
            replay_ok = isinstance(exc, ReplayError)
            replay_class = type(exc).__name__
        else:
            replay_ok = False
            replay_class = None
        replay_counter_ok = pos_receiver.last_accepted_counter == 0

        mutations = []
        for bit_index in (0, 120, 239):
            descriptor = selected_sites[bit_index]
            site = descriptor.site
            mutated = bytearray(stego)
            old_byte = mutated[site.file_offset]
            mutated[site.file_offset] ^= site.mask
            new_byte = mutated[site.file_offset]
            mutated_bytes = bytes(mutated)
            recovered_mutant = recover_bits(mutated_bytes, 240)
            changed_indices = [
                i for i, (a, b) in enumerate(zip(original_packet_bits, recovered_mutant))
                if a != b
            ]
            mutant_packet = packet_from_bits(recovered_mutant)
            receiver = ReceiverSession(key)
            exc_record = None
            accepted_bytes = None
            try:
                accepted_bytes = receiver.decrypt(mutant_packet)
            except Exception as exc:
                exc_record = exception_summary(exc)
            rejected = exc_record is not None and controlled_rejection(
                AuthenticationError() if exc_record["class"] == "AuthenticationError"
                else Scss264Error()
                if exc_record["class"] in {
                    "PacketFormatError", "TagProfileMismatchError", "ReplayError",
                    "PayloadLengthError", "PolicyError", "StateError",
                } else TypeError()
            )
            state_unchanged = receiver.last_accepted_counter is None
            original_accepts_after = False
            if state_unchanged:
                try:
                    original_accepts_after = receiver.decrypt(original_packet) == plaintext
                except Exception:
                    original_accepts_after = False
            mutation_ok = bool(
                reconstruction_matches
                and recovered_exact
                and changed_indices == [bit_index]
                and old_byte != new_byte
                and exc_record is not None
                and rejected
                and not isinstance(accepted_bytes, bytes)
                and state_unchanged
                and original_accepts_after
            )
            mutations.append({
                "recovered_packet_bit_index": bit_index,
                "meaning": "header" if bit_index < 48 else "ciphertext_or_tag",
                "site_rbsp_bit": site.rbsp_bit,
                "site_file_offset": site.file_offset,
                "site_mask": site.mask,
                "old_byte_hex": f"{old_byte:02x}",
                "new_byte_hex": f"{new_byte:02x}",
                "recovered_changed_bit_indices": changed_indices,
                "recovered_packet_sha256": sha256(mutant_packet),
                "exception": exc_record,
                "returned_plaintext": isinstance(accepted_bytes, bytes),
                "state_unchanged_after_rejection": state_unchanged,
                "original_valid_packet_accepted_after_rejection": original_accepts_after,
                "pass": mutation_ok,
            })

        positive_pass = bool(
            reconstruction_matches and recovered_exact and positive_exact
            and replay_ok and replay_counter_ok
        )
        clip_pass = bool(positive_pass and all(m["pass"] for m in mutations))
        record = {
            "clip": name,
            "cover": clip["cover_input"]["path"],
            "stego": clip["stego_output"]["path"],
            "stego_sha256": sha256(stego),
            "packet_bytes": len(original_packet),
            "packet_sha256": sha256(original_packet),
            "key_id": key.key_id,
            "reconstruction_matches_g3_stego_exactly": reconstruction_matches,
            "recovered_packet_bits_exact": recovered_exact,
            "positive_decrypt_exact": positive_exact,
            "immediate_replay_rejected": replay_ok,
            "immediate_replay_exception": replay_class,
            "counter_after_replay": pos_receiver.last_accepted_counter,
            "mutations": mutations,
            "pass": clip_pass,
            "elapsed_seconds": round(time.time() - clip_started, 3),
        }
        clips_out.append(record)
        print(
            f"[carrier] {name}: reconstructed={reconstruction_matches} "
            f"positive={positive_pass} mutant_exceptions="
            f"{[((m['exception'] or {}).get('class')) for m in mutations]} pass={clip_pass}",
            flush=True,
        )
    all_mutations = [m for c in clips_out for m in c["mutations"]]
    document = {
        "schema": "scss264.g6.carrier_tampering.v1",
        "gate": "G6",
        "scope": "section B of the frozen protocol",
        "protocol": "docs/g6_auth_integrity_protocol.md",
        "protocol_sha256": digest,
        "started_at_utc": started,
        "completed_at_utc": now(),
        "clips": clips_out,
        "summary": {
            "clips": len(clips_out),
            "clips_passed": sum(c["pass"] for c in clips_out),
            "carrier_mutations": len(all_mutations),
            "carrier_mutations_passed": sum(m["pass"] for m in all_mutations),
            "returned_plaintext_for_mutants": sum(m["returned_plaintext"] for m in all_mutations),
            "mutant_exceptions": dict(sorted(Counter(
                (m["exception"] or {}).get("class", "RETURNED") for m in all_mutations
            ).items())),
            "status": "PASS" if all(c["pass"] for c in clips_out) else "FAIL",
        },
    }
    write_json(CARRIER_PATH, document)
    print(f"[carrier] wrote {CARRIER_PATH.relative_to(ROOT)} status={document['summary']['status']}", flush=True)
    return document


# ---------------------------------------------------------------------------
# C. Re-encoding and container suite
# ---------------------------------------------------------------------------


def clip_resolutions(clip: dict) -> tuple[tuple[int, int], tuple[int, int]]:
    width, height = clip["width"], clip["height"]
    if (width, height) == (1920, 1080):
        reduced = (1280, 720)
    elif (width, height) == (1280, 720):
        reduced = (854, 480)
    else:
        raise RuntimeError(f"unexpected source geometry {width}x{height}")
    return (width, height), reduced


def planned_conditions(profile: dict) -> list[dict]:
    conditions = []
    seen = set()
    for clip in profile["clips"]:
        name = clip["clip"]

        def add(resolution: str, crf: int) -> None:
            key = (name, resolution, crf)
            if key in seen:
                return
            seen.add(key)
            conditions.append({
                "clip": name,
                "resolution_label": resolution,
                "crf": crf,
            })

        add("native", 23)
        if name in REPRESENTATIVES:
            for crf in CRFS:
                if crf != 23:
                    add("native", crf)
            for crf in CRFS:
                add("reduced", crf)
    return conditions


def run_command(binary: str, args: list[str], log_path: Path, text: bool = True) -> subprocess.CompletedProcess:
    command = [binary, *args]
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if text:
        decoded_out = result.stdout.decode("utf-8", "replace")
        decoded_err = result.stderr.decode("utf-8", "replace")
        log_path.write_text(
            "$ " + subprocess.list2cmdline(command) + "\n"
            + decoded_out + ("\n" if decoded_out and decoded_err else "") + decoded_err,
            encoding="utf-8",
        )
        result = subprocess.CompletedProcess(result.args, result.returncode, decoded_out, decoded_err)
    return result


def encode_condition(clip: dict, condition: dict) -> dict:
    name = clip["clip"]
    native, reduced = clip_resolutions(clip)
    width, height = native if condition["resolution_label"] == "native" else reduced
    crf = condition["crf"]
    stem = f"{name}__{condition['resolution_label']}_crf{crf}"
    raw_path = RAW_DIR / (stem + ".h264")
    mp4_path = MP4_DIR / (stem + ".mp4")
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    mp4_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    source = ROOT / clip["stego_output"]["path"]
    # Dated amendment 2026-12-25: encode to MP4 first so FFmpeg assigns
    # timestamps to the B-frame stream, then extract the raw Annex B copy.
    # Raw-first remuxing produced MP4s that decoded to only 146-148 frames.
    reused = False
    encode_command = [
        FFMPEG, "-hide_banner", "-y", "-loglevel", "warning", "-i", str(source),
        "-map", "0:v:0", "-an", "-sn", "-dn",
    ]
    if (width, height) != native:
        encode_command += ["-vf", f"scale={width}:{height}:flags=lanczos"]
    encode_command += [
        "-frames:v", str(clip["frames"]), "-c:v", "libx264", "-preset", "medium",
        "-crf", str(crf), "-profile:v", "main", "-level:v", "4.0", "-pix_fmt", "yuv420p",
        "-threads", "1", "-x264-params", X264_PARAMS,
        "-video_track_timescale", "30000", "-movflags", "+faststart", str(mp4_path),
    ]
    raw_extract_command = [
        FFMPEG, "-hide_banner", "-y", "-loglevel", "warning", "-i", str(mp4_path),
        "-map", "0:v:0", "-an", "-sn", "-dn", "-c:v", "copy",
        "-bsf:v", "h264_mp4toannexb", "-f", "h264", str(raw_path),
    ]
    if not reused:
        for path in (raw_path, mp4_path):
            if path.exists():
                path.unlink()
        print(f"[encode] {stem} {width}x{height} crf={crf} ...", flush=True)
        result = run_command(FFMPEG, encode_command[1:], LOGS / f"encode_{stem}.log")
        if result.returncode != 0:
            raise RuntimeError(f"encode failed {stem}: {result.stderr[-2000:]}")
        result = run_command(FFMPEG, raw_extract_command[1:], LOGS / f"extract_raw_{stem}.log")
        if result.returncode != 0:
            raise RuntimeError(f"raw extraction failed {stem}: {result.stderr[-2000:]}")
    else:
        print(f"[encode] {stem}: reusing completed raw and mp4 artifacts", flush=True)
    record = {
        **condition,
        "width": width,
        "height": height,
        "frames": clip["frames"],
        "stem": stem,
        "source": clip["stego_output"]["path"],
        "raw_path": str(raw_path.relative_to(ROOT)).replace("\\", "/"),
        "raw_bytes": raw_path.stat().st_size,
        "raw_sha256": sha256_file(raw_path),
        "mp4_path": str(mp4_path.relative_to(ROOT)).replace("\\", "/"),
        "mp4_bytes": mp4_path.stat().st_size,
        "mp4_sha256": sha256_file(mp4_path),
        "encode_command": encode_command,
        "raw_extract_command": raw_extract_command,
        "reused_existing": reused,
        "encode_seconds": round(time.time() - started, 3),
    }
    print(
        f"[encode] {stem}: raw={record['raw_bytes']}B mp4={record['mp4_bytes']}B "
        f"in {record['encode_seconds']}s",
        flush=True,
    )
    return record


def inspect_artifact(condition: dict, kind: str, data: bytes, path: Path, key: AeadKey, plaintext: bytes) -> dict:
    started = time.time()
    stem = condition["stem"]
    log_name = f"validate_{stem}_{kind}.log"
    decode_result = run_command(
        FFMPEG,
        ["-hide_banner", "-v", "error", "-xerror", "-i", str(path),
         "-map", "0:v:0", "-an", "-sn", "-dn", "-f", "null", "-"],
        LOGS / log_name,
    )
    decode_ok = decode_result.returncode == 0
    probe_result = run_command(
        FFPROBE,
        ["-v", "error", "-count_frames", "-select_streams", "v:0",
         "-show_entries", "stream=codec_name,width,height,profile,nb_read_frames,avg_frame_rate",
         "-of", "json", str(path)],
        LOGS / f"probe_{stem}_{kind}.log",
    )
    probe_stream = None
    probe_ok = False
    if probe_result.returncode == 0:
        try:
            streams = json.loads(probe_result.stdout).get("streams", [])
            probe_stream = streams[0] if len(streams) == 1 else None
            probe_ok = bool(
                probe_stream
                and probe_stream.get("codec_name") == "h264"
                and int(probe_stream.get("width", -1)) == condition["width"]
                and int(probe_stream.get("height", -1)) == condition["height"]
                and int(probe_stream.get("nb_read_frames", -1)) == condition["frames"]
            )
        except Exception:
            probe_stream = None
            probe_ok = False
    record: dict = {
        "container": "raw_annexb_h264" if kind == "raw" else "mp4",
        "artifact": str(path.relative_to(ROOT)).replace("\\", "/"),
        "artifact_bytes": len(data),
        "artifact_sha256": sha256(data),
        "ffmpeg_full_decode_ok": decode_ok,
        "ffprobe_ok": probe_ok,
        "ffprobe_stream": probe_stream,
        "extracted_bytes": None,
        "extracted_sha256": None,
        "parse_ok": False,
        "valid_and_parsed": False,
        "error": None,
    }
    try:
        if kind == "raw":
            extracted = data
        else:
            convert = subprocess.run(
                [FFMPEG, "-hide_banner", "-v", "error", "-xerror", "-i", str(path),
                 "-map", "0:v:0", "-an", "-sn", "-dn", "-c:v", "copy",
                 "-bsf:v", "h264_mp4toannexb", "-f", "h264", "pipe:1"],
                cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            (LOGS / f"demux_{stem}_{kind}.log").write_text(
                convert.stderr.decode("utf-8", "replace"), encoding="utf-8",
            )
            if convert.returncode != 0:
                raise RuntimeError(
                    "mp4 demux failed: " + convert.stderr.decode("utf-8", "replace")[-1000:]
                )
            extracted = convert.stdout
        record["extracted_bytes"] = len(extracted)
        record["extracted_sha256"] = sha256(extracted)
        parser = CavlcParser.parse(extracted)
        record["parse_ok"] = True
        record["parsed_slices"] = len(parser.slices)
        record["parsed_idr_display_indices"] = [
            s.display_index for s in parser.slices if s.is_idr
        ]
        record["parsed_entropy_modes"] = sorted({
            pps.entropy_coding_mode for pps in parser.pps_by_id.values()
        })
        record["parsed_sps"] = [
            {"width": sps.width, "height": sps.height, "profile_idc": sps.profile_idc}
            for sps in parser.sps_by_id.values()
        ]
        structural_ok = bool(
            record["parsed_slices"] == condition["frames"]
            and record["parsed_idr_display_indices"] == [0]
            and record["parsed_entropy_modes"] == [0]
            and any(
                sps.width == condition["width"] and sps.height == condition["height"]
                and sps.profile_idc == 77
                for sps in parser.sps_by_id.values()
            )
        )
        record["carrier_structure_ok"] = structural_ok
        candidates = eligible_sites(parser)
        capacity = len(candidates)
        record["eligible_sites"] = capacity
        record["full_240_bit_packet_fits"] = capacity >= 240
        record["extraction_attempted"] = capacity >= 240
        if capacity >= 240:
            bits = [
                int(bool(parser.nals[site.nal_index].payload_rbsp[site.rbsp_bit >> 3] & site.mask))
                for site in candidates[:240]
            ]
            recovered_packet = packet_from_bits(bits)
            record["recovered_packet_sha256"] = sha256(recovered_packet)
            receiver = ReceiverSession(key)
            returned = None
            exception = None
            try:
                returned = receiver.decrypt(recovered_packet)
            except Exception as exc:
                exception = exception_summary(exc)
            record["receiver_exception"] = exception
            record["plaintext_returned"] = isinstance(returned, bytes)
            record["receiver_counter_after_attempt"] = receiver.last_accepted_counter
            if isinstance(returned, bytes):
                outcome = "ACCEPTED_PLAINTEXT"
                record["returned_plaintext_equals_original"] = returned == plaintext
            elif isinstance(exception, dict) and exception.get("class") == "AuthenticationError":
                outcome = "rejected_authentication"
            elif isinstance(exception, dict) and exception.get("class") in {
                "PacketFormatError", "TagProfileMismatchError", "PayloadLengthError",
                "PolicyError", "ReplayError", "StateError",
            }:
                outcome = "rejected_framing_or_policy"
            elif exception is not None and controlled_rejection(
                AuthenticationError() if exception.get("class") == "AuthenticationError"
                else Scss264Error()
            ):
                outcome = "rejected_other_controlled"
            else:
                outcome = "uncontrolled_error"
            record["outcome"] = outcome
            record["safe_rejection"] = bool(
                not isinstance(returned, bytes)
                and exception is not None
                and outcome.startswith("rejected_")
                and receiver.last_accepted_counter is None
            )
        else:
            record["outcome"] = "capacity_limited"
            record["plaintext_returned"] = False
            record["safe_rejection"] = False
            record["receiver_exception"] = None
        record["valid_and_parsed"] = bool(
            decode_ok and probe_ok and record["parse_ok"] and structural_ok
        )
        record["pass"] = bool(
            record["valid_and_parsed"]
            and not record.get("plaintext_returned", False)
            and record["outcome"] != "uncontrolled_error"
        )
    except Exception as exc:
        record["error"] = exception_summary(exc)
        record["pass"] = False
        record["safe_rejection"] = False
    record["extraction_seconds"] = round(time.time() - started, 3)
    return record


def run_reencode_stage() -> dict:
    started = now()
    g3 = json.loads(G3_RESULT.read_text(encoding="utf-8"))
    profile = g3["profiles"]["primary_default_30b"]
    plaintext = profile["plaintext_ascii"].encode("ascii")
    clip_map = {clip["clip"]: clip for clip in profile["clips"]}
    planned = planned_conditions(profile)
    if len(planned) != 20:
        raise RuntimeError(f"expected 20 encode conditions, got {len(planned)}")
    conditions_done = []
    for condition in planned:
        clip = clip_map[condition["clip"]]
        done = encode_condition(clip, condition)
        conditions_done.append(done)
        write_json(MANIFEST_PATH, {
            "schema": "scss264.g6.reencode_manifest.v1",
            "protocol_sha256": PROTOCOL_SHA,
            "planned_conditions": len(planned),
            "conditions": conditions_done,
        })
    print("[reencode] all 20 conditions encoded/remuxed; beginning extraction", flush=True)
    artifacts = []
    for condition in conditions_done:
        clip = clip_map[condition["clip"]]
        key = AeadKey.generate(
            TagProfile.BITS_64,
            master_key=bytes.fromhex(clip["packet"]["key"]["master_key_hex"]),
            epoch=clip["packet"]["key"]["epoch"],
        )
        for kind, relative in (("raw", condition["raw_path"]), ("mp4", condition["mp4_path"])):
            path = ROOT / relative
            data = path.read_bytes()
            artifact = inspect_artifact(condition, kind, data, path, key, plaintext)
            artifact["clip"] = condition["clip"]
            artifact["resolution_label"] = condition["resolution_label"]
            artifact["crf"] = condition["crf"]
            artifact["width"] = condition["width"]
            artifact["height"] = condition["height"]
            artifacts.append(artifact)
            write_json(PARTIAL_PATH, {
                "schema": "scss264.g6.reencoding.partial.v1",
                "protocol_sha256": PROTOCOL_SHA,
                "artifacts": artifacts,
            })
            print(
                f"[extract] {condition['stem']} {kind}: valid={artifact['valid_and_parsed']} "
                f"eligible={artifact.get('eligible_sites')} outcome={artifact.get('outcome')} "
                f"pass={artifact['pass']} ({artifact['extraction_seconds']}s)",
                flush=True,
            )
    valid_artifacts = [a for a in artifacts if a["valid_and_parsed"]]
    attempted = [a for a in artifacts if a.get("extraction_attempted")]
    rejected = [a for a in attempted if a.get("safe_rejection")]
    accepted = [a for a in artifacts if a.get("plaintext_returned")]
    limited = [a for a in artifacts if a.get("outcome") == "capacity_limited"]
    outcomes = dict(sorted(Counter(a.get("outcome", "parse_error") for a in artifacts).items()))
    exceptions = dict(sorted(Counter(
        ((a.get("receiver_exception") or {}).get("class", "no_receiver_exception"))
        for a in attempted
    ).items()))
    all_pass = bool(
        len(planned) == 20
        and len(conditions_done) == 20
        and len(artifacts) == 40
        and all(a["valid_and_parsed"] for a in artifacts)
        and not accepted
        and all(a["pass"] for a in artifacts)
    )
    document = {
        "schema": "scss264.g6.reencoding.v1",
        "gate": "G6",
        "scope": "section C of the frozen protocol",
        "protocol": "docs/g6_auth_integrity_protocol.md",
        "protocol_sha256": PROTOCOL_SHA,
        "started_at_utc": started,
        "completed_at_utc": now(),
        "x264_params": X264_PARAMS,
        "conditions_planned": len(planned),
        "conditions_completed": len(conditions_done),
        "conditions": conditions_done,
        "artifacts": artifacts,
        "summary": {
            "encode_conditions": len(conditions_done),
            "artifacts": len(artifacts),
            "valid_decoded_and_parsed_artifacts": len(valid_artifacts),
            "artifacts_with_240_bit_extraction_attempted": len(attempted),
            "artifacts_rejected_by_framing_policy": sum(
                a.get("outcome") == "rejected_framing_or_policy" for a in attempted
            ),
            "artifacts_rejected_by_authentication": sum(
                a.get("outcome") == "rejected_authentication" for a in attempted
            ),
            "artifacts_capacity_limited": len(limited),
            "artifacts_returning_plaintext": len(accepted),
            "outcomes": outcomes,
            "receiver_exception_classes": exceptions,
            "status": "PASS" if all_pass else "FAIL",
        },
    }
    write_json(REENCODE_PATH, document)
    if PARTIAL_PATH.exists():
        PARTIAL_PATH.unlink()
    print(f"[reencode] wrote {REENCODE_PATH.relative_to(ROOT)} status={document['summary']['status']}", flush=True)
    return document


def aggregate() -> dict:
    for path in (PACKET_PATH, CARRIER_PATH, REENCODE_PATH):
        if not path.exists():
            raise FileNotFoundError(path)
    packet = json.loads(PACKET_PATH.read_text(encoding="utf-8"))
    carrier = json.loads(CARRIER_PATH.read_text(encoding="utf-8"))
    reencoding = json.loads(REENCODE_PATH.read_text(encoding="utf-8"))
    stage_hashes = {
        "docs/g6_auth_integrity_protocol.md": PROTOCOL_SHA,
        "outputs/g6/evidence/g6_packet_integrity.json": sha256_file(PACKET_PATH),
        "outputs/g6/evidence/g6_carrier_tampering.json": sha256_file(CARRIER_PATH),
        "outputs/g6/evidence/g6_reencoding.json": sha256_file(REENCODE_PATH),
    }
    overall_pass = bool(
        packet["summary"]["status"] == "PASS"
        and carrier["summary"]["status"] == "PASS"
        and reencoding["summary"]["status"] == "PASS"
    )
    document = {
        "schema": "scss264.g6.auth_integrity.v1",
        "gate": "G6",
        "protocol": "docs/g6_auth_integrity_protocol.md",
        "protocol_sha256": PROTOCOL_SHA,
        "started_at_utc": min(
            packet["started_at_utc"], carrier["started_at_utc"], reencoding["started_at_utc"]
        ),
        "completed_at_utc": now(),
        "status": "PASS" if overall_pass else "FAIL",
        "summary": {
            "packet_stage": packet["summary"],
            "carrier_stage": carrier["summary"],
            "reencoding_stage": reencoding["summary"],
            "overall_integrity_status": "PASS" if overall_pass else "FAIL",
            "scope": "software authentication and tested robustness only; does not override G4 performance FAIL or G5 detectability FAIL",
        },
        "evidence_sha256": stage_hashes,
    }
    write_json(AGGREGATE_PATH, document)
    print(json.dumps(document["summary"], indent=2), flush=True)
    print(f"[aggregate] wrote {AGGREGATE_PATH.relative_to(ROOT)} status={document['status']}", flush=True)
    return document


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", choices=["packet", "carrier", "reencode", "aggregate", "all"], required=True)
    args = parser.parse_args()
    for directory in (EVIDENCE, LOGS, RAW_DIR, MP4_DIR):
        directory.mkdir(parents=True, exist_ok=True)
    if args.stage in ("packet", "all"):
        document = run_packet_stage()
        if document["summary"]["status"] != "PASS":
            return 1
    if args.stage in ("carrier", "all"):
        document = run_carrier_stage()
        if document["summary"]["status"] != "PASS":
            return 1
    if args.stage in ("reencode", "all"):
        document = run_reencode_stage()
        if args.stage == "reencode" and document["summary"]["status"] != "PASS":
            return 1
    if args.stage in ("aggregate", "all"):
        document = aggregate()
        if document["status"] != "PASS":
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
