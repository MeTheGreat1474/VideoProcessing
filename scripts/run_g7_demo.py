"""G7 end-to-end telemetry demonstration on one 60 s 720p CAVLC clip.

Run from the project root with:
    PYTHONPATH=src C:/Python314/python.exe scripts/run_g7_demo.py
The protocol in docs/g7_demo_protocol.md was frozen before this script ran.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT / ".tools" / "pydeps", ROOT / "src"):
    if extra.is_dir() and str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402
from videoprocessing.crypto.ascon_aead128 import AuthenticationError  # noqa: E402
from videoprocessing.crypto.scss264 import (  # noqa: E402
    AeadKey,
    PacketFormatError,
    ReceiverSession,
    ReplayError,
    Scss264Error,
    SenderSession,
    TagProfile,
)

G7 = ROOT / "outputs" / "g7"
COVER_DIR = G7 / "cover"
STEGO_DIR = G7 / "stego"
EVIDENCE_DIR = G7 / "evidence"
LOG_DIR = G7 / "logs"
PROTOCOL = ROOT / "docs" / "g7_demo_protocol.md"
SOURCES = [
    ROOT / "outputs" / "g2_v2" / "streams" / "cctv_retail_720p.h264",
    ROOT / "outputs" / "g2_v2" / "streams" / "cctv_residential_720p.h264",
]
COVER = COVER_DIR / "g7_telemetry_cover.h264"
STEGO = STEGO_DIR / "g7_telemetry.h264"
WIDTH, HEIGHT, FPS, FRAMES, GOP_FRAMES = 1280, 720, 30, 1800, 900
PRIMARY_PLAINTEXTS = [b"G7|gop=0|temp=24", b"G7|gop=1|temp=21"]
STRETCH_PLAINTEXT = b"G7|stretch|gop=1|temp=21.0C|humidity=55%|battery=97%".ljust(64, b" ")
FFMPEG = "ffmpeg"
FFPROBE = "ffprobe"
OPENH264_EXE = ROOT / "tools" / "bin" / "openh264_decode.exe"
OPENH264_DLL = ROOT / "tools" / "bin" / "openh264-2.5.0-win64.dll"
COMMANDS: list[list[str]] = []


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def bits_from_bytes(data: bytes) -> list[int]:
    return [(byte >> shift) & 1 for byte in data for shift in range(7, -1, -1)]


def packet_from_bits(bits: list[int]) -> bytes:
    if len(bits) % 8:
        raise ValueError("packet bit count must be a multiple of 8")
    return bytes(
        sum(bits[start + off] << (7 - off) for off in range(8))
        for start in range(0, len(bits), 8)
    )


def site_key(site) -> tuple[int, int]:
    return (site.nal_index, site.rbsp_bit)


def gop_groups(parser) -> list[list]:
    idrs = [s.index for s in parser.slices if s.is_idr]
    candidates = eligible_sites(parser)
    groups = []
    for i, start in enumerate(idrs):
        end = idrs[i + 1] if i + 1 < len(idrs) else len(parser.slices)
        groups.append([s for s in candidates if start <= s.slice_index < end])
    return groups


def embed_assignments(cover: bytes, parser, assignments: list[dict]) -> bytes:
    by_index = {nal.index: nal for nal in parser.nals}
    flips_by_nal: dict[int, list[int]] = {}
    seen = set()
    for item in assignments:
        site = item["site"]
        key = site_key(site)
        if key in seen:
            raise RuntimeError(f"carrier site {key} assigned twice")
        seen.add(key)
        nal = by_index[site.nal_index]
        current = 1 if nal.payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0
        item["cover_sign"] = current
        item["flipped"] = current != int(item["desired_bit"])
        if item["flipped"]:
            flips_by_nal.setdefault(site.nal_index, []).append(site.rbsp_bit)
    out = bytearray()
    cursor = 0
    for nal in parser.nals:
        if nal.index not in flips_by_nal:
            continue
        new_ebsp = nal.with_flipped_rbsp_bits(flips_by_nal[nal.index])
        if len(new_ebsp) != len(nal.payload_ebsp):
            raise RuntimeError(f"NAL {nal.index} changed EBSP length")
        out += cover[cursor : nal.header_offset + 1]
        out += new_ebsp
        cursor = nal.end_offset
    out += cover[cursor:]
    stego = bytes(out)
    if len(stego) != len(cover):
        raise RuntimeError("stego length changed")
    return stego


def read_bits(parser, sites: list) -> list[int]:
    by_index = {nal.index: nal for nal in parser.nals}
    return [
        1 if by_index[s.nal_index].payload_rbsp[s.rbsp_bit >> 3] & s.mask else 0
        for s in sites
    ]


def flip_bit(data: bytes, bit_index: int) -> bytes:
    value = bytearray(data)
    value[bit_index >> 3] ^= 0x80 >> (bit_index & 7)
    return bytes(value)


def exception_info(exc: BaseException) -> dict:
    return {"class": type(exc).__name__, "message": str(exc)[:500]}


def ffmpeg_decode(label: str, path: Path) -> dict:
    started = time.time()
    cmd = [FFMPEG, "-hide_banner", "-v", "error", "-xerror", "-i", str(path),
           "-map", "0:v:0", "-an", "-sn", "-dn", "-f", "null", "-"]
    COMMANDS.append(cmd)
    result = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    log = LOG_DIR / f"ffmpeg_decode_{label}.log"
    log.write_text("$ " + subprocess.list2cmdline(cmd) + "\n" + result.stderr.decode("utf-8", "replace"), encoding="utf-8")
    frames_result = subprocess.run(
        [FFPROBE, "-v", "error", "-count_frames", "-select_streams", "v:0", "-show_entries",
         "stream=codec_name,profile,width,height,nb_read_frames,avg_frame_rate", "-of", "json", str(path)],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    stream = None
    try:
        streams = json.loads(frames_result.stdout.decode("utf-8")).get("streams", [])
        stream = streams[0] if len(streams) == 1 else None
    except Exception:
        stream = None
    frames = int(stream.get("nb_read_frames", -1)) if stream else -1
    return {
        "label": label, "returncode": result.returncode, "stderr_empty": not result.stderr,
        "ffprobe_returncode": frames_result.returncode, "ffprobe_stream": stream,
        "decoded_frames": frames, "clean": result.returncode == 0 and not result.stderr and frames == FRAMES,
        "seconds": round(time.time() - started, 3), "log": str(log.relative_to(ROOT)).replace("\\", "/"),
    }


def openh264_decode(label: str, path: Path) -> dict:
    started = time.time()
    WORK.mkdir(parents=True, exist_ok=True)
    output = WORK / f"{label}.yuv"
    if output.exists():
        output.unlink()
    cmd = [str(OPENH264_EXE), str(OPENH264_DLL), str(path), str(output)]
    COMMANDS.append(cmd)
    result = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout = result.stdout.decode("utf-8", "replace")
    stderr = result.stderr.decode("utf-8", "replace")
    expected = WIDTH * HEIGHT * 3 // 2 * FRAMES
    actual = output.stat().st_size if output.exists() else None
    parsed = None
    for line in reversed(stdout.strip().splitlines()):
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                parsed = obj
                break
        except ValueError:
            continue
    if output.exists():
        output.unlink()
    log = LOG_DIR / f"openh264_decode_{label}.log"
    log.write_text("$ " + subprocess.list2cmdline(cmd) + "\n[stdout]\n" + stdout + "\n[stderr]\n" + stderr, encoding="utf-8")
    frames = int(parsed.get("frames", -1)) if parsed else -1
    reported = int(parsed.get("bytes", -1)) if parsed else -1
    clean = (result.returncode == 0 and not stderr and parsed is not None and frames == FRAMES
             and reported == expected and actual == expected)
    return {
        "label": label, "returncode": result.returncode, "stderr_empty": not stderr,
        "reported_frames": frames, "reported_bytes": reported, "actual_bytes": actual,
        "expected_bytes": expected, "clean": clean, "seconds": round(time.time() - started, 3),
        "log": str(log.relative_to(ROOT)).replace("\\", "/"),
    }


WORK = G7 / "work"


def main() -> int:
    started = time.time()
    for directory in (COVER_DIR, STEGO_DIR, EVIDENCE_DIR, LOG_DIR, WORK):
        directory.mkdir(parents=True, exist_ok=True)
    if len(PRIMARY_PLAINTEXTS[0]) != 16 or len(PRIMARY_PLAINTEXTS[1]) != 16 or len(STRETCH_PLAINTEXT) != 64:
        raise RuntimeError("telemetry plaintext lengths do not match protocol")
    if not PROTOCOL.exists():
        raise FileNotFoundError(PROTOCOL)
    source_records = []
    pieces = []
    for source in SOURCES:
        data = source.read_bytes()
        pieces.append(data)
        source_records.append({"path": str(source.relative_to(ROOT)).replace("\\", "/"),
                               "bytes": len(data), "sha256": sha256_bytes(data)})
    cover_bytes = b"".join(pieces)
    COVER.write_bytes(cover_bytes)
    print(f"[prepare] cover bytes={len(cover_bytes)} sha256={sha256_bytes(cover_bytes)}", flush=True)
    parser = CavlcParser.parse(cover_bytes)
    idr_indices = [s.index for s in parser.slices if s.is_idr]
    idr_display = [s.display_index for s in parser.slices if s.is_idr]
    groups = gop_groups(parser)
    pps_modes = sorted({p.entropy_coding_mode for p in parser.pps_by_id.values()})
    sps_list = [{"width": s.width, "height": s.height, "profile_idc": s.profile_idc} for s in parser.sps_by_id.values()]
    structure_ok = (len(parser.slices) == FRAMES and idr_indices == [0, 900] and idr_display == [0, 900]
                    and pps_modes == [0] and any(s["width"] == WIDTH and s["height"] == HEIGHT and s["profile_idc"] == 77 for s in sps_list))
    if not structure_ok:
        write_json(EVIDENCE_DIR / "g7_demo_evidence.json", {"schema": "scss264.g7.demo.v1", "protocol": "docs/g7_demo_protocol.md",
                   "protocol_sha256": sha256_file(PROTOCOL), "prepared": False, "structure_ok": False,
                   "parsed_slices": len(parser.slices), "parsed_idr_indices": idr_indices, "parsed_sps": sps_list, "parsed_pps_modes": pps_modes})
        raise RuntimeError("prepared cover failed frozen structure checks")
    cover_capacity = [len(g) for g in groups]
    print(f"[prepare] slices={len(parser.slices)} idrs={idr_indices} capacity={cover_capacity}", flush=True)

    # Fresh ephemeral test keys. Only IDs/epochs, never master material, go to evidence.
    primary_master = secrets.token_bytes(16)
    primary_epoch = secrets.randbits(64)
    primary_key = AeadKey.generate(TagProfile.BITS_64, master_key=primary_master, epoch=primary_epoch)
    primary_sender = SenderSession(primary_key)
    stretch_master = secrets.token_bytes(16)
    stretch_key = AeadKey.generate(TagProfile.BITS_128, master_key=stretch_master, epoch=secrets.randbits(64))
    stretch_sender = SenderSession(stretch_key)
    wrong_key = AeadKey.generate(TagProfile.BITS_64)
    wrong_epoch_key = AeadKey.generate(TagProfile.BITS_64, master_key=primary_master, epoch=(primary_epoch + 1) & ((1 << 64) - 1))

    assignments: list[dict] = []
    packets: list[dict] = []
    for gop in (0, 1):
        plaintext = PRIMARY_PLAINTEXTS[gop]
        packet = primary_sender.encrypt(plaintext)
        if len(packet) != 30 or len(groups[gop]) < 240:
            raise RuntimeError(f"primary packet/GOP capacity mismatch at GOP {gop}")
        bits = bits_from_bytes(packet)
        choices = groups[gop][:240]
        item = {"packet_id": f"primary_gop{gop}", "profile": "primary_16B_p64", "gop": gop,
                "plaintext_ascii": plaintext.decode("ascii"), "plaintext_len": len(plaintext),
                "packet_len": len(packet), "packet_hex": packet.hex(), "sender_counter": gop,
                "key_id": primary_key.key_id, "epoch_hex": f"{primary_key.epoch:016x}", "tag_bits": 64,
                "bit_count": len(bits), "first_choice_index": 0, "last_choice_index": 239,
                "bit_start_in_gop": 0}
        packets.append(item)
        for desired, site in zip(bits, choices):
            assignments.append({"packet_id": item["packet_id"], "profile": item["profile"], "gop": gop,
                                "desired_bit": desired, "site": site})
    stretch_pt = STRETCH_PLAINTEXT
    stretch_packet = stretch_sender.encrypt(stretch_pt)
    if len(stretch_packet) != 86 or len(groups[1]) < 240 + 688:
        raise RuntimeError("stretch packet/GOP capacity mismatch at GOP 1")
    stretch_bits = bits_from_bytes(stretch_packet)
    stretch_choices = groups[1][240:240 + 688]
    stretch_item = {"packet_id": "stretch_gop1", "profile": "stretch_64B_p128", "gop": 1,
                    "plaintext_ascii": stretch_pt.decode("ascii"), "plaintext_len": len(stretch_pt),
                    "packet_len": len(stretch_packet), "packet_hex": stretch_packet.hex(), "sender_counter": 0,
                    "key_id": stretch_key.key_id, "epoch_hex": f"{stretch_key.epoch:016x}", "tag_bits": 128,
                    "bit_count": len(stretch_bits), "first_choice_index": 240, "last_choice_index": 927,
                    "bit_start_in_gop": 240}
    packets.append(stretch_item)
    for desired, site in zip(stretch_bits, stretch_choices):
        assignments.append({"packet_id": stretch_item["packet_id"], "profile": stretch_item["profile"], "gop": 1,
                            "desired_bit": desired, "site": site})

    stego_bytes = embed_assignments(cover_bytes, parser, assignments)
    STEGO.write_bytes(stego_bytes)
    readback = STEGO.read_bytes()
    print(f"[embed] stego bytes={len(readback)} assignments={len(assignments)} changed={sum(a['flipped'] for a in assignments)}", flush=True)

    # Structural, site and changed-byte checks on the read-back stego.
    stego_parser = CavlcParser.parse(readback)
    cover_sites = eligible_sites(parser)
    stego_sites = eligible_sites(stego_parser)
    sites_identical = [site_key(s) for s in cover_sites] == [site_key(s) for s in stego_sites]
    stego_idr_display = [s.display_index for s in stego_parser.slices if s.is_idr]
    assigned_keys = {site_key(a["site"]) for a in assignments}
    changed_positions = [i for i, (a, b) in enumerate(zip(cover_bytes, readback)) if a != b]
    allowed_file_offsets = set()
    for item in assignments:
        if item["flipped"]:
            site = item["site"]
            # Site.file_offset is the absolute EBSP file byte offset, already
            # accounting for emulation-prevention bytes.
            allowed_file_offsets.add(site.file_offset)
    only_assigned_bytes_changed = set(changed_positions) == allowed_file_offsets
    assigned_all_ok = True
    for item in assignments:
        site = item["site"]
        nal_c = {n.index: n for n in parser.nals}[site.nal_index]
        nal_s = {n.index: n for n in stego_parser.nals}[site.nal_index]
        now_bit = 1 if nal_s.payload_rbsp[site.rbsp_bit >> 3] & site.mask else 0
        if now_bit != item["desired_bit"]:
            assigned_all_ok = False
    mechanical = {
        "stego_bytes": len(readback), "stego_sha256": sha256_bytes(readback),
        "same_byte_length_as_cover": len(cover_bytes) == len(readback),
        "stego_parsed_slices": len(stego_parser.slices), "stego_idr_display_indices": stego_idr_display,
        "eligible_sites_stego": len(stego_sites), "eligible_coordinates_identical": sites_identical,
        "assigned_sites": len(assignments), "assigned_sites_flipped": sum(a["flipped"] for a in assignments),
        "assigned_bits_all_correct": assigned_all_ok,
        "changed_byte_count": len(changed_positions), "changed_positions": changed_positions,
        "only_assigned_bytes_changed": only_assigned_bytes_changed,
    }

    # Positive recovery from the read-back stego only.
    packet_log_rows = []
    for p in packets:
        packet_log_rows.append({"direction": "sent", "packet_id": p["packet_id"], "profile": p["profile"],
                                "gop": p["gop"], "sender_counter": p["sender_counter"],
                                "plaintext_len": p["plaintext_len"], "packet_len": p["packet_len"],
                                "packet_hex": p["packet_hex"], "key_id": p["key_id"],
                                "first_site_index": p["first_choice_index"], "last_site_index": p["last_choice_index"],
                                "tag_bits": p["tag_bits"]})
    recovered_packets = {}
    for p, choices in zip(packets[:2], [groups[0][:240], groups[1][:240]]):
        bits = read_bits(stego_parser, choices)
        recovered_packets[p["packet_id"]] = packet_from_bits(bits)
    recovered_packets["stretch_gop1"] = packet_from_bits(read_bits(stego_parser, stretch_choices))
    recovery_rows = []
    positive_results = []
    primary_receiver = ReceiverSession(primary_key)
    for p in packets[:2]:
        before = primary_receiver.last_accepted_counter
        rec = recovered_packets[p["packet_id"]]
        returned = None
        exc = None
        try:
            returned = primary_receiver.decrypt(rec)
        except Exception as error:
            exc = exception_info(error)
        ok = p["packet_hex"] == rec.hex() and returned == p["plaintext_ascii"].encode("ascii") and exc is None
        positive_results.append({"packet_id": p["packet_id"], "profile": p["profile"],
                                 "packet_bits_match_sent": p["packet_hex"] == rec.hex(),
                                 "accepted": exc is None, "plaintext_exact": returned == p["plaintext_ascii"].encode("ascii"),
                                 "returned_len": len(returned) if isinstance(returned, bytes) else None,
                                 "counter_before": before, "counter_after": primary_receiver.last_accepted_counter,
                                 "pass": ok})
        recovery_rows.append({"event": "positive_" + p["packet_id"], "profile": p["profile"], "gop": p["gop"],
                              "accepted": exc is None, "returned_len": len(returned) if isinstance(returned, bytes) else "",
                              "plaintext_exact": returned == p["plaintext_ascii"].encode("ascii"),
                              "exception_class": exc["class"] if exc else "", "counter_before": before,
                              "counter_after": primary_receiver.last_accepted_counter, "pass": ok})
    stretch_receiver = ReceiverSession(stretch_key)
    rec = recovered_packets["stretch_gop1"]
    returned = None
    exc = None
    try:
        returned = stretch_receiver.decrypt(rec)
    except Exception as error:
        exc = exception_info(error)
    stretch_ok = stretch_item["packet_hex"] == rec.hex() and returned == stretch_pt and exc is None
    positive_results.append({"packet_id": "stretch_gop1", "profile": "stretch_64B_p128",
                             "packet_bits_match_sent": stretch_item["packet_hex"] == rec.hex(),
                             "accepted": exc is None, "plaintext_exact": returned == stretch_pt,
                             "returned_len": len(returned) if isinstance(returned, bytes) else None,
                             "counter_before": None, "counter_after": stretch_receiver.last_accepted_counter,
                             "pass": stretch_ok})
    recovery_rows.append({"event": "positive_stretch_gop1", "profile": "stretch_64B_p128", "gop": 1,
                          "accepted": exc is None, "returned_len": len(returned) if isinstance(returned, bytes) else "",
                          "plaintext_exact": returned == stretch_pt, "exception_class": exc["class"] if exc else "",
                          "counter_before": "", "counter_after": stretch_receiver.last_accepted_counter, "pass": stretch_ok})
    print(f"[positive] primary={sum(r['pass'] for r in positive_results[:2])}/2 stretch={stretch_ok}", flush=True)

    p0, p1 = bytes.fromhex(packets[0]["packet_hex"]), bytes.fromhex(packets[1]["packet_hex"])
    expected_exceptions = {
        "forged_tag": "AuthenticationError", "tampered_header": "PacketFormatError",
        "tampered_ciphertext": "AuthenticationError", "wrong_key": "AuthenticationError",
        "wrong_epoch": "AuthenticationError", "replay_immediate": "ReplayError", "replay_stale": "ReplayError",
    }
    negative_cases = []

    def record_negative(name: str, receiver: ReceiverSession, packet: bytes, prep=None) -> None:
        before = receiver.last_accepted_counter
        if prep is not None:
            prep(receiver)
            before = receiver.last_accepted_counter
        returned_value = None
        error_value = None
        try:
            returned_value = receiver.decrypt(packet)
        except Exception as error:
            error_value = exception_info(error)
        err_class = error_value["class"] if error_value else None
        ok = (err_class == expected_exceptions[name] and not isinstance(returned_value, bytes)
              and receiver.last_accepted_counter == before)
        negative_cases.append({"case": name, "expected_exception": expected_exceptions[name],
                               "actual_exception": error_value, "plaintext_returned": isinstance(returned_value, bytes),
                               "counter_before_attempt": before, "counter_after_attempt": receiver.last_accepted_counter,
                               "pass": ok})
        recovery_rows.append({"event": "negative_" + name, "profile": "primary_16B_p64", "gop": 0,
                              "accepted": False, "returned_len": "", "plaintext_exact": False,
                              "exception_class": err_class or "", "counter_before": before,
                              "counter_after": receiver.last_accepted_counter, "pass": ok})

    record_negative("forged_tag", ReceiverSession(primary_key), flip_bit(p0, 239))
    record_negative("tampered_header", ReceiverSession(primary_key), flip_bit(p0, 0))
    record_negative("tampered_ciphertext", ReceiverSession(primary_key), flip_bit(p1, 120))
    record_negative("wrong_key", ReceiverSession(wrong_key), p0)
    record_negative("wrong_epoch", ReceiverSession(wrong_epoch_key), p0)
    record_negative("replay_immediate", ReceiverSession(primary_key), p0, prep=lambda receiver: receiver.decrypt(p0))
    def accept_both(receiver: ReceiverSession) -> None:
        receiver.decrypt(p0)
        receiver.decrypt(p1)
    record_negative("replay_stale", ReceiverSession(primary_key), p0, prep=accept_both)
    for r in recovery_rows:
        if r["exception_class"]:
            packet_log_rows.append({"direction": "rejected", "packet_id": r["event"].replace("negative_", ""),
                                    "profile": r["profile"], "gop": r["gop"], "sender_counter": "",
                                    "plaintext_len": "", "packet_len": "", "packet_hex": "",
                                    "key_id": "", "first_site_index": "", "last_site_index": "",
                                    "tag_bits": ""})
    print(f"[negative] {sum(n['pass'] for n in negative_cases)}/{len(negative_cases)} expected controlled rejections", flush=True)

    # Decoder checks on both read-back cover and stego.
    ff_cover = ffmpeg_decode("cover", COVER)
    ff_stego = ffmpeg_decode("stego", STEGO)
    print(f"[decode] ffmpeg cover={ff_cover['clean']} stego={ff_stego['clean']}", flush=True)
    if OPENH264_EXE.exists() and OPENH264_DLL.exists():
        oh_cover = openh264_decode("cover", COVER)
        oh_stego = openh264_decode("stego", STEGO)
    else:
        oh_cover = {"clean": False, "error": "OpenH264 files missing"}
        oh_stego = {"clean": False, "error": "OpenH264 files missing"}
    print(f"[decode] openh264 cover={oh_cover['clean']} stego={oh_stego['clean']}", flush=True)

    passed = (structure_ok and mechanical["same_byte_length_as_cover"] and mechanical["eligible_coordinates_identical"]
              and mechanical["assigned_bits_all_correct"] and mechanical["only_assigned_bytes_changed"]
              and mechanical["stego_parsed_slices"] == FRAMES and mechanical["stego_idr_display_indices"] == [0, 900]
              and all(r["pass"] for r in positive_results) and all(n["pass"] for n in negative_cases)
              and ff_cover["clean"] and ff_stego["clean"] and oh_cover["clean"] and oh_stego["clean"])
    evidence = {
        "schema": "scss264.g7.demo.v1", "gate": "G7", "protocol": "docs/g7_demo_protocol.md",
        "protocol_sha256": sha256_file(PROTOCOL), "started_at_utc": STARTED_UTC, "completed_at_utc": now(),
        "verdict": "PASS" if passed else "FAIL", "scope_note": "Engineering demonstration at one 60 s 720p CAVLC clip only; does not reverse G4 or G5 FAIL or permit an overall pass claim.",
        "clip": {"path": "outputs/g7/cover/g7_telemetry_cover.h264", "bytes": len(cover_bytes),
                 "sha256": sha256_bytes(cover_bytes), "width": WIDTH, "height": HEIGHT, "fps": FPS,
                 "frames": FRAMES, "duration_seconds": 60.0, "preparation": "lossless Annex B concatenation of two frozen G2 v2 CAVLC covers",
                 "sources": source_records, "parsed_slices": len(parser.slices), "idr_display_indices": idr_display,
                 "idr_slice_indices": idr_indices, "parsed_sps": sps_list, "parsed_pps_entropy_modes": pps_modes,
                 "eligible_sites_by_gop": cover_capacity, "total_eligible_sites": sum(cover_capacity),
                 "structure_ok": structure_ok},
        "crypto_profile": {"primary": {"plaintext_bytes": 16, "tag_bits": 64, "packet_bytes": 30,
                            "key_id": primary_key.key_id, "epoch_hex": f"{primary_key.epoch:016x}", "sender_final_counter": primary_sender.next_counter},
                           "stretch": {"plaintext_bytes": 64, "tag_bits": 128, "packet_bytes": 86,
                            "key_id": stretch_key.key_id, "epoch_hex": f"{stretch_key.epoch:016x}", "sender_final_counter": stretch_sender.next_counter},
                           "key_material": "ephemeral random test keys generated with secrets; masters not persisted"},
        "placement": {"stego_path": "outputs/g7/stego/g7_telemetry.h264", **mechanical,
                      "stretch_gop0_status": "capacity_limited", "stretch_gop0_eligible_sites": cover_capacity[0],
                      "stretch_gop0_required_bits": 688},
        "packets": [{k: v for k, v in p.items() if k not in {"packet_hex"}} for p in packets],
        "positive": positive_results, "negative": negative_cases,
        "decoder_checks": {"ffmpeg": [ff_cover, ff_stego], "openh264": [oh_cover, oh_stego]},
        "command_log": COMMANDS, "elapsed_seconds": round(time.time() - started, 3),
    }
    write_json(EVIDENCE_DIR / "g7_demo_evidence.json", evidence)
    write_json(G7 / "manifest.json", {"schema": "scss264.g7.manifest.v1", "protocol": "docs/g7_demo_protocol.md",
               "protocol_sha256": evidence["protocol_sha256"], "cover": evidence["clip"], "stego": mechanical,
               "packet_log": "outputs/g7/logs/packet_log.csv", "recovery_log": "outputs/g7/logs/recovery_log.csv",
               "evidence": "outputs/g7/evidence/g7_demo_evidence.json"})
    with (LOG_DIR / "packet_log.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(packet_log_rows[0]))
        writer.writeheader(); writer.writerows(packet_log_rows)
    with (LOG_DIR / "recovery_log.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(recovery_rows[0]))
        writer.writeheader(); writer.writerows(recovery_rows)
    print(f"[result] G7 {evidence['verdict']} elapsed={evidence['elapsed_seconds']}s evidence={EVIDENCE_DIR / 'g7_demo_evidence.json'}", flush=True)
    return 0 if passed else 1


STARTED_UTC = now()

if __name__ == "__main__":
    raise SystemExit(main())
