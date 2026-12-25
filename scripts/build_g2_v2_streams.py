"""Build the G2 protocol-v2 streams (CCTV interval lengthened to 30 s).

Run from the project root after the v1 build:
    PYTHONPATH=.tools/pydeps python scripts/build_g2_v2_streams.py

The two CCTV clips are the only clips re-encoded. Their only setting change is
keyint=min-keyint=900 instead of 150. The four 5 s UVG streams are inherited
byte-for-byte from the v1 evidence and hash-checked. The v1 outputs are never
modified. This is the permitted failure-action pivot from docs/g2_protocol_v2.md.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if (ROOT / ".tools" / "pydeps").is_dir():
    sys.path.insert(0, str(ROOT / ".tools" / "pydeps"))
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.cavlc import CavlcParser  # noqa: E402


SOURCES = ROOT / "outputs" / "g2" / "sources"
V1 = ROOT / "outputs" / "g2"
G2 = ROOT / "outputs" / "g2_v2"
STREAMS = G2 / "streams"
WORK = G2 / "work"
EVIDENCE = G2 / "evidence"
LOG = EVIDENCE / "logs"
FFMPEG = "ffmpeg"
FFPROBE = "ffprobe"
KEYINT = 900
X264_PARAMS = (
    "keyint=900:min-keyint=900:scenecut=0:open-gop=0:cabac=0:repeat-headers=1"
)
COMMON_OUTPUT = [
    "-an", "-sn", "-dn", "-c:v", "libx264", "-preset", "medium", "-crf", "23",
    "-profile:v", "main", "-level:v", "4.0", "-pix_fmt", "yuv420p",
    "-threads", "1", "-x264-params", X264_PARAMS, "-f", "h264",
]

# The only two clips changed by protocol v2. Their source window is still the
# frozen first 30 s / 900 frames; only the IDR interval changes.
CLIPS = [
    dict(name="cctv_retail_720p", kind="cctv", source="cctv_retail.webm",
         src_w=1270, src_h=720, width=1280, height=720, frames=900,
         scene="Retail shop CCTV sample, first 30 s at 30 fps, scaled 720p",
         licence="Public domain (Wikimedia Commons); HDCCTV Cameras"),
    dict(name="cctv_residential_720p", kind="cctv", source="cctv_residential.webm",
         src_w=2304, src_h=1296, width=1280, height=720, frames=900,
         scene="Residential outdoor CCTV sample, first 30 s at 30 fps, scaled 720p",
         licence="Public domain (Wikimedia Commons); HDCCTV Cameras"),
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(command: list[str], log_name: str) -> None:
    result = subprocess.run(
        command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace", check=False,
    )
    (LOG / log_name).write_text(
        "$ " + subprocess.list2cmdline(command) + "\n" + result.stdout,
        encoding="utf-8",
    )
    if result.returncode:
        raise RuntimeError(f"{log_name}: exit {result.returncode}\n{result.stdout[-3000:]}")


def probe(stream: Path) -> dict:
    result = subprocess.run(
        [FFPROBE, "-v", "error", "-count_frames", "-select_streams", "v:0",
         "-show_entries",
         "stream=codec_name,profile,level,width,height,pix_fmt,r_frame_rate,avg_frame_rate,"
         "nb_frames,nb_read_frames,field_order,has_b_frames,refs",
         "-of", "json", str(stream)],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", check=True,
    )
    return json.loads(result.stdout)["streams"][0]


def main() -> int:
    for directory in (STREAMS, WORK, EVIDENCE, LOG):
        directory.mkdir(parents=True, exist_ok=True)
    records = []
    for clip in CLIPS:
        started = time.time()
        source = SOURCES / clip["source"]
        if not source.exists():
            raise FileNotFoundError(source)
        name = clip["name"]
        output = STREAMS / (name + ".h264")
        vf_parts = ["fps=30"]
        if clip["kind"] == "uvg":
            raw_dir = WORK / name
            raw_dir.mkdir(parents=True, exist_ok=True)
            from py7zr import SevenZipFile
            with SevenZipFile(source, "r") as archive:
                members = [n for n in archive.getnames() if n.lower().endswith(".yuv")]
                if len(members) != 1:
                    raise RuntimeError(f"{source}: expected one YUV member, found {members}")
                member = members[0]
                raw_path = raw_dir / Path(member).name
                if not raw_path.exists():
                    print(f"[{name}] extracting {member} ...", flush=True)
                    archive.extract(targets=[member], path=raw_dir)
                expected_raw = clip["src_w"] * clip["src_h"] * 3 // 2 * 600
                if raw_path.stat().st_size != expected_raw:
                    raise RuntimeError(f"{raw_path}: {raw_path.stat().st_size} != {expected_raw}")
            input_args = ["-f", "rawvideo", "-pix_fmt", "yuv420p", "-s",
                          f"{clip['src_w']}x{clip['src_h']}", "-r", "120", "-i", str(raw_path)]
            vf_parts += ["trim=end_frame=150", "setpts=PTS-STARTPTS"]
        else:
            raw_path = None
            input_args = ["-i", str(source)]
            vf_parts += ["trim=end_frame=900", "setpts=PTS-STARTPTS"]
        if (clip["src_w"], clip["src_h"]) != (clip["width"], clip["height"]):
            vf_parts.append(f"scale={clip['width']}:{clip['height']}:flags=lanczos")
        vf = ",".join(vf_parts)
        encode_command = [
            FFMPEG, "-hide_banner", "-y", "-loglevel", "warning", *input_args,
            "-map", "0:v:0", "-vf", vf, "-frames:v", str(clip["frames"]), *COMMON_OUTPUT,
            str(output),
        ]
        print(f"[{name}] encoding {clip['width']}x{clip['height']} x {clip['frames']} frames ...", flush=True)
        run(encode_command, "encode_" + name + ".log")
        if raw_path is not None:
            raw_path.unlink()
            try:
                raw_dir.rmdir()
            except OSError:
                pass
        data = output.read_bytes()
        parser = CavlcParser.parse(data)
        pps_values = list(parser.pps_by_id.values())
        sps_values = list(parser.sps_by_id.values())
        if not all(pps.entropy_coding_mode == 0 for pps in pps_values):
            raise RuntimeError(f"{name}: not CAVLC")
        if not any(sps.width == clip["width"] and sps.height == clip["height"] for sps in sps_values):
            raise RuntimeError(f"{name}: unexpected SPS geometry {sps_values}")
        if not any(sps.profile_idc == 77 for sps in sps_values):
            raise RuntimeError(f"{name}: not Main profile")
        first_slice = parser.slices[0] if parser.slices else None
        if first_slice is None or not first_slice.is_idr:
            raise RuntimeError(f"{name}: first access unit is not IDR")
        if len(parser.slices) != clip["frames"]:
            raise RuntimeError(f"{name}: parsed slices {len(parser.slices)} != {clip['frames']}")
        stream_probe = probe(output)
        if int(stream_probe.get("nb_read_frames", 0)) != clip["frames"]:
            raise RuntimeError(f"{name}: decoded frames {stream_probe} != {clip['frames']}")
        idr_indices = [s.display_index for s in parser.slices if s.is_idr]
        record = {
            **clip,
            "gop_frames": KEYINT,
            "source_sha256": sha256(source), "source_bytes": source.stat().st_size,
            "output_bytes": output.stat().st_size, "output_sha256": sha256(output),
            "vf": vf, "x264_params": X264_PARAMS, "ffmpeg_encode_command": encode_command,
            "ffprobe": stream_probe,
            "parsed_slices": len(parser.slices),
            "parsed_sps": [sps.__dict__ for sps in sps_values],
            "parsed_pps": [pps.__dict__ for pps in pps_values],
            "idr_display_indices": idr_indices,
            "elapsed_seconds": round(time.time() - started, 3),
        }
        records.append(record)
        manifest_path = EVIDENCE / "build_manifest.json"
        manifest_path.write_text(json.dumps(
            {"schema": "scss264.g2.v2.build", "clips": records}, indent=2) + "\n",
            encoding="utf-8")
        print(f"[{name}] {output.stat().st_size} bytes, {len(parser.slices)} frames, "
              f"IDRs at {idr_indices}, {record['elapsed_seconds']}s", flush=True)
    # Inherit the four UVG streams unchanged. Copying them into the v2 folder
    # makes the v2 measurement self-contained; hashes must match v1 exactly.
    v1_manifest_path = V1 / "evidence" / "build_manifest.json"
    v1_manifest = json.loads(v1_manifest_path.read_text(encoding="utf-8"))
    inherited_input = [r for r in v1_manifest["clips"] if r["kind"] == "uvg"]
    if len(inherited_input) != 4:
        raise RuntimeError(f"expected four v1 UVG records, got {len(inherited_input)}")
    inherited = []
    for old in inherited_input:
        old_path = V1 / "streams" / (old["name"] + ".h264")
        new_path = STREAMS / old_path.name
        shutil.copyfile(old_path, new_path)
        if sha256(new_path) != old["output_sha256"]:
            raise RuntimeError(f"{old['name']}: inherited stream hash mismatch")
        inherited.append({**old, "gop_frames": 150,
                          "inherited_from": "outputs/g2/evidence/build_manifest.json"})

    path = EVIDENCE / "build_manifest.json"
    path.write_text(json.dumps({
        "schema": "scss264.g2.v2.build",
        "protocol": "docs/g2_protocol_v2.md",
        "inherited_v1_manifest_sha256": sha256(v1_manifest_path),
        "clips": inherited + records,
    }, indent=2) + "\n", encoding="utf-8")
    # Record the hash beside the manifest, not as a field inside it.
    (EVIDENCE / "build_manifest.sha256").write_text(sha256(path) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
