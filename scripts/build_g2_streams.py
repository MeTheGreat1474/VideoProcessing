"""Encode the six frozen G2 clips to single-slice Main/CAVLC H.264.

Run from the project root after fetch_g2_sources.py:
    PYTHONPATH=.tools/pydeps python scripts/build_g2_streams.py

The script records exact commands, source/stream hashes and parsed encoder
geometry in outputs/g2/evidence/build_manifest.json. It is deterministic for
the pinned FFmpeg/libx264 build and single-threaded encode settings.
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
STREAMS = ROOT / "outputs" / "g2" / "streams"
WORK = ROOT / "outputs" / "g2" / "work"
EVIDENCE = ROOT / "outputs" / "g2" / "evidence"
LOG = EVIDENCE / "logs"
FFMPEG = "ffmpeg"
FFPROBE = "ffprobe"
KEYINT = 150
X264_PARAMS = (
    "keyint=150:min-keyint=150:scenecut=0:open-gop=0:cabac=0:repeat-headers=1"
)
COMMON_OUTPUT = [
    "-an", "-sn", "-dn", "-c:v", "libx264", "-preset", "medium", "-crf", "23",
    "-profile:v", "main", "-level:v", "4.0", "-pix_fmt", "yuv420p",
    "-threads", "1", "-x264-params", X264_PARAMS, "-f", "h264",
]

# kind, archive/source file, raw frame geometry, output geometry, output frames
CLIPS = [
    dict(name="uvg_bosphorus_1080p", kind="uvg", source="uvg_bosphorus_1080p120.7z",
         src_w=1920, src_h=1080, width=1920, height=1080, frames=150,
         scene="UVG Bosphorus natural 1080p at 120 fps", licence="CC BY-NC (UVG)"),
    dict(name="uvg_honeybee_1080p", kind="uvg", source="uvg_honeybee_1080p120.7z",
         src_w=1920, src_h=1080, width=1920, height=1080, frames=150,
         scene="UVG HoneyBee natural 1080p at 120 fps", licence="CC BY-NC (UVG)"),
    dict(name="uvg_jockey_720p", kind="uvg", source="uvg_jockey_1080p120.7z",
         src_w=1920, src_h=1080, width=1280, height=720, frames=150,
         scene="UVG Jockey natural 1080p at 120 fps, downscaled 720p", licence="CC BY-NC (UVG)"),
    dict(name="uvg_yacht_ride_720p", kind="uvg", source="uvg_yacht_ride_1080p120.7z",
         src_w=1920, src_h=1080, width=1280, height=720, frames=150,
         scene="UVG YachtRide natural 1080p at 120 fps, downscaled 720p", licence="CC BY-NC (UVG)"),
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
            {"schema": "scss264.g2.build.v1", "clips": records}, indent=2) + "\n",
            encoding="utf-8")
        print(f"[{name}] {output.stat().st_size} bytes, {len(parser.slices)} frames, "
              f"IDRs at {idr_indices}, {record['elapsed_seconds']}s", flush=True)
    path = EVIDENCE / "build_manifest.json"
    # Record the hash beside the manifest, not as a field inside it.
    (EVIDENCE / "build_manifest.sha256").write_text(sha256(path) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
