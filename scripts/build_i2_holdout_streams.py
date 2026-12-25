#!/usr/bin/env python3
"""Encode the independently sourced I2 confirmation covers before labelling."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402

TOOLS = Path("C:/Users/ahmad/AppData/Local/Temp/vp_holdout")
OUT = ROOT / "outputs" / "i2_adaptive" / "holdout"
STREAMS = OUT / "streams"
EVIDENCE = OUT / "evidence"
BASE_URL = "https://media.xiph.org/video/derf/y4m/"
CLIPS = [
    "park_joy_420_720p50.y4m",
    "720p50_mobcal_ter.y4m",
    "720p50_parkrun_ter.y4m",
    "720p50_shields_ter.y4m",
    "720p5994_stockholm_ter.y4m",
    "old_town_cross_420_720p50.y4m",
]
X264 = "keyint=900:min-keyint=900:scenecut=0:open-gop=0:cabac=0:repeat-headers=1"


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    STREAMS.mkdir(parents=True, exist_ok=True)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    records = []
    for index, filename in enumerate(CLIPS):
        source = TOOLS / filename
        if not source.is_file():
            raise FileNotFoundError(source)
        output = STREAMS / (source.stem + ".h264")
        command = [
            "ffmpeg", "-y", "-v", "error", "-i", str(source), "-map", "0:v:0",
            "-an", "-sn", "-dn", "-c:v", "libx264", "-preset", "medium",
            "-crf", "23", "-profile:v", "main", "-level:v", "4.0",
            "-pix_fmt", "yuv420p", "-threads", "1", "-x264-params", X264,
            "-f", "h264", str(output),
        ]
        print(f"[{index + 1}/{len(CLIPS)}] encoding {filename}", flush=True)
        subprocess.run(command, check=True)
        parser = CavlcParser.parse(output.read_bytes())
        record = {
            "clip": output.stem,
            "source_filename": filename,
            "source_url": BASE_URL + filename,
            "source_sha256": sha(source),
            "source_bytes": source.stat().st_size,
            "stream": str(output.relative_to(ROOT)).replace("\\", "/"),
            "stream_sha256": sha(output),
            "stream_bytes": output.stat().st_size,
            "frames": len(parser.slices),
            "eligible_sites": len(eligible_sites(parser)),
            "encoder": command,
        }
        records.append(record)
        (EVIDENCE / "holdout_build_manifest.partial.json").write_text(
            json.dumps({"records": records}, indent=2) + "\n"
        )
        print(f"  frames={record['frames']} eligible={record['eligible_sites']}", flush=True)
    result = {
        "schema": "scss264.i2.holdout_build_manifest.v1",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "note": "Covers encoded before adaptive labelling; source files are external and not committed.",
        "records": records,
    }
    (EVIDENCE / "holdout_build_manifest.json").write_text(json.dumps(result, indent=2) + "\n")
    (EVIDENCE / "holdout_build_manifest.partial.json").unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
