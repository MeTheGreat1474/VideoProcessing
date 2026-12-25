"""Fetch the six frozen G2 source videos into outputs/g2/sources/.

This is a download-only helper. It never modifies an existing complete file.
Run with the project root as the working directory.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "outputs" / "g2" / "sources"
UVG = "https://ultravideo.fi/video/"
COMMONS = "https://upload.wikimedia.org/wikipedia/commons/"
SOURCES = {
    "uvg_bosphorus_1080p120.7z": UVG + "Bosphorus_1920x1080_120fps_420_8bit_YUV_RAW.7z",
    "uvg_honeybee_1080p120.7z": UVG + "HoneyBee_1920x1080_120fps_420_8bit_YUV_RAW.7z",
    "uvg_jockey_1080p120.7z": UVG + "Jockey_1920x1080_120fps_420_8bit_YUV_RAW.7z",
    "uvg_yacht_ride_1080p120.7z": UVG + "YachtRide_1920x1080_120fps_420_8bit_YUV_RAW.7z",
    "cctv_retail.webm": COMMONS + "7/77/HD_CCTV_Camera_video_3MP_4MP_iProx_CCTV_HDCCTVCameras.net_retail_store.webm",
    "cctv_residential.webm": COMMONS + "8/86/IProx_CCTV_Super_HD_IP_Security_Camera_For_Residential_Installation.webm",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(name: str, url: str) -> dict:
    target = DEST / name
    partial = target.with_suffix(target.suffix + ".part")
    if target.exists() and target.stat().st_size > 0:
        return {"name": name, "url": url, "bytes": target.stat().st_size,
                "sha256": sha256(target), "status": "already_present"}
    before = partial.stat().st_size if partial.exists() else 0
    headers = {"User-Agent": "SCSS264-g2-validation/0.1 (local research)"}
    if before:
        headers["Range"] = f"bytes={before}-"
    request = urllib.request.Request(url, headers=headers)
    started = time.time()
    with urllib.request.urlopen(request, timeout=120) as response:
        status = response.status
        if before and status != 206:
            print(f"[{name}] server ignored range; restarting", flush=True)
            mode, before = "wb", 0
        else:
            mode = "ab" if before else "wb"
        expected = int(response.headers.get("Content-Length", "0"))
        with partial.open(mode) as sink:
            while True:
                chunk = response.read(4 * 1024 * 1024)
                if not chunk:
                    break
                sink.write(chunk)
        print(f"[{name}] HTTP {status}, {expected} bytes this response, "
              f"{time.time() - started:.1f}s", flush=True)
    size = partial.stat().st_size
    if expected and size != before + expected:
        raise RuntimeError(f"{name}: incomplete ({size}, expected {before + expected})")
    partial.replace(target)
    return {"name": name, "url": url, "bytes": size, "sha256": sha256(target),
            "status": "downloaded"}


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    selected = sys.argv[1:] or list(SOURCES)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(fetch, name, SOURCES[name]): name for name in selected}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                results.append(future.result())
            except Exception as error:
                print(f"[{name}] FAILED: {error}", flush=True)
                raise
    results.sort(key=lambda row: row["name"])
    provenance = ROOT / "outputs" / "g2" / "evidence" / "source_hashes.json"
    provenance.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    for row in results:
        print(f"{row['sha256']}  {row['bytes']:>12}  {row['name']}  [{row['status']}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
