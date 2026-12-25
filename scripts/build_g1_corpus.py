#!/usr/bin/env python3
"""Build the frozen G1 corpus of 20 mixed H.264/CAVLC streams.

Six clips are re-encoded from the downloaded CC-BY Big Buck Bunny sampler;
fourteen come from moving synthetic sources.  Every clip is Main profile,
CAVLC, yuv420p, single-slice, with non-reference B pictures.  The corpus
manifest records hashes, parser counts, eligible carrier counts, and a
deterministic all-carrier payload for each stream.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from videoprocessing.carrier import eligible_sites  # noqa: E402
from videoprocessing.cavlc import CavlcParser  # noqa: E402

CORPUS = ROOT / "outputs" / "g1" / "corpus" / "streams"
STOCK = ROOT / "outputs" / "g1" / "bbb_360_10s_1MB.mp4"
FFMPEG = shutil.which("ffmpeg") or "ffmpeg"
MIN_ELIGIBLE = 128


def spec(
    name: str,
    source: str,
    *,
    source_kind: str = "synthetic",
    stock_ss: float | None = None,
    stock_duration: float | None = None,
    frames: int | None = None,
    fps: int | None = None,
    size: str | None = None,
    filters: str | None = None,
    crf: int,
    bframes: int,
    refs: int,
    keyint: int,
    weightp: int = 2,
    weightb: int = 1,
    extra: str = "",
    scale: str | None = None,
) -> dict:
    return {
        "name": name,
        "source_kind": source_kind,
        "source": source,
        "stock_ss": stock_ss,
        "stock_duration": stock_duration,
        "frames": frames,
        "fps": fps,
        "size": size,
        "filters": filters,
        "scale": scale,
        "crf": crf,
        "bframes": bframes,
        "refs": refs,
        "keyint": keyint,
        "weightp": weightp,
        "weightb": weightb,
        "extra": extra,
    }


SPECS = [
    # 6 clips re-encoded from six scenes of the CC-BY stock clip.
    spec("bbb_scene1_ref2_crf18", "", source_kind="stock", stock_ss=0.4, stock_duration=0.85, fps=15, size="320x180", scale="320:180", crf=18, bframes=2, refs=2, keyint=12),
    spec("bbb_scene2_ref2_crf17", "", source_kind="stock", stock_ss=2.0, stock_duration=1.1, fps=15, size="320x180", scale="320:180", crf=17, bframes=3, refs=2, keyint=10, weightp=0),
    spec("bbb_scene3_ref2_crf17", "", source_kind="stock", stock_ss=4.2, stock_duration=1.1, fps=18, size="320x180", scale="320:180", crf=17, bframes=3, refs=2, keyint=8, weightp=1, weightb=0),
    spec("bbb_scene4_ref3_crf17", "", source_kind="stock", stock_ss=5.5, stock_duration=1.1, fps=15, size="320x180", scale="320:180", crf=17, bframes=2, refs=3, keyint=15, extra=":deblock=-2,1"),
    spec("bbb_scene5_ref2_crf16", "", source_kind="stock", stock_ss=6.8, stock_duration=1.1, fps=15, size="256x144", scale="256:144", crf=16, bframes=3, refs=2, keyint=10),
    spec("bbb_scene6_ref3_crf19", "", source_kind="stock", stock_ss=8.0, stock_duration=0.95, fps=12, size="288x162", scale="288:162", crf=19, bframes=2, refs=3, keyint=12),

    # 14 synthetic streams: moving patterns, noise, fractals, cellular art.
    spec("testsrc2_moving_crf22", "testsrc2=size=160x96:rate=18", frames=24, crf=22, bframes=3, refs=2, keyint=12),
    spec("smptebars_noise_crf26", "smptebars=size=160x120:rate=15,noise=alls=18:allf=t:all_seed=2641:c1_seed=2641:c2_seed=2641", frames=20, crf=26, bframes=2, refs=1, keyint=10, weightp=0),
    spec("testsrc_noise_crf20", "testsrc=size=128x96:rate=20,noise=alls=14:allf=t:all_seed=2642:c1_seed=2642:c2_seed=2642", frames=20, crf=20, bframes=4, refs=2, keyint=8, weightp=1),
    spec("mandelbrot_crf23", "mandelbrot=size=160x120:rate=15:maxiter=30", frames=18, crf=23, bframes=3, refs=1, keyint=9),
    spec("testsrc2_hue_blur_crf21", "testsrc2=size=192x108:rate=12", frames=18, crf=21, bframes=3, refs=2, keyint=10, filters="hue=h=20*t:s=0.8,gblur=sigma=0.8,format=yuv420p"),
    spec("testsrc2_vignette_crf22", "testsrc2=size=160x120:rate=15", frames=24, crf=22, bframes=2, refs=2, keyint=8, filters="vignette=angle=PI/4,noise=alls=6:allf=t:all_seed=2644:c1_seed=2644:c2_seed=2644,format=yuv420p"),
    spec("life_moving_crf22", "life=size=160x120:rate=12:mold=10:ratio=0.1:seed=2645,noise=alls=8:allf=t:all_seed=2645:c1_seed=2645:c2_seed=2645", frames=18, crf=22, bframes=3, refs=2, keyint=8),
    spec("rgbtestsrc_rotating_crf27", "rgbtestsrc=size=160x120:rate=15,rotate=0.25*t,noise=alls=12:allf=t:all_seed=2646:c1_seed=2646:c2_seed=2646", frames=20, crf=27, bframes=2, refs=1, keyint=10, weightp=1),
    spec("yuvtestsrc_noise_crf21", "yuvtestsrc=size=160x96:rate=18,noise=alls=14:allf=t:all_seed=2647:c1_seed=2647:c2_seed=2647", frames=20, crf=21, bframes=3, refs=2, keyint=12),
    spec("geq_waves_crf14", "nullsrc=size=256x144:rate=15,geq=lum='128+90*sin(2*PI*(X/(W/3)+T))':cb='128+40*cos(2*PI*(Y/(H/2)+T*0.5))':cr='128+40*sin(2*PI*((X+Y)/W+T*0.7))'", frames=24, crf=14, bframes=2, refs=2, keyint=9, weightp=0),
    spec("testsrc2_blurred_crf21", "testsrc2=size=144x80:rate=24,boxblur=1:1", frames=28, crf=21, bframes=3, refs=1, keyint=8, weightb=0),
    spec("testsrc2_edges_crf17", "testsrc2=size=176x144:rate=20,edgedetect=low=0.1:high=0.3", frames=20, crf=17, bframes=2, refs=3, keyint=10),
    spec("smptehdbars_motion_crf23", "smptehdbars=size=176x96:rate=16,rotate=0.08*t,noise=alls=20:allf=t:all_seed=2648:c1_seed=2648:c2_seed=2648", frames=24, crf=23, bframes=4, refs=1, keyint=10, weightp=1),
    spec("testsrc2_fast_crf19", "testsrc2=size=160x96:rate=24", frames=28, crf=19, bframes=2, refs=3, keyint=14, weightp=2, weightb=1),
]


def command_for(item: dict, output: Path) -> list[str]:
    cmd = [FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin", "-y"]
    if item["source_kind"] == "stock":
        cmd += ["-ss", str(item["stock_ss"]), "-i", str(STOCK), "-t", str(item["stock_duration"]), "-vf"]
        chain = [f"fps={item['fps']}", f"scale={item['scale']}:flags=bicubic"]
        if item["filters"]:
            chain.append(item["filters"])
        chain.append("format=yuv420p")
        cmd.append(",".join(chain))
    else:
        cmd += ["-f", "lavfi", "-i", item["source"]]
        if item["filters"]:
            cmd += ["-vf", item["filters"]]
        cmd += ["-frames:v", str(item["frames"]), "-pix_fmt", "yuv420p"]
    params = (
        "cabac=0:b-adapt=0:b-pyramid=normal:"
        f"bframes={item['bframes']}:ref={item['refs']}:keyint={item['keyint']}:"
        f"min-keyint={item['keyint']}:scenecut=0:weightp={item['weightp']}:"
        f"weightb={item['weightb']}:threads=1{item['extra']}"
    )
    cmd += [
        "-c:v", "libx264", "-profile:v", "main", "-pix_fmt", "yuv420p",
        "-x264-params", params, "-crf", str(item["crf"]), "-an",
        "-fflags", "+bitexact", "-flags:v", "+bitexact", "-f", "h264", str(output),
    ]
    return cmd


def payload_bits(name: str, count: int) -> str:
    """Expand a labelled SHA-256 stream into one ASCII bit per carrier."""
    chunks: list[str] = []
    counter = 0
    while sum(map(len, chunks)) < count:
        digest = hashlib.sha256(f"SCSS-264 G1 all-carrier payload|{name}|{counter}".encode()).digest()
        chunks.append("".join(f"{byte:08b}" for byte in digest))
        counter += 1
    return "".join(chunks)[:count]


def main() -> int:
    if not STOCK.exists():
        raise SystemExit(f"missing stock source: {STOCK}")
    if len(SPECS) != 20 or len({s['name'] for s in SPECS}) != 20:
        raise SystemExit("the G1 corpus needs exactly 20 uniquely named streams")
    CORPUS.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema": "scss264.g1.corpus.v1",
        "stock": {
            "path": str(STOCK.relative_to(ROOT)).replace("\\", "/"),
            "url": "https://test-videos.co.uk/vids/bigbuckbunny/mp4/h264/360/Big_Buck_Bunny_360_10s_1MB.mp4",
            "attribution": "Big Buck Bunny, Blender Foundation, CC-BY 3.0",
            "sha256": hashlib.sha256(STOCK.read_bytes()).hexdigest(),
        },
        "ffmpeg_version": subprocess.run([FFMPEG, "-version"], capture_output=True, text=True, check=True).stdout.splitlines()[0],
        "streams": [],
    }
    failures: list[str] = []
    for item in SPECS:
        name = item["name"]
        output = CORPUS / f"{name}.h264"
        cmd = command_for(item, output)
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode:
            print(f"ENCODE FAILED {name}: {proc.stderr}", file=sys.stderr)
            return 1
        data = output.read_bytes()
        parser = CavlcParser.parse(data)
        slices = parser.slices
        nonref = [s for s in slices if s.is_nonref_b]
        eligible = eligible_sites(parser)
        counts = dict(sorted(Counter(s.slice_type_name for s in slices).items()))
        if not nonref:
            failures.append(f"{name}: no non-ref B")
            print(f"NO NONREF B: {name}", file=sys.stderr)
            continue
        if len(eligible) < MIN_ELIGIBLE:
            failures.append(f"{name}: capacity {len(eligible)}")
            print(f"LOW CAPACITY {name}: {len(eligible)} < {MIN_ELIGIBLE}", file=sys.stderr)
            continue
        if any(pps.entropy_coding_mode != 0 for pps in parser.pps_by_id.values()):
            print(f"NOT CAVLC: {name}", file=sys.stderr)
            return 1
        bits = payload_bits(name, len(eligible))
        sps = next(iter(parser.sps_by_id.values()))
        entry = dict(item)
        entry.update({
            "path": str(output.relative_to(ROOT)).replace("\\", "/"),
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "width": sps.width,
            "height": sps.height,
            "frame_count": len(slices),
            "nal_count": len(parser.nals),
            "slice_counts": counts,
            "nonref_b_count": len(nonref),
            "nonref_b_display_indices": sorted(s.display_index for s in nonref),
            "raw_carrier_sites": len(parser.sites),
            "eligible_sites": len(eligible),
            "eligible_categories": dict(sorted(Counter(s.category for s in eligible).items())),
            "payload_bits": bits,
            "payload_sha256": hashlib.sha256(bits.encode()).hexdigest(),
        })
        manifest["streams"].append(entry)
        print(f"{name:30} {len(data):7} B  frames={len(slices):2}  {counts}  nonrefB={len(nonref):2}  eligible={len(eligible):4}")
    (CORPUS.parent / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if failures:
        print("CORPUS INCOMPLETE: " + "; ".join(failures), file=sys.stderr)
        return 1
    print(f"wrote {CORPUS.parent / 'manifest.json'} with {len(manifest['streams'])} frozen streams")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
