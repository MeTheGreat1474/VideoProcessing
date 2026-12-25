# G2 capacity gate — measurement protocol (frozen before counting)

**Gate:** G2 from the SCSS-264 feasibility report and prototype validation plan.
The only question here is how many EBSP-safe trailing-sign carrier sites exist
in ordinary CAVLC video, per IDR interval. Cryptography remains separate.

## Frozen design

- **Primary sample:** six clips, one stream per clip.
  - Two natural UVG scenes at their native 1920×1080: **Bosphorus** and
    **HoneyBee**.
  - Two different natural UVG scenes downscaled from 1920×1080 to 1280×720
    with FFmpeg's Lanczos scaler: **Jockey** and **YachtRide**. They are the
    720p part of the sample and are not independent of their UVG parents, but
    those parents are not among the two native-1080p clips.
  - Two everyday surveillance-camera samples published as public domain on
    Wikimedia Commons: a retail shop camera and a residential outdoor camera.
    These are the surveillance-like part of the sample, not claims about a
    particular CCTV deployment.
- **Source window:** all seven UVG sequences are 5 s at 120 fps; only the
  first 150 ticks at 30 fps are encoded (5 s). Their original YUV data is used
  directly. The two CCTV sources are longer than 30 s; use their first 30 s
  at 30 fps (900 frames), with no manual scene selection.
- **Common frame clock:** 30 fps, 8-bit 4:2:0, progressive. UVG 120→30 fps
  decimation drops three of every four source frames. If a CCTV source is
  not already 30 fps, FFmpeg's `fps=30` filter resamples it; the filter chain
  is recorded in the manifests. Both CCTV samples are scaled to 1280×720
  with Lanczos so the whole matrix fits the frozen Main@L4.0 setting. This
  normalises the test resolution; it does not alter the scenes.
- **Selected GOP:** 150 frames = **5 s at 30 fps**, repeated for every clip.
  This is shorter than the report's illustrative 10 s example, so it is a
  deliberately conservative first test of the same ≥240-bit criterion. The
  four UVG clips contain one complete interval each and the two 30 s CCTV
  clips contain two complete intervals each. All IDR intervals, including
  any shorter final interval, are reported separately.
- **Encoder:** FFmpeg 6.1.1 with libx264, `-preset medium -crf 23
  -profile:v main -level:v 4.0 -pix_fmt yuv420p -threads 1`, and only these
  explicit x264 controls: `keyint=150:min-keyint=150:scenecut=0:open-gop=0:
  cabac=0:repeat-headers=1`. Main profile plus `cabac=0` forces CAVLC; one
  encoder thread avoids slice threading and all streams are verified to be
  single-slice. No custom matrices, zones, noise injection, filler, or
  rate-control tuning. CRF 23 is a common quality point, not selected to
  maximise carrier sites.
- **Carrier:** existing G1 definition. A raw site is a non-zero trailing ±1
  level in a non-reference B slice. `eligible_sites()` additionally requires
  the current EBSP byte's low nibble to be `0` or `8` and the byte's high
  nibble to be non-zero; that whole byte class is symmetric and stable under
  sign flips. `raw_sites` and eligible counts by block type are both recorded.
- **Counting:** parse each Annex B access unit with the validated
  `videoprocessing.cavlc` parser. Group sites by IDR interval, and verify the
  stream decodes cleanly with FFmpeg and OpenH264. No payload is embedded for
  G2. The capacity of an interval is its number of eligible sites; capacity
  in 30-byte/240-bit packets is `floor(capacity / 240)`, reported as a
  diagnostic rather than a guarantee of successful authentication.

## Pass, stretch, and failure rule

- **Pass:** every selected IDR interval has at least **240** eligible sites
  (one 16-byte plaintext packet with the default 64-bit tag = 30 bytes on the
  wire). The result also reports the observed distribution; a single pass
  value does not imply every future clip is safe.
- **Stretch:** intervals with at least **688** sites can hold the largest
  prototype packet (64-byte plaintext plus 128-bit tag = 86 bytes).
- **If the gate fails:** record every failing interval before changing
  anything. Apply the plan/report ladder only: lengthen the selected interval
  (larger GOP in frames), and/or lower the payload to the minimum 16 bytes
  with 64-bit tag (already the 240-bit pass threshold). If 240 bits still
  cannot be found in 30 s of ordinary content, record STOP as the report
  requires. Any such change is a new, separately dated protocol revision,
  not a silent retune of CRF or thresholds.

## Sources and attribution

UVG (Ultra Video Group), https://ultravideo.fi/dataset.html — CC BY-NC,
non-commercial research use; Mercat, Viitanen and Vanne, "UVG dataset:
50/120fps 4K videos for encoding, delivery and streaming test", ACM MMSys
2020. Raw sequence downloads:

- https://ultravideo.fi/video/Bosphorus_1920x1080_120fps_420_8bit_YUV_RAW.7z
- https://ultravideo.fi/video/HoneyBee_1920x1080_120fps_420_8bit_YUV_RAW.7z
- https://ultravideo.fi/video/Jockey_1920x1080_120fps_420_8bit_YUV_RAW.7z
- https://ultravideo.fi/video/YachtRide_1920x1080_120fps_420_8bit_YUV_RAW.7z

CCTV samples, Wikimedia Commons, marked **Public domain**, retrieved
2026-12-24. Camera/footage credit as listed on Commons:

- "HD CCTV Camera video 3MP 4MP iProx CCTV HDCCTVCameras.net retail store",
  artist HDCCTV Cameras. Commons page:
  https://commons.wikimedia.org/wiki/File:HD_CCTV_Camera_video_3MP_4MP_iProx_CCTV_HDCCTVCameras.net_retail_store.webm
- "IProx CCTV Super HD IP Security Camera For Residential Installation",
  artist HDCCTV Cameras. Commons page:
  https://commons.wikimedia.org/wiki/File:IProx_CCTV_Super_HD_IP_Security_Camera_For_Residential_Installation.webm

Both are public-domain product demonstration footage of ordinary interiors
and outdoor areas, chosen over Commons' many CCTV recordings of crimes or
disasters because benign everyday scenes are the intended test content.
Source URLs, byte sizes and SHA-256 values are recorded in
`outputs/g2/evidence/source_hashes.json`. UVG's non-commercial licence applies
to its raw sequences and derived encoded streams; this is local feasibility
research, not a redistribution or commercial-use grant.

## Evidence to retain

- `scripts/build_g2_streams.py` and `outputs/g2/evidence/build_manifest.json`
- `scripts/measure_g2.py` and `outputs/g2/evidence/g2_capacity.json`
- decoder logs under `outputs/g2/evidence/logs/`
- a gate report `docs/g2_capacity_report.md` with every interval and the
  verdict. The raw UVG YUV files and archives are working data, not project
  deliverables, and may be removed once stream hashes and results are saved.
