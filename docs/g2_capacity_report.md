# G2 — EBSP-safe capacity on ordinary video

**Verdict: PASS after the permitted interval-length pivot. The primary test
FAILED and remains part of the result.** The primary design asked for 240
eligible sites in every 5 s IDR interval. Ten of sixteen intervals met that
floor; all six 5 s intervals of the ordinary retail camera clip had only
23–83 sites. The protocol allowed one response: lengthen the interval. The
pre-registered revision kept every source and encoder quality setting, made
the two 30 s CCTV intervals 30 s long, and inherited the four UVG streams
byte-for-byte. All six revised intervals contain at least 240 sites. The
retail clip contains 298, so the default floor is reached but the 688-site
stretch target is not.

This gate measures capacity only. No payload was embedded, no encryption was
combined with the carrier, and no claim about visual transparency or
undetectability follows from this report.

## 1. Inputs and measurement

The frozen sample contains six clips: four natural UVG scenes and two
surveillance-camera recordings from Wikimedia Commons.

| Clip ID | Source and selection | Licence |
| --- | --- | --- |
| `uvg_bosphorus_1080p` | UVG Bosphorus, native 1920×1080; first 5 s / 150 frames at 30 fps | CC BY-NC |
| `uvg_honeybee_1080p` | UVG HoneyBee, native 1920×1080; first 5 s / 150 frames at 30 fps | CC BY-NC |
| `uvg_jockey_720p` | UVG Jockey, Lanczos downscale 1920×1080 → 1280×720; first 5 s / 150 frames at 30 fps | CC BY-NC |
| `uvg_yacht_ride_720p` | UVG YachtRide, Lanczos downscale 1920×1080 → 1280×720; first 5 s / 150 frames at 30 fps | CC BY-NC |
| `cctv_retail_720p` | Public-domain retail shop camera; first 30 s / 900 frames at 30 fps, Lanczos to 1280×720 | Public domain, Wikimedia Commons |
| `cctv_residential_720p` | Public-domain residential outdoor camera; first 30 s / 900 frames at 30 fps, Lanczos to 1280×720 | Public domain, Wikimedia Commons |

The exact download URLs, archive hashes, output hashes and tool hashes are in
[`outputs/g2/evidence/source_hashes.json`](../outputs/g2/evidence/source_hashes.json)
and the two build manifests linked below. UVG material is non-commercial;
this is research measurement, not a licence to redistribute the footage.

All encoded streams are 8-bit 4:2:0 progressive H.264 Main profile (77),
CAVLC, one slice per frame, encoded by FFmpeg 6.1.1/libx264 with preset
`medium`, CRF 23, level 4.0 and one encoder thread. The UVG inputs are 120 fps
originals; the frozen 30 fps selection drops three of every four frames. The
two CCTV inputs were resampled to 30 fps, scaled to 1280×720 and cropped to
the first 30 s. No scene was selected after looking at carrier counts.

Capacity is the count of eligible trailing ±1 luma residual sites after the
EBSP guard, over all non-reference B slices in each IDR interval. The rule is
the frozen G1 rule: a sign bit in the low nibble with a non-zero high nibble
(`site.mask <= 0x08 and (byte & 0xF0) != 0`). Raw sites are the trailing ±1
sites before the guard. This is a site count, not a claim that an arbitrary
payload can be embedded: collisions, authentication bytes and repeatability
belong to later gates.

Both FFmpeg 6.1.1 (strict error mode) and OpenH264 2.5.0 decoded every cover
stream. Frame counts and OpenH264's decoded YUV byte count had to match; a
technical decode failure would make the capacity result fail regardless of
count. Both decoders were clean for all primary and revised streams.

## 2. Primary result — longer sample window, 5 s IDR intervals

The primary protocol is [`docs/g2_protocol.md`](g2_protocol.md), SHA-256
`c947086b01c2896de89b426e5b7b62f6fb46fb84639672721306f8bdaf4b181e`.
Every stream used `keyint=150:min-keyint=150` at 30 fps. The four 5 s UVG
clips therefore each have one complete interval; each 30 s CCTV clip has six
complete 5 s intervals. There are sixteen intervals in total.

| Clip | Resolution | Frames | IDR intervals | Output bytes | kbit/s | Raw sites | Eligible sites | Minimum per interval | 240 in all intervals? |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `uvg_bosphorus_1080p` | 1920×1080 | 150 | 1 | 4,177,570 | 6,684.1 | 425,147 | 210,334 | 210,334 | yes |
| `uvg_honeybee_1080p` | 1920×1080 | 150 | 1 | 961,330 | 1,538.1 | 10,469 | 5,222 | 5,222 | yes |
| `uvg_jockey_720p` | 1280×720 | 150 | 1 | 2,507,864 | 4,012.6 | 148,908 | 73,199 | 73,199 | yes |
| `uvg_yacht_ride_720p` | 1280×720 | 150 | 1 | 5,352,864 | 8,564.6 | 1,338,463 | 650,215 | 650,215 | yes |
| `cctv_retail_720p` | 1280×720 | 900 | 6 | 8,037,638 | 2,143.4 | 621 | 330 | **23** | **no** |
| `cctv_residential_720p` | 1280×720 | 900 | 6 | 6,282,371 | 1,675.3 | 60,031 | 28,446 | 1,060 | yes |

The per-interval distribution makes the failure explicit. “Needed for 240”
and “needed for 688” are the percentage of that interval's eligible sites
that would have to be used to carry the stated number of bits; values above
100% are impossible on capacity alone.

| Clip | Interval | Display frames | Raw | Eligible | Needed for 240 | Needed for 688 | 240? | 688? |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- | --- |
| `uvg_bosphorus_1080p` | 0 | 0–149 | 425,147 | 210,334 | 0.114% | 0.327% | yes | yes |
| `uvg_honeybee_1080p` | 0 | 0–149 | 10,469 | 5,222 | 4.596% | 13.175% | yes | yes |
| `uvg_jockey_720p` | 0 | 0–149 | 148,908 | 73,199 | 0.328% | 0.940% | yes | yes |
| `uvg_yacht_ride_720p` | 0 | 0–149 | 1,338,463 | 650,215 | 0.037% | 0.106% | yes | yes |
| `cctv_retail_720p` | 0 | 0–149 | 41 | 23 | **1,043.478%** | **2,991.304%** | no | no |
| `cctv_retail_720p` | 1 | 150–299 | 109 | 58 | **413.793%** | **1,186.207%** | no | no |
| `cctv_retail_720p` | 2 | 300–449 | 81 | 42 | **571.429%** | **1,638.095%** | no | no |
| `cctv_retail_720p` | 3 | 450–599 | 104 | 61 | **393.443%** | **1,127.869%** | no | no |
| `cctv_retail_720p` | 4 | 600–749 | 164 | 83 | **289.157%** | **828.916%** | no | no |
| `cctv_retail_720p` | 5 | 750–899 | 122 | 63 | **380.952%** | **1,092.063%** | no | no |
| `cctv_residential_720p` | 0 | 0–149 | 17,041 | 8,148 | 2.946% | 8.444% | yes | yes |
| `cctv_residential_720p` | 1 | 150–299 | 14,266 | 6,797 | 3.531% | 10.122% | yes | yes |
| `cctv_residential_720p` | 2 | 300–449 | 12,022 | 5,622 | 4.269% | 12.238% | yes | yes |
| `cctv_residential_720p` | 3 | 450–599 | 9,036 | 4,247 | 5.651% | 16.200% | yes | yes |
| `cctv_residential_720p` | 4 | 600–749 | 2,179 | 1,060 | 22.642% | 64.906% | yes | yes |
| `cctv_residential_720p` | 5 | 750–899 | 5,487 | 2,572 | 9.331% | 26.750% | yes | yes |

Across the sixteen primary intervals the eligible-site capacity has minimum
23, 10th percentile 50, 25th percentile 62.5, median 3,409.5, 75th
percentile 7,134.75, 90th percentile 141,766.5 and maximum 650,215 (mean
60,484.125). The lower quartile is entirely inside the retail clip, while the
upper tail is dominated by the natural UVG scenes. Reporting only the pooled
total would hide that difference: the pooled total is 967,746 eligible
sites, but the gate is per interval.

**Primary outcome:** 10/16 intervals meet 240, 10/16 also meet 688, 5/6 clips
meet 240 in every interval, and 6/6 clips decode cleanly in both decoders.
The five non-retail clips pass both targets. Every retail interval fails both
targets by large margins: its best interval needs 289% of its sites for the
240-bit floor. The frozen primary verdict is therefore **FAIL**.

The test was already using the smallest permitted packet: 16 bytes of
plaintext plus a 64-bit tag is 30 bytes = 240 bits. The remaining v1 packet
size is 86 bytes = 688 bits. There is no further permitted payload or tag
reduction. The only remaining prescribed action was to lengthen the IDR
interval.

## 3. Pre-registered pivot — 30 s IDR intervals

The revision is [`docs/g2_protocol_v2.md`](g2_protocol_v2.md), SHA-256
`fd230bdd032dff433c5d5fe67885791609c9619b6efaad0194bccc9ba5f6e8c8`.
It was frozen before any revised stream was measured. The only encoding
change is applied to **both** CCTV clips, not only the failing one:
`keyint=900:min-keyint=900:scenecut=0:open-gop=0:cabac=0:repeat-headers=1`.
Resolution, frame window, bitrate point, profile, entropy coding, slicing and
decoder checks are unchanged. No intermediate GOP length was searched. The
four UVG streams contain only 5 s, so their primary streams were inherited
byte-for-byte and their SHA-256 values checked against the primary build;
their five-second result is remeasured, not replaced by a new encode.

| Clip | Resolution | Frames | Selected interval | Output bytes | kbit/s | Raw sites | Eligible sites | Needed for 240 | Needed for 688 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `uvg_bosphorus_1080p` | 1920×1080 | 150 | 5 s | 4,177,570 | 6,684.1 | 425,147 | 210,334 | 0.114% | 0.327% |
| `uvg_honeybee_1080p` | 1920×1080 | 150 | 5 s | 961,330 | 1,538.1 | 10,469 | 5,222 | 4.596% | 13.175% |
| `uvg_jockey_720p` | 1280×720 | 150 | 5 s | 2,507,864 | 4,012.6 | 148,908 | 73,199 | 0.328% | 0.940% |
| `uvg_yacht_ride_720p` | 1280×720 | 150 | 5 s | 5,352,864 | 8,564.6 | 1,338,463 | 650,215 | 0.037% | 0.106% |
| `cctv_retail_720p` | 1280×720 | 900 | 30 s | 6,869,081 | 1,831.8 | 605 | **298** | **80.537%** | **230.872%** |
| `cctv_residential_720p` | 1280×720 | 900 | 30 s | 5,180,150 | 1,381.4 | 60,699 | 29,230 | 0.821% | 2.354% |

The six revised intervals contain 1,984,291 raw sites and 968,498 eligible
sites over 2,400 frames (1,121 non-reference B slices), from 962,504 luma AC
and 5,994 luma DC sites. Eligible sites are 48.16%–49.88% of raw sites in
each clip. The per-interval capacity is 298, 5,222, 29,230, 73,199, 210,334
and 650,215: minimum 298, 10th percentile 2,760, 25th percentile 11,224,
median 51,214.5, 75th percentile 176,050.25, 90th percentile 430,274.5,
maximum 650,215, mean 161,416.33. The four UVG values are unchanged because
their bytes are unchanged.

The two revised CCTV totals are not the primary totals pooled across six
shorter intervals: long-GOP re-encoding produces 298 eligible sites for
retail (primary 30 s aggregate 330) and 29,230 for residential (primary
aggregate 28,446). This is why the protocol promised a fresh measurement.
For the same reason, the primary report does not treat those motivating
aggregates as predictions of the revised encode.

**Revised outcome:** 6/6 selected intervals meet 240 and 6/6 clips are clean
in both decoders. The 688-site stretch target is met in 5/6 intervals; the
retail interval would need 230.872% of its eligible sites to meet that
target. The revised rule therefore gives **G2 PASS only after the permitted
interval-length pivot**, with the primary **FAIL** retained.

## 4. Decision, limits and next action

- **G2 passes for the validated sample.** G3 may use the six revised
  selected intervals and the same frozen carrier code. The primary failure
  and the reason for the pivot must accompany every later capacity claim.
- **The passing retail margin is small.** 298 eligible sites is 58 sites
  (24.2%) above the 240 floor, and it uses a 30 s interval. It is not close
  to the 688-site stretch target. Later encryption and carrier experiments
  must not silently assume more than 240 sites there, and must report any
  packet that fails to fit.
- **This is not a population claim.** The evidence is four short natural
  UVG windows and two camera scenes, not a survey of CCTV deployments. The
  two CCTV clips are long enough for only one selected 30 s interval each,
  so the revised design has no distribution of same-length CCTV intervals.
  No threshold, source or clip was removed to obtain the pass.
- **Quality and latency remain unmeasured here.** A longer interval can
  change quality, recovery latency and robustness. G3 must measure the
  visual effect on these exact streams; G4 and later gates must measure the
  processing cost and end-to-end behaviour. Capacity is not transparency.
- **No tuning is permitted to chase the stretch target.** The rare retail
  scene remains a documented default-only case. The next gate is G3 on
  these streams, not another CRF or interval search.

## 5. Evidence and reproduction

Machine-readable results:

- Primary `outputs/g2/evidence/g2_capacity.json`, SHA-256
  `129bd25144c626de51264fddc25af77b64c77507e370b78b1b1998b53ecdba95`;
  its `verdict.g2_pass` is `false`.
- Revised `outputs/g2_v2/evidence/g2_capacity.json`, SHA-256
  `82fe752cf4057ae98cde636f45b5903c8630deef1fc6d7efdc74cf59d7ecb827`;
  its `verdict.g2_pass` is `true` and it points to the primary result.
- Combined long-format intervals:
  [`outputs/g2/evidence/g2_intervals.csv`](../outputs/g2/evidence/g2_intervals.csv)
  (22 rows: 16 primary, 6 revised), with per-display-frame records retained
  inside each capacity JSON.
- Primary build manifest SHA-256
  `c82a4f2428045876c46786b439dfe87763cf7f16d311170f6be90d22ab6006af`;
  revised build manifest SHA-256
  `ff782cb673b03744037b7c7a94bf69608851f7082ce47677b5688a6c4d867b85`.
  The manifests record output hashes and source provenance; encoder and
  decoder logs are in the corresponding `evidence/logs/` directories.

Scripts are `scripts/build_g2_streams.py`,
`scripts/build_g2_v2_streams.py`, `scripts/measure_g2.py`,
`scripts/measure_g2_v2.py` and `scripts/export_g2_intervals.py`. The actual
commands used from the project root were:

```bash
PYTHONPATH=.tools/pydeps PYTHONDONTWRITEBYTECODE=1 python -u scripts/build_g2_streams.py
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python scripts/measure_g2.py
PYTHONPATH=.tools/pydeps PYTHONDONTWRITEBYTECODE=1 python -u scripts/build_g2_v2_streams.py
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python scripts/measure_g2_v2.py
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python scripts/export_g2_intervals.py
```

The revised builder copied the four UVG outputs and verified their hashes
against the primary manifest; the two CCTV streams were freshly encoded.
`outputs/g2/` remains the untouched primary evidence. Two prose slips in the
primary protocol do not change its frozen design or measured counts: it says
each CCTV clip contributes two intervals, while 900 frames at 30 fps with a
150-frame GOP gives six 5 s intervals (the sixteen-interval arithmetic and
the measured intervals govern); and it loosely describes the guard as
low-nibble 0 or 8, while the executable rule accepts any sign-bit mask
`<= 0x08` (1, 2, 4 or 8) with a non-zero high nibble. The protocol files and
their hashes are unchanged; the code and the measured evidence are the
authoritative record of what ran.

The decision at this gate is **PASS under protocol v2 after the permitted
interval-length pivot, with the primary FAIL retained**. Proceed to G3 on
the same six revised streams; do not cite the pass as evidence for a 30 s
guarantee on arbitrary surveillance footage.
