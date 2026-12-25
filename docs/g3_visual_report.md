# G3 — Decoded visual quality

**Verdict: PASS** on the stated inputs and criteria.

This is a bounded result: it shows very small decoded luma distortion and no
obvious artifact in a static, blinded spot check of these six streams. It
does not show universal perceptual transparency or absence of flicker during
playback, and it is not a human subjective-quality study.

## What ran and what was frozen

The G2 v2 streams were the covers. G3 sealed and embedded real packets into
new Annex-B output streams without changing the frozen CAVLC carrier or the
G2 covers. The protocol, including thresholds and pass rule, was written
before the first real embedding: [`docs/g3_visual_protocol.md`](g3_visual_protocol.md).

- **Gate-deciding profile:** a 30-byte packet (16-byte plaintext, 64-bit tag,
  6-byte header = 240 bits) on every one of the six G2 v2 clips.
- **Secondary profile:** an 86-byte packet (64-byte plaintext, 128-bit tag,
  6-byte header = 688 bits) on the five clips with at least 688 eligible
  sites. Retail was not tested at this size because it has 298 sites. This
  optional profile is reported separately and does not decide the gate.
- Every stream's packet had to recover and authenticate exactly; its first
  replayed packet had to be rejected; untargeted carrier sites had to remain
  unchanged; the stego stream had to be the same byte length as its cover and
  decode without errors in both FFmpeg 6.1.1 and OpenH264 2.5.0.
- Every frame had to satisfy luma PSNR ≥45 dB and SSIM ≥0.995. Unchanged
  frames are recorded as exact/infinite PSNR, not as finite values.
- Chroma was required to be byte-identical. This follows from changing only
  luma trailing signs, and was checked independently rather than assumed.

The run took 13 min 40 s on the study machine. Result schema
`scss264.g3.visual_quality.v1`; frozen protocol SHA-256
`56da1bf1f5c2dbe2d9d7f75a57bf221eb88930a6761c0cb99448799b54e573d0`.

## Primary results

PSNR and SSIM minima are over all frames in the clip; unchanged frames have
exact zero error and SSIM 1.0. `Flipped sites` counts sites whose sign actually
changed; `Changed frames` counts display frames containing at least one such
site. `Luma samples` is the number of pixel samples changed across the clip.

| Clip | Frames | Eligible sites | Flipped sites | Changed frames | Min luma PSNR (dB) | Min luma SSIM | Changed luma samples | Pooled luma PSNR (dB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| UVG Bosphorus 1080p | 150 | 210334 | 137 | 1 | 60.09 | 0.999779 | 3847 | 81.85 |
| UVG Honeybee 1080p | 150 | 5222 | 106 | 2 | 60.14 | 0.999799 | 5732 | 80.20 |
| UVG Jockey 720p | 150 | 73199 | 118 | 1 | 52.13 | 0.999426 | 4210 | 73.89 |
| UVG Yacht Ride 720p | 150 | 650215 | 97 | 1 | 60.65 | 0.999624 | 3610 | 82.42 |
| CCTV Retail 720p | 900 | 298 | 131 | 83 | 64.08 | 0.999981 | 4186 | 83.38 |
| CCTV Residential 720p | 900 | 29230 | 133 | 3 | 57.45 | 0.999873 | 2659 | 82.44 |

All six primary clips passed every check. The lowest per-frame PSNR was
**52.13 dB** (Jockey) and the lowest SSIM was **0.999426** (Jockey). Both are
well above the frozen thresholds (45 dB and 0.995). The largest luma changes
occur in 1–83 frames per clip, not across
whole GOPs: for example Retail changes only 4186 of 829,440,000 luma samples
(0.000505%), and Bosphorus changes only 3847 of 311,040,000 (0.001237%).
Those fractions describe localisation of changes, not a claim that the
remaining values are perceptually invisible.

**Chroma:** 0 changed chroma frames and 0 changed chroma bytes on all 11
streams (six primary, five secondary). **Packet/authentication/decoders:**
all exact-recovery, authentication, replay-rejection, untargeted-site,
FFmpeg-clean and OpenH264-clean checks passed for both profiles.

## Optional 688-bit profile

All five tested clips passed the same thresholds and technical checks. This
profile is not the gate-deciding result and excludes Retail because its
298 sites cannot hold 688 bits.

| Clip | Frames | Flipped sites | Changed frames | Min luma PSNR (dB) | Min luma SSIM |
|---|---:|---:|---:|---:|---:|
| UVG Bosphorus 1080p | 150 | 350 | 1 | 55.91 | 0.999403 |
| UVG Honeybee 1080p | 150 | 354 | 5 | 52.43 | 0.999351 |
| UVG Jockey 720p | 150 | 349 | 1 | 47.62 | 0.998311 |
| UVG Yacht Ride 720p | 150 | 338 | 1 | 52.55 | 0.998314 |
| CCTV Residential 720p | 900 | 338 | 8 | 56.45 | 0.999839 |

The optional profile's lowest values, 47.62 dB and 0.998311, still exceed the
frozen gates. Its larger bit count changes roughly 2–3 times more luma
samples than the primary profile on the same clip.

## Blinded visual spot check and amendment

The six primary-profile sheets contain 13 rows in total: Bosphorus 1,
Honeybee 2, Jockey 1, Yacht Ride 1, Retail 5 and Residential 3. Each row is
the same decoded cover and stego frame shown side by side at 640×360 per
panel, with left/right order determined by the sealed hash and no side labels
on the sheet. The full-size originals were 1080p or 720p.

The first real packet check stopped before quality values were produced:
Bosphorus had fewer than five display frames containing a flipped sign,
because eligible signs occur only in non-reference B-pictures and the first
40 eligible signs can sit in a small number of such pictures. This is a property of
the frozen carrier and unchanged embedding rule. The protocol was amended
before the completed run: if more than five display frames contain a flip,
use the original SHA-256-seeded sample of five; if at most five do, include
all of them. The carrier, ciphertext, key, thresholds and pass rule were not
changed.

Before opening `outputs/g3/visual/blind_mapping.json`, the reviewer inspected
the six sheets and recorded
[`outputs/g3/evidence/visual_review.json`](../outputs/g3/evidence/visual_review.json).
For every one of the 13 rows, no visible local block, repeated pattern or
flicker-like difference between the paired images was apparent at the
provided scale. After that record was written, the mapping was opened; it
showed that both sides appeared as stego in different rows, so the review was
not a one-sided comparison. This was a static AI-agent inspection, not a
multi-person perceptual experiment; one still per row cannot prove absence
of temporal flicker during playback. Five primary clips with fewer than five
changed frames were reviewed over their complete changed-frame
set; clips with more changed frames were reviewed over a seeded subset.

Amplified absolute luma-difference maps were generated only as post-unblind
localisation aids and never used for the gate or the visual judgment.
Representative maps (Bosphorus display frame 1, Jockey display frame 12 and
Retail display frame 132) show isolated sparse bright samples, not a regular
block pattern. All 13 maps are under
`outputs/g3/visual/diff_maps/`; the automated per-frame exact comparison is
the exhaustive measurement of changed samples.

## Evidence and exact command

Run from the project root:

```bash
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python -u scripts/run_g3_visual.py
```

- Machine-readable result:
  [`outputs/g3/evidence/g3_visual_quality.json`](../outputs/g3/evidence/g3_visual_quality.json)
  (status `complete`; the stored `automatic_verdict` intentionally says
  `PASS_PENDING_BLINDED_VISUAL_REVIEW`; this report records that the review
  was completed and gives the final gate PASS).
- Blinded review record:
  [`outputs/g3/evidence/visual_review.json`](../outputs/g3/evidence/visual_review.json).
- Post-unblind mapping:
  [`outputs/g3/visual/blind_mapping.json`](../outputs/g3/visual/blind_mapping.json).
- Six primary sheets and 13 amplified maps:
  `outputs/g3/visual/*__blind_sheet.png` and
  `outputs/g3/visual/diff_maps/*__diff_x32.png`.
- New stego Annex-B streams and FFmpeg/OpenH264 logs are under
  `outputs/g3/stego/` and `outputs/g3/evidence/logs/`; temporary raw files are
  under `outputs/g3/work/` and are not gate evidence.

## Limits and next action

The gate covers six revised 150/900-frame streams and two packet profiles at
one embedding density per stream. It does not cover arbitrary cover content,
other GOP lengths, transcoding, or temporal playback perception. The
secondary profile excludes Retail at its current capacity. The earlier G2
primary failure and the permitted v2 pivot remain part of the record.

**Next:** G4 — CPU timing at 720p, measuring sender and receiver separately
and combined with a cover-only baseline, wall-clock distributions, warm-up
policy and peak memory. G4 has not started.
