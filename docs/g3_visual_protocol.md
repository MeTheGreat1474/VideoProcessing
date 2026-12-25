# G3 visual-quality protocol — frozen before embedding or measurement

**Gate:** G3 in the SCSS-264 feasibility report and validation plan.  
**Date:** 2026-12-24 (Asia/Kuala_Lumpur).  
**Inputs:** the six selected streams that passed G2 under protocol v2.  
**Status:** frozen before any G3 stego stream was produced or decoded.

## 1. Question and decision rule

Does placing an authenticated SCSS-264 packet in the frozen CAVLC carriers
produce decoded luma close to the decoded CAVLC cover, without visible local
blocking, flicker or repeated-pattern artefacts in a spot check?

The primary (gate-deciding) test is the report's **working default** packet:
16-byte plaintext + 64-bit tag + 6-byte header = **30 bytes = 240 bits**,
embedded once in each selected IDR interval. It fits all six revised G2
streams (minimum capacity 298).

For the default packet, a clip passes only if all of the following hold:

1. The real packet is embedded without changing stream byte length and is
   recovered exactly from the decoded-carrier byte stream; the receiver
   authenticates it and returns the original plaintext.
2. FFmpeg and OpenH264 both decode the stego stream with no error, the
   expected frame count and the expected decoded size.
3. Against the decoded CAVLC cover, **per-frame luma PSNR ≥ 45.0 dB on every
   frame and per-frame luma SSIM ≥ 0.995 on every frame**. The per-clip
   minimum of each distribution is therefore the gate statistic.
4. The blinded visual spot check finds no visible flicker, local blocking or
   repeated-pattern artefact attributable to embedding.

G3 passes only if all six default packets pass conditions 1–4. This is a
working target, not a universal perceptual standard. If the per-clip minimum
PSNR falls in 40–45 dB, the prescribed action is to reduce payload/rate or
restrict to smoother GOPs and report that restriction; below 40 dB the claim
“no visible artefact” is stopped. A value below the SSIM working target is
also a failure of that target, not something to average away.

An **optional secondary** profile is measured and reported separately but is
not needed for the default-profile gate decision: 64-byte plaintext +
128-bit tag + 6-byte header = **86 bytes = 688 bits** on the five clips whose
capacity reaches 688 (all except `cctv_retail_720p`). It has the same
technical metrics and thresholds. The retail clip is explicitly not tested
at this profile because it has no capacity for it. If the optional profile
shows a quality failure, that profile is not cleared by G3 even if the
primary default passes.

PSNR and SSIM are similarity-to-cover measures, not absolute video quality.
They do not prove undetectability or robustness; those are later gates.

## 2. Frozen inputs and byte-level operation

The inputs are `outputs/g2_v2/streams/<clip>.h264` for the six names:
`uvg_bosphorus_1080p`, `uvg_honeybee_1080p`, `uvg_jockey_720p`,
`uvg_yacht_ride_720p`, `cctv_retail_720p`, `cctv_residential_720p`.
The script verifies the G2 v2 build manifest hash
`ff782cb673b03744037b7c7a94bf69608851f7082ce47677b5688a6c4d867b85`
and the G2 v2 capacity evidence hash
`82fe752cf4057ae98cde636f45b5903c8630deef1fc6d7efdc74cf59d7ecb827`
before reading them. No source is re-encoded, added or removed.

The G1 carrier code is used unchanged. The packet bytes are expanded
most-significant-bit first: byte 0 bit 7 is carrier bit 0, then bits 6…0,
then the next byte. `embed_bits(cover, bits)` sets the first `8 × packet
length` eligible sites in its deterministic decode order; later eligible
sites are left at their cover signs. No length, NAL framing, escape byte,
motion field or slice header is modified by the carrier.

Repeating the packet once per IDR interval is a carrier-neutral selection of
which signs the existing `embed_bits` sets. The runner builds one desired-bit
vector over all eligible sites: within each interval it assigns the packet
bits to that interval's first `8 × packet length` eligible sites in the
carrier's order, and assigns every other site its existing cover sign. It
then calls unchanged `embed_bits(cover, desired_bits)`. Those untargeted
sites are therefore not flipped; settings beyond the first interval are not
left at arbitrary zeros. This is the concrete implementation of “embedded
once in each selected IDR interval” above; it is specified before any G3
embedding or measurement.

The primary packet is sealed through the real G0 `SenderSession.encrypt`
using `TagProfile.BITS_64` and a 16-byte plaintext. The secondary uses
`TagProfile.BITS_128` and a 64-byte plaintext. To make the experiment
reproducible without treating a test key as a secret, each clip/profile uses
a public deterministic test key: domain
`SCSS-264/G3/v1/<clip>/<p64-30b-or-p128-86b>`, master key =
SHA-256(domain + `|master-key`) first 16 bytes, epoch = first 8 bytes of
SHA-256(domain + `|epoch`) little-endian. These keys are only for this
quality test. A fresh `ReceiverSession` authenticates the recovered packet
and must return the plaintext; a second submission of the same packet to
that receiver must be rejected as replay.

The evidence records packet hex, plaintext hex, key ID, epoch and all
cryptographic/recovery checks. The embedded bytes include the six-byte
packet header; no capacity discount is taken beyond the real on-wire packet
size.

## 3. Decode and metric definitions

For each primary stream and each tested secondary stream:

1. Decode the **cover** byte-for-byte from its frozen G2 v2 `.h264` using
   FFmpeg 6.1.1 (`-v error -xerror -err_detect explode`) to raw planar
   yuv420p. Decode the same way the new **stego** stream. Check both decoded
   sizes equal `width × height × 3/2 × frames`.
2. Decode the new stego stream independently with the project OpenH264
   2.5.0 executable/DLL; check its JSON frame count and reported/output byte
   count, then remove its temporary raw output.
3. Compute frame-aligned luma-only metrics with FFmpeg's `psnr` and `ssim`
   filters over the two raw yuv420p files at the native resolution and
   30 fps. The filters' `psnr_y` and `Y` values are the luma measurements;
   U/V are retained in the FFmpeg per-frame logs for diagnostics. No
   filtering, cropping, colour conversion or frame dropping occurs before
   measurement. Stats files are parsed per frame; every frame must appear
   exactly once.
4. PSNR is the FFmpeg per-frame luma PSNR in dB. An unchanged frame has
   infinite PSNR; it is a perfect result and is reported as an unchanged
   frame count, not as a finite numeric value. The gate minimum is the
   minimum over finite changed frames (or infinite if every frame is
   identical). For context only, exact numpy comparison of the luma planes
   also records changed-frame/sample counts, maximum absolute luma
   difference, exact pooled luma MSE and pooled PSNR. Chroma planes should
   remain byte-identical because only luma trailing signs are flipped; any
   chroma difference is reported rather than assumed away.
5. SSIM is the FFmpeg per-frame luma SSIM (the `Y` field). Every frame's
   value, including unchanged frames (1.0), participates. The gate uses the
   minimum; p05, median, p95, mean and maximum describe the distribution.

No threshold is tuned after seeing a value. G2's primary failure and v2
pivot remain part of the record.

## 4. Blinded visual spot check

Before viewing any outcome-based summary, the script chooses five display
frames per primary clip from the frames that actually contain at least one
flipped sign. The choice is reproducible and independent of decoded quality:
sort those display indices, seed Python `random.Random` with the first eight
bytes of SHA-256(`SCSS-264/G3/v1/visual-sample/<clip>`) as a big-endian
integer, and take `sample(indices, 5)`.

For each chosen frame, a sheet row places the decoded cover and decoded
stego side by side after the same YUV→RGB rendering and Lanczos downscale to
640×360 per panel. Left/right order comes from the low bit of SHA-256(
`SCSS-264/G3/v1/visual-side/<clip>/<display_index>`), and the sheet itself
carries no side labels. `outputs/g3/visual/blind_mapping.json` is written
for later unblinding. The reviewer must inspect the six sheets and record
for each row whether any flicker-like difference, local block, or repeated
pattern is visible, **before opening that mapping**. The review record is
`outputs/g3/evidence/visual_review.json`; a post-unblind note can then
identify which side was stego. This is a qualitative reviewer spot check,
not a multi-person perceptual experiment or a proof of invisibility.

The same decoded files also yield amplified absolute luma-difference maps
for post-unblind localisation. Those maps are diagnostic illustrations and
are never used to compute PSNR, SSIM or the blinded judgment.

## 5. Outputs and command

All new artifacts go under `outputs/g3/`: `stego/` (new Annex-B streams),
`work/` (temporary raw decodes and FFmpeg stats), `evidence/` (machine-readable
result, logs, visual review) and `visual/` (blinded sheets, mapping and
amplified difference maps). The runner is `scripts/run_g3_visual.py`.
The intended invocation from the project root is:

```bash
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python scripts/run_g3_visual.py
```

The result file is `outputs/g3/evidence/g3_visual_quality.json`, schema
`scss264.g3.visual_quality.v1`. It records every packet, embedding/recovery
check, decoder check, per-frame luma PSNR/SSIM array, distribution summary,
pass flag and aggregate verdict. G2 artifacts are read-only inputs and are
not modified by G3.

## 6. Amendment after the first Bosphorus packet check

The first real packet check raised before the five-frame visual sample was
formed: Bosphorus had **fewer than five display frames containing any flipped
carrier sign**. Its eligible signs occur only in non-reference B pictures, and
the first 40 eligible signs of each interval can fall in a small number of
those pictures. This is a property of the frozen carrier and the unchanged
embedding rule, not of a decoder or a quality metric. No quality value had
been inspected and no carrier, ciphertext, key or packet was changed in
response.

The blinded spot-check rule is therefore made feasible without weakening the
quantitative gate: if **more than five** display frames contain a flip, use
the original hash-seeded sample of five; if **at most five** contain a flip,
include **all** of them. The sheet records each sampled frame and the evidence
records both the available count and whether all changed display frames were
reviewed. Every sheet must still be reviewed before unblinding, and the
qualitative conclusion must disclose that some sheets cover the complete
available set and others are a seeded subset. All decisions remain blinded.
