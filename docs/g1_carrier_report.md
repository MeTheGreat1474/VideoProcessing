# G1 — Carrier map and legal flip test

**Verdict:** PASS  
**Date:** 2026-12-24 (Asia/Kuala_Lumpur)  
**Scope:** Legal sign-flip embedding in the frozen 20-stream H.264/CAVLC corpus. Authentication was disabled and no cryptographic payload was carried.

## What ran

Machine: Windows 11. Authoritative run: [`outputs/g1/evidence/g1_validation.json`](../outputs/g1/evidence/g1_validation.json), generated `2026-12-24T13:14:58+00:00`, SHA-256 `bf3652bd8bd87eee5fab6335c5b95744a08f6111e18c7337acee8e12797ddd2c`.

```bash
cd C:/Users/ahmad/Documents/Programming/VideoProcessing
PYTHONPATH=src python scripts/build_g1_corpus.py
PYTHONPATH=src python scripts/validate_g1.py
PYTHONPATH=src python -m unittest discover -s tests/unit -t . -v
```

The final corpus manifest has SHA-256 `fb1450b1555943dd37788ccff7c10d01a6431669b02b346c056f4417b5685e86`. Two consecutive builds produced the same hash; see [`build_corpus.log`](../outputs/g1/notes/build_corpus.log) and [`build_corpus.second.log`](../outputs/g1/notes/build_corpus.second.log).

- Unit tests: **58 passed, 0 failed, OK in 4.894 s** (`52` G0 crypto tests plus `6` carrier tests). Log: [`unit_tests.log`](../outputs/g1/notes/unit_tests.log).
- Validation: **20/20 streams passed all 31 checks**, zero errors. Log: [`validate_g1.log`](../outputs/g1/notes/validate_g1.log).
- Decoders: FFmpeg `6.1.1-essentials_build-www.gyan.dev` with `-loglevel warning -xerror -err_detect explode`, and an independently built CLI linked to the stock Cisco OpenH264 `2.5.0` win64 DLL. Raw FFmpeg output used `-fps_mode passthrough` so frames were counted at the stream's real rate.
- Raw decoded cover/stego frames and per-stream decoder logs are under [`outputs/g1/validation/`](../outputs/g1/validation) and [`outputs/g1/evidence/logs/`](../outputs/g1/evidence/logs).

## Frozen corpus

The 20 streams are Main profile, CAVLC (`cabac=0`), 8-bit 4:2:0, single-slice, with non-reference B pictures. They total **401 frames** and **1,038,469 bytes**.

- Six are re-encoded scenes from the CC-BY 3.0 Big Buck Bunny 360p sample (Blender Foundation). The downloaded source is [`outputs/g1/bbb_360_10s_1MB.mp4`](../outputs/g1/bbb_360_10s_1MB.mp4), SHA-256 `77145c94c11f3754207499158df22406e1fe7635553c1c86dc5e881dfeb32016`.
- Fourteen are deterministic synthetic testsrc patterns, moving bars, Mandelbrot/life sources and similar material, with varied dimensions, frame rates, CRF, B-frame count, reference count and weighting. Some include temporal noise to keep enough non-zero residual signs after quantisation.

The exact source filters, encoder parameters, bytes, SHA-256 hashes, slice counts and carrier counts are in [`outputs/g1/corpus/manifest.json`](../outputs/g1/corpus/manifest.json). Each stream's embedded "payload" is a deterministic SHA-256-expanded bit sequence recorded in that manifest; every eligible site in every stream was exercised.

**This is deliberately a legality-test corpus, not a capacity sample.** Early probes at high CRF had too few eligible sites and were retuned before the corpus was frozen; streams were required to expose at least 128 sites. The final minimum is 195. The noise and synthetic emphasis is useful for stress-testing the carrier but would overstate what ordinary video contains. G2, not this corpus, tests capacity on ordinary clips.

## Carrier definition

`src/videoprocessing/cavlc.py` parses the H.264 CAVLC residual syntax; `src/videoprocessing/carrier.py` defines and applies the legal embedding rule.

1. Candidate sites are trailing `±1` luma residual signs (AC and DC) in slices with `nal_ref_idc == 0` and `slice_type == B`. A positive sign reads as bit `0`, a negative sign as bit `1`.
2. A site is eligible only when its sign bit is in the low nibble of an EBSP byte whose high nibble is non-zero (`site.mask <= 0x08` and `(byte & 0xF0) != 0`). Flipping it leaves the byte in `0x10..0xFF`, so it is never zero and cannot create or extend an Annex B start-code byte. The guard depends only on the unchanged high nibble, making eligibility symmetric between cover and stego and stable for every combination of low-nibble flips.
3. The sender changes only the target signs whose current value differs from the desired bit. It rewrites no token lengths, magnitudes, runs, block order, NAL framing or trailing bytes. Total bitstream length stays identical.
4. `recover_bits` reparses the stego bitstream and reads the carrier signs in the same decode order. No decoder is needed for recovery in G1.

This is a carrier test, not authenticated steganography: the G0 crypto package remains standalone, and G1 neither defines nor proves a packet format.

## Evidence against the pass criteria

| Criterion | Result | Evidence |
|---|---|---|
| Parse real CAVLC and locate trailing `±1` luma signs in non-reference B pictures | PASS | 20/20 streams parsed; **64,539** raw carrier sites found. All 31,402 eligible sites lie in permitted slices. Carrier unit tests cover the guard, both sign values, partial payloads and invalid requests. |
| EBSP-safe guard keeps framing and length | PASS | Every stego reparse retained the same eligible positions, count and NAL framing as its cover. Total cover and stego length both **1,038,469 bytes**. Changed bytes are exactly the bytes containing flipped carrier signs: **12,096** changed bytes for **15,809** flipped signs. |
| Embed and recover without authentication | PASS | **31,402 / 31,402** payload bits embedded and recovered exactly; `crypto_enabled: false`. Each stego SHA-256 differs from its cover. |
| Two decoders accept all streams without errors or warnings | PASS | FFmpeg and OpenH264 each decoded **401 frames** of cover and **401 frames** of stego, with clean strict logs. |
| Only targeted non-reference B-picture display frames change | PASS | There are **142** non-reference B frames; **141** were targeted and flipped. Both decoders report the same **141** changed display frames, matching each stream's `flipped_display_indices`. All other decoded frames are byte-identical to the cover decode. |

The 142nd non-reference B frame is the Mandelbrot stream's untouched frame: it contains no eligible carrier site, so it is correctly absent from the target and changed sets. In every stream, both decoders' changed-frame sets equal the set of display indices in which at least one sign was flipped.

## Per-stream results

Every row passed all checks. "Eligible" is the number of EBSP-safe carrier bits; "flips" is the number of signs whose value changed; "changed bytes" can be smaller than flips when several carrier signs share a byte. "Changed frames" is the count reported independently by FFmpeg / OpenH264; both equal the targeted display-frame count in every row.

| Stream | Size | Frames | Cover bytes | Non-ref B frames | Raw sites | Eligible | Flips | Changed bytes | Changed frames (FFmpeg / OpenH264) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bbb_scene1_ref2_crf18 | 320x180 | 13 | 77,156 | 4 | 555 | 253 | 124 | 108 | 4 / 4 |
| bbb_scene2_ref2_crf17 | 320x180 | 17 | 98,957 | 7 | 1,649 | 785 | 403 | 340 | 7 / 7 |
| bbb_scene3_ref2_crf17 | 320x180 | 20 | 115,646 | 7 | 1,227 | 609 | 322 | 256 | 7 / 7 |
| bbb_scene4_ref3_crf17 | 320x180 | 17 | 104,242 | 5 | 947 | 487 | 229 | 190 | 5 / 5 |
| bbb_scene5_ref2_crf16 | 256x144 | 17 | 66,362 | 7 | 401 | 195 | 81 | 70 | 7 / 7 |
| bbb_scene6_ref3_crf19 | 288x162 | 11 | 42,662 | 3 | 736 | 352 | 169 | 146 | 3 / 3 |
| testsrc2_moving_crf22 | 160x96 | 24 | 22,597 | 10 | 671 | 298 | 146 | 115 | 10 / 10 |
| smptebars_noise_crf26 | 160x120 | 20 | 64,653 | 6 | 8,771 | 4,289 | 2,165 | 1,669 | 6 / 6 |
| testsrc_noise_crf20 | 128x96 | 20 | 13,360 | 9 | 1,686 | 833 | 440 | 360 | 9 / 9 |
| mandelbrot_crf23 | 160x120 | 18 | 20,144 | 8 | 905 | 442 | 205 | 157 | 7 / 7 |
| testsrc2_hue_blur_crf21 | 192x108 | 18 | 21,416 | 7 | 705 | 346 | 182 | 144 | 7 / 7 |
| testsrc2_vignette_crf22 | 160x120 | 24 | 41,596 | 6 | 1,127 | 532 | 255 | 229 | 6 / 6 |
| life_moving_crf22 | 160x120 | 18 | 39,483 | 6 | 572 | 286 | 132 | 110 | 6 / 6 |
| rgbtestsrc_rotating_crf27 | 160x120 | 20 | 19,283 | 6 | 674 | 345 | 180 | 158 | 6 / 6 |
| yuvtestsrc_noise_crf21 | 160x96 | 20 | 73,658 | 8 | 19,426 | 9,426 | 4,733 | 3,460 | 8 / 8 |
| geq_waves_crf14 | 256x144 | 24 | 23,341 | 8 | 595 | 297 | 138 | 136 | 8 / 8 |
| testsrc2_blurred_crf21 | 144x80 | 28 | 19,402 | 10 | 758 | 358 | 193 | 161 | 10 / 10 |
| testsrc2_edges_crf17 | 176x144 | 20 | 30,727 | 6 | 492 | 214 | 104 | 80 | 6 / 6 |
| smptehdbars_motion_crf23 | 176x96 | 24 | 116,357 | 11 | 22,119 | 10,815 | 5,481 | 4,113 | 11 / 11 |
| testsrc2_fast_crf19 | 160x96 | 28 | 27,427 | 8 | 523 | 240 | 127 | 94 | 8 / 8 |
| **Total** | | **401** | **1,038,469** | **142** | **64,539** | **31,402** | **15,809** | **12,096** | **141 / 141** |

Eligible sites by category: `luma_ac` 30,946 and `luma_dc` 456. Per-stream values were `195` minimum, `10,815` maximum. The complete per-stream checks, frame-index sets, decoded hashes and evidence paths are in the JSON.

## Failures and corrections

The final run has no unresolved failures. During implementation, the following errors were found and corrected; none required changing a G1 threshold.

1. **CAVLC neighbour context.** The first parser treated an unavailable neighbour as "zero non-zero coefficients" and averaged it with an available neighbour. Tracing the stock OpenH264 decoder showed that an unavailable neighbour is a sentinel: with one available neighbour its count is used directly; with none the count is zero; only two available neighbours are averaged. Fixing this resolved sign/residual desynchronisation. A last-one-bit helper also returned the wrong edge of a code word and was corrected to locate the least significant set bit.
2. **B-slice syntax.** On a real x264 Main/CAVLC sample the parser skipped `direct_spatial_mv_pred_flag` for B pictures before reference-count override syntax. Matching FFmpeg's header trace and adding the flag made all 25 sample slices parse.
3. **Eligibility guard.** An early per-byte guard tested only the current bit's local zero-run condition, so multiple flips in one byte could make a previously eligible carrier ineligible when reparsed. The high-nibble guard above is symmetric and survives every low-nibble flip combination; a dedicated unit test covers this.
4. **Raw-frame duplication.** FFmpeg's rawvideo muxer initially duplicated some frames to its default 25 fps, making frame counts and changed indices look wrong. `-fps_mode passthrough` fixed the harness; decoder output then matched OpenH264 at 401 frames.
5. **Untargeted non-reference B frame.** The Mandelbrot stream has a non-reference B frame with no eligible carrier. The first harness compared the targeted-frame set to all non-reference B frames and failed spuriously. The check now requires targeted frames to be a subset and compares changed frames with the actual flipped-frame set.
6. **Corpus determinism.** Some early synthetic-noise experiments changed between rebuilds. Final streams freeze explicit seed flags or use deterministic sources. Pre-freeze retuning also replaced or adjusted streams that had fewer than 128 eligible sites.

## Limits

- This establishes sign-flip legality only for these 20 generated streams under two decoders. It does not establish legality for other profiles, CABAC, 10-bit, interlaced video, multi-slice pictures, arbitrary encoders, containers, or robustness after re-encoding/transcoding. The parser currently rejects multi-slice pictures and was deliberately exercised on single-slice Main/CAVLC streams.
- The corpus is small, low-resolution and dominated by synthetic or noise-assisted content. Three to eleven non-reference B frames per stream is enough to test sign flips, not to estimate capacity for ordinary video. No G2 capacity threshold is claimed here.
- G1 used raw binary payload equal to all eligible sites; it did not carry 16- or 64-byte packets, an authentication tag or replay state. Crypto stays standalone until G1 and G2 have reported.
- Clean decoder output means process exit 0, empty warning/error logs under the stated flags, and successful complete raw-frame output. It is not a proof of correctness of every decoded pixel against an external reference; both decoders agreeing on the changed-frame set and both cleanly consuming the streams are the evidence used.

## Next action

G1 passes. Proceed to **G2 — EBSP-safe capacity** using at least six ordinary clips spanning the planned sources, with source/licence/frame count/bitrate/encoder settings frozen before counting, and report per-clip/per-GOP distributions against the 240-site minimum target and the 688-site stretch target. Do not reuse the synthetic G1 corpus as a G2 capacity estimate. Keep cryptography standalone until G2 reports.
