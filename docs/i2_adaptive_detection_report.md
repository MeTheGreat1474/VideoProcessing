# I2 — cost-guided adaptive embedding on fresh held-out video

**Date:** 2026-12-25  
**Scope:** prepared-file CAVLC H.264 engineering experiment; not live video,
not a codec-standard modification, and not a reversal of the original G4 or G5
failures. Those failures and the encryption-only limitation remain in the
validation record.

## Verdict

**Pre-registered hard gates: PASS. Research aim: NOT MET.**

The fixed local-penalized design reduced the pre-declared statistical view to
AUROC **0.666667**, below the hard held-out limit of 0.70 but above the
aspiration of 0.60. The confirmation corpus contained six fresh clips and each
clip contributed one observation; the detector confidence interval still
extends above 0.70. This is evidence about the fixed test, not proof of
universal undetectability. The lightly penalized variant did not meet the
research aim. The original G5 dense/sparse detector failure is unchanged.

The compiled implementation met the speed and working-set targets in an
isolated clean benchmark. Exact recovery, controlled rejection of malformed
input, decoders, and measured visual quality also passed. The broad
cryptographic/undetectability question therefore remains limited: this
iteration supplies a bounded, reproducible improvement and an honest negative
on its stronger aspiration.

| Acceptance target | Result | Verdict |
|---|---|---|
| Pre-declared held-out signal AUROC hard limit ≤ 0.70 | Best confirmation result 0.666667 | PASS |
| Research aim ≤ 0.60 | 0.666667 | **NOT MET** |
| Lightweight compiled sender and receiver, each median ≥ 30 fps in every tested mode | Worst sender 266.11 fps; worst receiver 273.84 fps | PASS |
| Peak sampled working set ≤ 256 MiB in every tested mode | Maximum 41.86 MiB | PASS |
| Exact embedding checks, decoders, objective quality, packet/carrier integrity | All six confirmation streams and audit passed | PASS |

The verdict is therefore **partial relative to the full aspiration**: every
pre-registered hard engineering gate passed, but the stronger detection aim
did not. Passing a hard alarm limit is not the same as proving the channel is
practically undetectable.

## Why another iteration was worth running

G5 found that fixed dense placement leaked strong statistical structure. Its
one allowed sparse retry lowered AUC but still failed. The follow-up changed
the placement *decision* rather than retuning G5: candidate sign positions are
ranked by a secret key, and a small parity code selects which candidates to
flip. Several equally valid solutions encode the same 240 bits; local spatial
consistency is used only as a cost, so the chosen solution changes fewer
unusual signs and avoids concentrating edits. The hidden packet itself is
unchanged authenticated ciphertext.

## Frozen method

Protocols and freeze:
[`i2_adaptive_detection_protocol.md`](i2_adaptive_detection_protocol.md),
[`i2_holdout_protocol.md`](i2_holdout_protocol.md),
[`i2_design_b_protocol.md`](i2_design_b_protocol.md), and
[`i2_method_freeze.md`](i2_method_freeze.md).

- Twenty blocks each encode 12 syndrome bits, for 240 packet bits. The DP
  chooses coefficients over GF(2); the first 12 sites form a systematic
  identity matrix and later columns come from SHA-256.
- HMAC-SHA256 ranks an eligible candidate subset (up to 256 sites per block).
  Only eligible CAVLC sign bits change; EBSP guard/emulation prevention bits
  are never edited directly.
- **Design A:** local penalty on a sign disagreeing with available neighbours.
  **Design B:** a lighter local penalty. Uniform-weight embedding is the
  direct control.
- The six development clips (the previously used UVG and CCTV set) selected
  the fixed weights before confirmation. Detectors, thresholds, directions,
  feature sets, confidence-interval and bootstrap procedures were declared in
  advance. The design was frozen before inspecting the six new clips.
- Development check: local-penalized training detector maximum AUC was
  **0.611111** over 54 signal configurations, against 0.777778 for the old
  sparse trial. This was the selection signal, not held-out evidence.

## Confirmation inputs and embedded changes

Six fresh, independent-resolution/frame-layer clips were prepared before
confirmation. They were not used to choose weights. Six streams were
embedded once with design B/local-penalized, 30-byte packet, 64-bit AEAD tag.
Each carries a fresh 128-bit master key and epoch; the frame payload is
`I2 adaptive pkt!`.

| Clip | Eligible sites | Sites/block | Flips | Changed file bytes |
|---|---:|---:|---:|---:|
| park_joy_420_720p50 | 794,294 | 256 | 37 | 37 |
| 720p50_mobcal_ter | 19,063 | 256 | 39 | 39 |
| 720p50_parkrun_ter | 610,598 | 256 | 37 | 37 |
| 720p50_shields_ter | 24,676 | 256 | 37 | 37 |
| 720p5994_stockholm_ter | 11,596 | 256 | 40 | 40 |
| old_town_cross_420_720p50 | 2,259 | 112 | 43 | 43 |

All six recovered the exact 240 packet bits, authenticated the exact
16-byte plaintext, rejected immediate replay, preserved length and eligible
positions, changed no byte outside the declared sites, and decoded cleanly in
both FFmpeg and OpenH264. Old Town used 112 rather than 256 sites per block
because only 2,259 eligible sites were available; this was allowed by the
frozen formula and is not a post-result schedule change.

Evidence: [`i2_confirmation_embedding_evidence.json`](../outputs/i2_adaptive/confirmation/evidence/i2_confirmation_embedding_evidence.json).

## Pre-declared detector tests

The primary legacy suite is the same fixed set of shape/moment/co-occurrence
estimators used in G5, fitted with the pre-declared leave-one-source-out
procedure. Higher AUC means the feature separates the embedded streams from
their covers; the maximum of a detector and its reversed orientation is
reported for univariate morphology so an inverted indicator cannot hide a
signal. No threshold was chosen after seeing confirmation labels.

| View | Configuration | Held-out AUC | Outcome |
|---|---|---:|---|
| Legacy suite, development | fixed suite's best score, used only for method selection | **0.611111** | development baseline, not held-out evidence |
| Legacy suite, confirmation | best of the fixed 54 signal configurations: `single_threshold::block_pairs_global[01]` (tied with other configurations) | **0.666667** | hard ≤0.70 PASS; aim ≤0.60 not met |
| Legacy family, confirmation | source-cluster bootstrap 95% interval for the best configuration | **0.611111–0.777778** | interval exceeds 0.70 |
| Morphology | best of 14 fixed features: `agreement_1_of_4_fraction` | **0.666667** | does not rescue aim |
| Morphology runner-up | `lag1_disagreement_rate` | 0.638889 | no tuned follow-up |
| Morphology logistic controls | C = 0.1 / 1 / 10 | 0.583333 / 0.638889 / 0.583333 | controls retained |
| Occupancy negative controls | legacy three controls | 0.500 | no occupancy artefact detected in that control |

The primary legacy suite reported **10 signal configurations above 0.60**
and **none above 0.70** on confirmation. The confirmation result met the
hard alarm threshold but did not meet the stated research aim. The small
source-cluster bootstrap interval is the honest uncertainty measure: six
clips are enough for a one-shot engineering check, not a precise population
estimate.

Evidence: the [legacy detector results](../outputs/i2_adaptive/confirmation/detector_legacy/local-penalized/evidence/i2_legacy_detector_results.json),
[legacy detector table](../outputs/i2_adaptive/confirmation/detector_legacy/local-penalized/evidence/i2_legacy_detectors.csv),
[morphology results](../outputs/i2_adaptive/confirmation/detector_morphology/local-penalized/morphology_results.json).

## Visual checks

After embedding, all changed display frames were measured against their covers
with independent FFmpeg totals and Python pixel comparisons. No threshold was
adjusted. All six passed 45 dB luma PSNR and 0.995 SSIM.

| Clip | Changed frames measured | Minimum PSNR (dB) | Minimum SSIM |
|---|---:|---:|---:|
| parkjoy | 500 | 67.57 | 0.999984 |
| mobcal | 504 | 68.89 | 0.999987 |
| parkrun | 504 | 66.59 | 0.999992 |
| shields | 504 | 68.66 | 0.999991 |
| stockholm | 604 | 60.84 | 0.999967 |
| oldtown | 500 | 68.82 | 0.999981 |

Across 3,116 measured frames the worst case was **60.84 dB / 0.999967**.
This is an objective signal-quality check, not a human perceptual study.

Evidence: [`i2_confirmation_visual_quality.json`](../outputs/i2_adaptive/confirmation/visual/evidence/i2_confirmation_visual_quality.json).

## Compiled implementation, clean benchmark, and memory

The clean benchmark ran on 2026-12-25 from 06:41:04 to 06:41:32 UTC on the
recorded Windows host (12 logical CPUs), with no other Python process observed
at either the start or end. Each of four clips and three modes used one
warm-up pair followed by three measured rounds. Timed sender and receiver work
includes executable startup, cover/stego file I/O, CAVLC parsing, adaptive
syndrome coding, Ascon-AEAD128 authentication, and output writing. All 12
clip/mode combinations produced the same packet as the Python implementation.

| Mode | Worst sender median | Worst receiver median | Maximum sampled RSS | Result |
|---|---:|---:|---:|---|
| local-consistency (A) | 266.98 fps | 276.74 fps | 41.73 MiB | PASS |
| uniform-control | 269.92 fps | 275.01 fps | 41.86 MiB | PASS |
| local-penalized (B) | **266.11 fps** | **273.84 fps** | **41.86 MiB** | PASS |

All 8 required sender/receiver medians per mode exceed 30 fps; the overall
minimum is **266.11 fps** for a sender and **273.84 fps** for a receiver.
Peak RSS is **41.86 MiB**, below 256 MiB. The binary is 1,125,376 bytes
(`sha256 6c7f7909833b61c48a64807acf35f06d0beb8b19e54866033f19fdef5dcaad62`).
These are single-machine prepared-file results, not real-time camera or codec
integration benchmarks.

The measured binary postdates the native source files, and its recorded
digest matches the benchmark evidence. Only the isolated benchmark's own
process and its compiled sender/receiver child ran during measurement.

The executable is small self-contained Zig 0.14.1 code under `native/`; it
reuses the tested parity and carrier definitions rather than changing the
format. No measured throughput depends on Python after embedding is complete.

Evidence: [`i2_native_bench.json`](../outputs/i2_adaptive/native/i2_native_bench.json)
and [`i2_native_bench.md`](../outputs/i2_adaptive/native/i2_native_bench.md).

## Packet and carrier integrity audit

The read-only integrity audit completed at 06:40:49 UTC after the detector
results. It used the recorded fresh confirmation keys and did not modify any
stream, label, threshold, or frozen evidence.

- **Chained state:** all 6/6 clips passed. Each receiver accepted its original
  packet at counter 0, rejected replay, rejected a wrong-master-key packet
  constructed with counter 0, rejected a packet with a flipped trailer bit,
  kept accepted counter 0 after every rejection, and then accepted the valid
  counter-1 packet with exact plaintext. The wrong-key packet in this chain
  met the replay policy before AEAD tag checking (both it and the tampered
  packet raised the controlled `ReplayError`); this is a safe rejection, not
  evidence that this particular forged packet reached tag verification.
- **Packet tampering:** all **1,440/1,440** single-bit packet mutations
  (240 bits × 6 clips) were rejected by fresh receivers with zero plaintext
  returned and receiver state untouched. Exceptions were 1,344
  `AuthenticationError`, 90 `PacketFormatError`, and 6
  `TagProfileMismatchError`.
- **Carrier tampering:** restoring the original cover byte at each of the
  **233 changed byte positions** across the six stegos (one mutant per
  changed byte) produced changed packets; all **233/233** were rejected with
  zero plaintext and untouched fresh-receiver state. Exceptions were 207
  `AuthenticationError` and 26 `PacketFormatError`. Where several selected
  sign flips shared a byte, the audit restored all of that byte's selected
  parity contributions together. A literal full Python carrier recovery
  cross-checked the cached linear syndrome reconstruction on the first
  carrier mutant.

Thus all six stored streams satisfy the authentication/integrity requirement
in addition to the already-recorded embedding and decoder checks.

Evidence: [`i2_confirmation_integrity_checks.json`](../outputs/i2_adaptive/confirmation/evidence/i2_confirmation_integrity_checks.json).

## Protocol deviations and limits

- The original confirmation generator produced only frozen design B, while
  its reusable evidence label says `partial` because generic support exists
  for A, B, and uniform controls. This label describes generator scope, not a
  failed stream; every actual check is recorded per clip.
- Independent objective visual-quality coverage and the packet/carrier
  mutation audit were added after the detector outcome was known. They test
  already-frozen streams and do not alter embedding, detector scores,
  thresholds, or verdicts. A failed audit would not be hidden by changing
  an acceptance rule.
- The first native benchmark was **not clean**: two other Python scientific
  evaluators were running on the same host. Its contaminated JSON and Markdown
  are retained under `outputs/i2_adaptive/native/` with a `_contaminated`
  suffix. A clean rerun was required; no speed claim relies on the first run.
- Several pre-final audit-script runs hit a mapping bug when multiple changed
  sign sites shared a byte, and one rejected a valid controlled wrong-key
  rejection because it expected a particular exception class. These were
  checker bugs; the fix accounts for all selected sites in each changed byte
  and tests the specified security property (controlled rejection, no
  plaintext, no state change). No frozen stream or evidence was edited.
- Results hold for prepared CAVLC H.264 streams, not live video, arbitrary
  codec profiles, re-encoding recovery, or an interactive low-latency channel.
  G6's safe-rejection result does not establish recovery after re-encoding.
- The hard gate is a one-shot engineering threshold. A single six-clip check
  cannot certify future clips or adaptive adversaries. No follow-up tuning on
  these confirmation clips is permitted in this iteration.

## Next action

Do not claim full feasibility or universal undetectability. Preserve the
fixed test result and the G4/G5 failures. If this line is continued, the next
scientific step is a separately pre-registered replication on a larger,
source-balanced unseen corpus with a tighter estimate of detector AUC; any
further adaptive design must be frozen before viewing that new corpus.
