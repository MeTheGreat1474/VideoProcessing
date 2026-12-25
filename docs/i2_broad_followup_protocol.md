# Broad-pool I2 follow-up — pre-registered protocol

Status: **frozen before the new source files were fully downloaded and before
any cover encoding, key generation, embedding, or detector outcome on this
source set.** The earlier G0–G7 and six-clip I2 protocol, evidence and
worktree are not modified by this experiment.

Date opened: 2026-12-25 (UTC+08:00). Worktree: `research/broad-i2`, branch
base `eef6105`. The main working copy carries a different experimental
carrier and is not evidence for this protocol.

## Question

Does the frozen I2 adaptive design B (`local-penalized` cost, 20 blocks of
12 syndrome bits) retain its hard-gate result when the carrier again exposes
the broad set of eligible CAVLC trailing-sign sites and the six test sources
have not appeared in any earlier measurement?

The original G4/G5 outcomes and the earlier six-clip I2 confirmation remain
what they were. This is one additional small-sample test, not a repair of
the overall feasibility verdict.

## New source set

Six complete 1280×720 Y4M streams from Xiph/DERF are selected by filename
before download completes. None appeared in the original G2 set or in the
previous I2 confirmation set. The same six are used for every condition;
no clip is dropped for a low capacity or unfavourable score.

| short name | Xiph/DERF file | nominal rate |
|---|---|---|
| `fourpeople` | `FourPeople_1280x720_60.y4m` | 60 fps |
| `johnny` | `Johnny_1280x720_60.y4m` | 60 fps |
| `vidyo1` | `vidyo1_720p_60fps.y4m` | 60 fps |
| `ducks` | `ducks_take_off_420_720p50.y4m` | 50 fps |
| `in_to_tree` | `in_to_tree_420_720p50.y4m` | 50 fps |
| `sintel` | `sintel_trailer_2k_720p24.y4m` | 24 fps |

Source URL prefix: `https://media.xiph.org/video/derf/y4m/`. The download
directory is `C:/Users/ahmad/AppData/Local/Temp/vp_broad_i2_sources`.
The builder records each source SHA-256, byte count, encoder command,
decoded frame count and encoded stream SHA-256 before embedding. Raw
sources are not committed.

All covers use the frozen earlier H.264 construction: FFmpeg 6.1.1,
libx264, preset `medium`, CRF 23, Main profile, level 4.0, yuv420p,
single-thread encoding, `keyint=900:min-keyint=900:scenecut=0:open-gop=0:cabac=0:repeat-headers=1`,
Annex-B `.h264`. The whole available source length is encoded; no content
is trimmed to improve an outcome.

## Primary confirmation

Method: the existing Python `embed_adaptive` broad-carrier design B,
`cost_mode=local-penalized`, with its original constants: `D_BITS=12`,
`BLOCK_COUNT=20`, `PAYLOAD_BITS=240`, `MAX_SITES_PER_BLOCK=256`, minimum
12 sites per block, integer weights `18..26`, and a fixed 16-quarter
penalty per flip. The broad `eligible_sites` implementation is used, not
the Option 7 restricted profile.

For each clip one real 30-byte `p64-30b` SCSS-264 packet is produced for
16-byte plaintext `I2 adaptive pkt!`, using fresh operating-system random
key material and a distinct domain
`SCSS-264/I2-broad-followup/v1/<clip>`. The same key/packet/cover is paired
within a clip only for the controlled conditions below. Embedding must
preserve stream byte length and eligible-site count, recover all 240 bits,
authenticate plaintext, reject immediate replay, and leave only declared
eligible sign bits changed.

The primary detector analysis is the **worst pooled leave-one-source-out
ROC AUC over the unchanged D1 and D2 defence suites**. D1 is the copied
G5 suite: 21 single-feature direction/threshold rules plus 36 L2 logistic
models over 12 feature sets and C ∈ {0.1, 1, 10}. D2 is the local-sign
morphology suite: 14 univariate features, each taking
`max(AUC, 1 − AUC)` direction, plus three L2 logistic models. This gives
74 declared configurations. Both rows from the held-out clip are tested
together; scores use no key, packet, chosen positions or cover label at
scoring time.

The source clip is the resampling unit for the 95% percentile cluster
bootstrap: 10,000 resamples, seed 20261224, both rows per selected clip,
skip degenerate resamples and report how many. For a directed univariate
D2 feature, its orientation is recomputed inside each bootstrap replicate
before taking the maximum; D1 and logistic configurations retain their
fixed scoring direction. Report every configuration, including the
site-occupancy negative control.

Decision rule, fixed before outcomes:

- hard detector target: worst D1+D2 AUC ≤ 0.700;
- stronger research aim: worst D1+D2 AUC ≤ 0.600;
- an AUC above 0.700 is reported as a failure of this attempt; the method
  is not swapped or retuned on these six clips.

Engineering acceptance follows the prior I2 protocol: six complete pairs,
both FFmpeg and OpenH264 decode all stego frames without error, every-frame
luma PSNR-Y ≥ 45 dB and SSIM-Y ≥ 0.995 relative to the cover, exact packet
recovery, authenticated plaintext, replay rejection, and controlled
rejection of packet/carrier mutation. Compiled sender and receiver
throughput, memory and correctness are reported separately if the native
broad-carrier build is available; Python timings are labelled as such.
The small sample and wide interval remain explicit regardless of verdict.

## Secondary exploratory comparisons

These comparisons use the same six new clips after the primary method is
fixed. They are **exploratory, not held-out confirmation**, because the
same sources support all conditions. No result here changes the primary
verdict.

1. **Cost ablation.** Re-embed the same covers, packets and scheduling
   keys with `uniform-control`, `local-consistency` and `local-penalized`.
   This isolates equal per-flip cost, the local 2–10 cost, and the
   selected local 18–26 cost. Report flip count, changed bytes, embedding
   time, visual quality and the same D1+D2 AUC suite for each. Pairing is
   within clip; a difference is descriptive, not a significance claim.
2. **Selector ablation.** Compare the current global HMAC permutation of
   all eligible sites with a slice-stratified HMAC selector, holding the
   payload, parity matrix, cost (`local-penalized`), packet and key fixed.
   The stratified selector distributes the same total selected sites as
   evenly as integer counts allow across parsed slices; leftover slots go
   to slices with the smallest deterministic HMAC digest, and within each
   slice candidates are ordered by HMAC. It uses only slice membership
   and the scheduling key, so the receiver can reconstruct it from the
   stego. This is a Python exploratory arm; default production selection
   remains unchanged.
3. **Expanded legal sign sites.** A separate read-only feasibility check
   may identify other CAVLC sign positions that might legally carry
   capacity. It is not enabled in any of the quantitative arms above and
   must not be reported as measured capacity or a stealth improvement.

## Evidence and reproducibility

All new evidence is under `outputs/i2_broad_followup/`: holdout manifests
and streams, primary and exploratory embeddings, detector outputs, and
the final report. Scripts are copied or extended rather than editing the
previous pinned experiment in place. Each evidence file records protocol,
script, source and module SHA-256 values. All six planned sources are
reported; missing downloads or failed encodes are recorded as missing,
not silently substituted.

This document and the code needed to run the primary arm will be hashed
before the first embedding. Any later clarification is labelled
post-registration and cannot change the primary rule above.
