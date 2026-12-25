# I2 protocol — adaptive embedding and independent validation

**Status:** frozen before any adaptive embedding or detector result for this
iteration. Date: 2026-12-25 (Asia/Kuala_Lumpur).

This is a new research iteration. The results in the completed
[prototype validation plan](prototype_validation_plan.md) remain unchanged:
G4 (CPU speed) and G5 (detector resistance) failed. Nothing here changes a
frozen carrier, an old evidence file, or an old verdict. In particular, a pass
in this iteration would support a bounded claim about the new implementation,
not erase the original failure.

## 1. Question, scope, and permitted claims

Can cost-guided adaptive embedding in **already eligible** CAVLC residual sign
sites make the hidden authenticated packet harder to detect than the original
direct embedding, while a small compiled implementation handles the same
prepared-file workload at the required speed?

The workload stays the same as before:

- prepared CAVLC H.264 streams, 8-bit 4:2:0 Main profile;
- authentication and encryption with the Ascon-AEAD128 packet format and
  protected replay state already used by the prototype;
- the primary development profile carries one 30-byte packet (240 payload
  bits); a 30-byte packet is carried on every required benchmark clip;
- no change to the stream length, profile, frame count, sample aspect,
  decoder legality, or the list of eligible sites;
- no claims for live video, arbitrary codecs/streams, edit or re-encoding
  recovery, or complete elimination of statistical evidence.

“Undetectable” is not a claim we can prove. The bounded claim is **resistant
to the predeclared detector suite on the fresh held-out material**, together
with the exact recovery and visual measurements below. A negative result is
reported as a negative result. No parameter or dataset search may be presented
as an independent confirmation.

## 2. Acceptance targets

An overall pass for this iteration needs all of these:

1. **Detection.** On the fresh held-out set, the best AUC in the final frozen
   suite is **≤ 0.70** at the source-pair level. The aim is ≤ 0.60. The best
   result counts, not a selectable favourable detector; no result may be
   omitted. Confidence intervals are reported but do not replace the point
   target. AUC 0.5 is chance; lower is better.
2. **Compiled speed.** For each of Jockey, Yacht Ride, CCTV Retail, and CCTV
   Residential, both the compiled sender median and receiver median are
   **≥ 30 frames per second**, using three complete timed rounds per case.
   All eight required medians must pass. No outlier is removed. No a priori
   “fast clip” subset may be substituted.
3. **Lightweight footprint.** The timed compiled process has sampled peak RSS
   **≤ 256 MiB** on every required case, and the report includes the observed
   value. This is an engineering budget added before measuring the new
   implementation, not a user-required or previously measured threshold.
4. **Correctness and appearance.** Every held-out stream recovers its exact
   original packet, directly chained forgery/tamper/replay checks are
   rejected, FFmpeg and OpenH264 decode the new stream cleanly, only eligible
   signs differ, the file length is unchanged, and every display frame has
   luma PSNR ≥ 45 dB and SSIM ≥ 0.995 against its own cover. These are the
   original G3-style engineering checks, not evidence of undetectability.

Failure of any target is a failure of that claim. A useful method with a slow
implementation, a fast implementation with AUC above 0.70, or an unresolved
detector is recorded as partial progress, not a pass.

## 3. Data split and one-shot rule

### Development material

The six frozen G2 v2 streams are the **only** covers allowed for design and
parameter choices. Their paths are under `outputs/g2_v2/streams/`; their
cover/metadata hashes are in `outputs/g2_v2/evidence/`. The original G5 labelled
examples and old detector scores are development information. Reusing them
is not independent validation.

The frozen in-sample battery is the old G5 suite (21 single thresholds and 36
logistic configurations over 29 features) as recorded in
`outputs/g5/evidence/g5_detector_results.json` and
`outputs/g5_sparse/evidence/g5_sparse_detector_results.json`. Its best sparse
score, AUC 0.7778, is the comparison baseline for development only.

### Fresh held-out material

Sources for final confirmation must be distinct videos that were not used to
choose a cost, code, window, threshold, feature, or model. Before any adaptive
embedding of them, freeze a manifest with source identity, licence/source URL,
source SHA-256, extraction and preparation commands, cover SHA-256, exact
frame range, and declared sample pairing. Prepare the held-out covers without
looking at any detector label. Engineering checks (for example whether a clip
parses and has at least 240 sites) are allowed; choosing a clip because its
adaptive score is hard to detect is not.

A preferred fresh set is at least six independent source clips, including
different scene/content types and not only the three unused UVG clips. If
acquisition cannot reach six usable clips, the exact smaller set and its
limitations are reported; it is not silently replaced with development
covers. Source-separated resampling gives the uncertainty interval. A single
split has little power, so even a good AUC is provisional evidence.

The final detector suite is frozen in the repository **before any held-out
adaptive stego is produced or scored**. Its source hashes and model-fitting
rules are published with the result. Held-out labels are opened once, after
the adaptive method and the final suite are locked. Any later investigation
on those streams is explicitly exploratory, not confirmation.

## 4. Development design A — blockwise cost-guided syndrome coding

This is a new embedding layer. It does not alter the existing carrier's
eligibility rule, packet cryptography, nonce/replay checks, or decoder output.
It is inspired by cost-guided syndrome coding / syndrome-trellis ideas
(Filler et al., 2011), but the following is a self-contained binary block
code, not a claim to implement the full original trellis method.

### 4.1 Sites, blocks, and selection

For each frozen interval, let `n` be the eligible-sign count in original
stream order. Set

`d = 12`, `D = 2^d = 4096`, `B = 20`, `n_b = min(256, floor(n / 20))`.

The design requires `n_b >= 12`, so `20 * n_b >= 240`. It selects exactly
`20 * n_b` sites: rank all eligible sites by HMAC-SHA-256 under a new
iteration-specific domain, take the lowest `20 * n_b`, and split that ranked
prefix into 20 consecutive blocks of `n_b` sites. The scheduling key/domain
is distinct from G5; no old stego schedule is reused. The selection is
uniformly scattered over stream order rather than biased toward the first
sites. No retry chooses a more favourable subset.

The parity-check matrix for block `b` has 12 rows and `n_b` columns over
GF(2). Columns 0–11 are the systematic unit columns. Column `j >= 12` is a
deterministic public pseudorandom 12-bit column derived with SHA-256 from
domain `I2-SCSS264-block-parity-v1`, the block index, and `j`; the systematic
columns guarantee rank 12. The same structured matrix is used on every clip;
only the site mapping differs. The matrices must be reproducible from the
manifest.

The payload-assignment rule is fixed: packet bytes are read most-significant
bit first; the 240 packet bits assign rows `12*b + r` for `b=0..19`,
`r=0..11`. For cover sign vector `x_b` on the block's selected sites, the
receiver's recovered syndrome is `H_b * y_b mod 2`; the sender must change
the minimum-cost subset whose syndrome changes by
`delta_b = message_b XOR H_b x_b`.

No selected site may be changed twice. Sites outside the schedule stay
unchanged. An implementation returns the chosen flips explicitly so they can
be checked rather than inferred from a pixel difference.

### 4.2 Local-consistency cost and exact minimisation

Costs use only the original cover signs and candidate order, so the decoder
does not need them. For a selected site `i`, take its up to four nearest
eligible neighbours in the same slice: up to two before and two after. Let
`a` be how many of those neighbours equal the cover sign at `i`, and let
`k` be the number of available neighbours (0–4). Its additive flip cost is

`c_i = 1.5 + 0.25 * (a - (k - a)) = 1.5 + 0.25 * (2a - k)`.

Thus the cost is in `[0.5, 2.5]`: changing a locally atypical sign toward its
neighbour majority is cheaper; changing a locally consistent sign is more
expensive. There is no image-pixel, coefficient-magnitude, or training-label
input to this cost. The fixed prior is that locally consistent signs should
not be broken casually; this is a hypothesis to test, not proved
undetectability.

For each block, compute the minimum total cost subset of its `n_b` columns
whose XOR is every one of the 4096 syndromes. The DP state is the current
syndrome; for each column a state either keeps its previous minimum or
considers adding that column and paying its positive cost. Keep a
deterministic tie rule (earlier column decisions preferred; no costless
extra collateral flips). Recover the achieving subset and flip those sites.
This optimises the stated additive cost exactly for the block code; it does
not optimise a detector's AUC directly.

Embedding and extraction are deterministic for a given cover, packet,
schedule key, and domain. The receiver obtains the bits only from eligible
signs, authenticates the packet, and applies the existing replay rules. A
separate dense/frozen carrier is not used as a fallback for a failed coding
attempt.

### 4.3 Controls and the two-design limit

Two kinds of controls are permitted in development:

- **Uniform-cost syndrome coding:** identical blocks/selection and DP, but
  all `c_i = 1`. This separates the contribution of the code from the local
  cost. It is a diagnostic control, not silently presented as the adaptive
  design.
- **Old direct embedding:** frozen sparse/ dense baselines scored by the same
  fresh evaluator, for comparability only.

The labelled development budget allows at most two adaptive cost designs.
Design A above is the first. One subsequent sensible alternative may be
chosen from development diagnostics before held-out construction, for
example a different fixed neighbourhood or block redundancy; it must be
declared and versioned before its results. There is no unlimited sweep of
costs, windows, key seeds, or detector thresholds to find a pass. Uniform
cost is a control and is not counted as a new adaptive design. Choosing
between only the declared designs by their development score is permitted
and must be disclosed; the chosen rule is frozen for confirmation.

## 5. Detector evaluation

### 5.1 Development

Run the frozen G5/G5-sparse evaluator without changing its features,
standardisation, validation split, C grid, or scoring. Also report any
application of the controls under the same evaluator. The development report
states all scores, including unfavourable ones. A development score below
0.70 is encouragement, not confirmation.

### 5.2 Final held-out suite

Before held-out adaptive labels are produced, implement and freeze a broader
suite that does not train on held-out labels. At minimum it contains:

- the existing global/category/sign-frequency logistic baseline;
- a richer explicit local/block and temporal feature model with a
  nonlinear classifier (tree ensemble or comparable);
- a sequence model on the raw eligible-sign stream, such as a small CNN/MLP
  over fixed windows with training/validation windows restricted to
  development sources;
- negative controls that should be near chance, to expose an accidentally
  leaking pipeline or label/split bug.

All scores and source-level confidence intervals are reported. Model seeds,
window sizes, feature definitions, fitting rules, early stopping, and class
balance are fixed in `docs/i2_detector_suite.md` and its hashes before
confirmation. If the detector cannot be implemented reliably, that is a
limitation and the bounded detector claim is not made; a weak or broken
model is not called a successful unseen detector. No final-suite detector is
allowed to supervise the embedding cost.

AUC is computed with all held-out source-pairs and leave-one-source-out or
out-of-sample fitting as specified in the suite. A source is never in both
training and test stego sets. Paired cover/stego labels and exact pairing are
recorded. The best AUC over every declared configuration and detector is the
gate value; reporting additional configurations does not dilute that rule.

## 6. Speed and footprint protocol

The baseline boundary is that of G4, so speed comparisons have the same
meaning. Sender time includes reading the cover bytes, locating capacity,
authenticating and encrypting the plaintext, changing the selected signs, and
writing the stego bytes. Receiver time includes reading those bytes,
recovering and authenticating the packet, checking exact plaintext, and the
existing replay handling. Combined time is their sum, not a third run.

The new implementation's timed path must be compiled code, not Python
parsing/embedding under a different command name. A native/compiled crypto
implementation or an audited compiled binding may be used, but Python
interpreter time and a Python crypto fallback are excluded from the timed
path. Any benchmark-host startup is excluded, as interpreter startup was
excluded in G4; all operations inside sender/receiver, including file I/O
and crypto, are included. The harness invokes the implementation without
performing work on its behalf. The chosen language/toolchain and boundary
are recorded before timing.

Use the four original G2 v2 required streams, primary 30-byte packet, three
rounds each, the same machine, one warm-up per case, and no concurrent
background workload or deliberate affinity tricks. Record per-round seconds,
fps, every memory sample (about every 20 ms), hashes, row count, software
version, and correctness for all rounds. Median is the second of three sorted
values. No sample is dropped because it is slow or has high memory.

Memory is sampled process RSS, reported as the observed peak rather than an
exact heap measurement. If process-level sampled RSS cannot be obtained for
the actual timed process, say so and do not claim the memory target.

## 7. Stopping and reporting

- If design A does not pass its engineering and detection development
  checks, record why. At most one declared alternative may be tried. If no
  design reaches the target on development, stop the detector-resistance
  claim; do not inspect held-out labels to rescue it.
- If a development prototype passes, freeze its code, seeds, model/toolchain
  version and held-out manifest, then run the single confirmation.
- If confirmation AUC is above 0.70, reject the detector-resistance claim for
  this iteration. The streams, suite, and scores remain in the record.
- If the compiled implementation misses a speed or memory target, report it.
  Optimising is allowed within the same fixed boundary and workload, with
  all attempts recorded; changing the payload boundary, frames, machine, or
  required cases is not.
- Existing G0–G7 reports and evidence stay untouched. New work gets its own
  stage-prefixed files and the final synthesis says what is established
  versus what remains exploratory.
