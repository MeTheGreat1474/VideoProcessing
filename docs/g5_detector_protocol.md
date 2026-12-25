# G5 — Statistical detector study protocol

This protocol fixes the dataset, feature definitions, models, validation
split, hyperparameters and scoring before any feature value is inspected.
The study is deliberately small and interpretable. It tests a few simple
detectors on the existing six cover/stego pairs; it is not a claim about
all possible steganalysis.

## Frozen dataset

- **Covers:** the six G2 v2 covers under `outputs/g2_v2/streams/`.
- **Stegos:** the six primary-profile (30-byte packet, 240 bits) outputs
  from G3 under `outputs/g3/stego/<clip>__p64-30b.h264`.
- Labels: cover `0`, stego `1`. Each source clip contributes exactly one
  cover and one stego sample (`n=12`, six paired sources). No new embedding,
  re-encoding, augmentation, or synthetic sample is generated for G5.
- SHA-256 hashes of all 12 files, the G3 evidence file and this protocol are
  recorded in `outputs/g5/evidence/g5_dataset_manifest.json` before the
  first feature extraction. The source clip name is the group identifier.
- The sample is small (six sources) and likely low-powered. That limits any
  conclusion; it is not repaired by pretending repeated measurements from
  one clip are independent clips.

## Feature families

All features come from one parse of each bitstream. Eligible carrier sites
are the EBSP-safe trailing-sign sites in deterministic decode order. The
observed sign of an eligible site is its payload bit. Feature values are
computed without looking at labels.

1. **Global coefficient-class sign histogram (`global_class_sign`, 4 values).**
   In category order `luma_dc`, `luma_ac`, `chroma_dc`, `chroma_ac`, the
   fraction of eligible signs equal to 1 for all eligible sites of that
   class. An absent class gets the neutral value 0.5.
2. **First-window coefficient-class sign histogram (`prefix_class_sign`, 4
   values).** The same four fractions restricted to the first 240 eligible
   sites. The window size is the payload schedule's 240-bit length, not a
   result-driven choice. An absent class gets 0.5.
3. **Ordinal sign histograms (`sign_windows`, 5 values).** Fractions of 1
   in five consecutive 240-site windows `[0,240)`, `[240,480)`, ...,
   `[960,1200)`. A window with no sites gets the neutral value 0.5. These
   expose sign balance near the start of the stream relative to later
   coefficient groups.
4. **Block-local pair co-occurrence (`block_pairs_global`, 4 values).**
   Among adjacent eligible sites that are in the same slice and same
   macroblock, count ordered sign pairs `00`, `01`, `10`, `11` and divide by
   the number of such pairs. If there are no qualifying pairs, use the
   uniform histogram `[0.25,0.25,0.25,0.25]`.
5. **Prefix block-local pair co-occurrence (`block_pairs_prefix`, 4 values).**
   The same four pair probabilities, restricted to pairs whose two sites
   are both among the first 240 eligible sites. No pairs gives uniform.
6. **Coefficient-site occupancy negative control (`site_occupancy`, 8
   values).** Fraction of all eligible sites in each of the four coefficient
   classes, followed by the same four fractions among the first 240 sites.
   Embedding changes signs only and leaves eligibility/positions unchanged,
   so these features should be identical for a clip's cover and stego.
   They are included to show whether a classifier merely fingerprints the
   source's coefficient mix; they are not expected to carry hiding evidence.

The first five families are the detector feature sets. The union
`all_signal` concatenates those 21 features. The negative control is
reported separately and is not part of `all_signal`.

## Models and hyperparameters

All values are fit inside the training fold only; test-fold values never
set means, scales, directions or thresholds. Standardisation uses training
mean and population standard deviation (a constant feature is left at
scale 1 with mean subtracted).

1. **Single-feature threshold detectors.** For every individual feature in
   families 1–5, set `direction = sign(mean_stego_train - mean_cover_train)`
   (zero if equal) and `threshold = (mean_stego_train + mean_cover_train)/2`.
   The held-out score is `direction * (x - threshold)`, larger = more
   stego-like. There is one fixed threshold per feature per fold; no test
   label changes it.
2. **L2 logistic regression.** For each family 1–5 individually, for
   `all_signal`, for each leave-one-signal-family-out ablation of
   `all_signal`, and for the occupancy negative control, fit logistic
   regression by Newton/IRLS on standardised training rows. The intercept
   is unpenalised; coefficients have L2 penalty `lambda * ||w||^2` with
   `lambda = 1/C`. The predeclared grid is `C in {0.1, 1.0, 10.0}`.
   Held-out score is the fitted log-odds (the linear predictor).

Every model, every `C`, every feature family and every ablation is recorded.
No model is selected using held-out performance, and no detector is dropped
from the report.

## Validation, metric and uncertainty

- **Clip-disjoint leave-one-source-out:** six folds. In each fold both
  samples (cover and stego) from one source are held out as the test set;
  the other five sources' ten samples are the training set. Both members of
  a source are always on the same side of the split.
- Each sample receives exactly one out-of-fold score. The primary metric is
  ROC AUC pooled over the 12 out-of-fold scores, using average ranks for
  ties. Also record, per fold, whether the held-out stego score exceeds its
  paired cover score (tie counts as half); this paired ordering is noisy
  with one pair per fold and is descriptive.
- **Uncertainty:** 95% cluster-bootstrap percentile interval for pooled AUC,
  resampling the six source clusters with replacement (both labelled rows
  of a selected source travel together), 10,000 resamples, seed `20261224`.
  If a resample is degenerate, leave it out and record the count.
- The gate question is whether simple detectors separate held-out stego
  from cover. **Aim:** pooled AUC ≤0.60. **Hard failure action threshold:**
  any reported signal-feature detector with pooled AUC >0.70 means the
  no-simple-detector claim failed. A score in (0.60, 0.70] is below the
  hard failure threshold but does not meet the aim. No result is hidden or
  quietly rounded across those boundaries. With `n=12`, intervals will be
  wide and are reported rather than used to move thresholds.

Raw results go to `outputs/g5/evidence/g5_detector_results.json` (schema
`scss264.g5.detector_results.v1`), including all fold assignments,
out-of-fold scores, selected hyperparameters, ablations and bootstrap
settings. The verdict and limits go to `docs/g5_detector_report.md`.
