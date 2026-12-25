# I2 — independent confirmation protocol

Status: sources and detector families fixed before any adaptive embedding or
label inspection on the confirmation covers. This document supplements the
frozen `docs/i2_adaptive_detection_protocol.md`; it does not change its
targets or the old G0–G7 records.

## Why these covers are independent

The original six development covers are the prepared UVG/CCTV streams from
the old prototype. They are used to implement and debug I2 and to choose
between the declared candidate methods. They are not confirmation evidence.

Six additional, publicly hosted Xiph/DERF YUV4MPEG2 sequences are acquired
from `https://media.xiph.org/video/derf/y4m/` before adaptive embedding:

1. `park_joy_420_720p50.y4m`
2. `720p50_mobcal_ter.y4m`
3. `720p50_parkrun_ter.y4m`
4. `720p50_shields_ter.y4m`
5. `720p5994_stockholm_ter.y4m`
6. `old_town_cross_420_720p50.y4m`

`scripts/build_i2_holdout_streams.py` records the source SHA-256 values,
download URLs and resulting stream hashes. Each source is converted at its
native frame count and rate to a 1280×720 yuv420p Annex-B H.264 stream with
the frozen G2 v2 encoder family: libx264 medium, CRF 23, Main profile,
level 4.0, one thread, CAVLC, one slice, one closed IDR GOP
(`keyint=min-keyint=900, scenecut=0`). No adaptive packet or method is used
during cover preparation. The raw source files are external inputs, not
committed to the repository.

## Method freeze and one-shot labelling

Before the first confirmation embed, `docs/i2_method_freeze.md` records the
chosen candidate/revised cost mode, exact source hashes and the detector
code hashes. Confirmation streams use fresh keys derived from the operating
system's randomness, recorded only in evidence; no development or G4/G5/G6
secret is reused. The adaptive sender must use the chosen mode only; the
other candidate may be run for development comparison but is not substituted
for the chosen method after seeing a confirmation score.

The six labelled cover/stego pairs are evaluated once. A failure is retained
and reported as a failure. No threshold is moved, no feature is added or
removed, and no confirmation source is dropped because its capacity or score
is inconvenient. Capacity failures are failures of the method.

## Frozen detector families

Both implementations use only prepared stream bytes. At scoring time no
secret, key, adaptive block assignment, original label or packet content is
an input.

**D1 — copied G5 suite (29 features).** `scripts/evaluate_i2_legacy_suite.py`
is a copied evaluator with the old 29 named features and model grid intact:
single-feature mean-midpoint threshold signals for the first 21 and
standardised L2 logistic models at C = 0.1, 1.0, 10.0. It uses
leave-one-source-out prediction and macro rank ROC AUC; these are the same
simple statistical detectors that exposed the old dense/sparse payloads,
not a newly weakened baseline.

**D2 — local-sign morphology suite (14 features).** These test the declared
cost's own observable footprint without knowing selected sites:
one-rate; mean/variance of site-local agreement across up to four eligible
neighbours in the same slice; isolated-site and all-agree fractions over
sites with four neighbours; adjacent and lag-two sign disagreement rates;
mean/variance of the integer local weight; and the five-bin count of agreeing
neighbours out of four. `scripts/evaluate_i2_morphology_suite.py` reports
univariate AUC in both directions and the three leave-one-source-out
standardised logistic models (same C grid). These definitions are fixed
before the first development I2 score is inspected.

## Gate statistic and decision

For each mode separately, the primary reported statistic is the largest
pooled leave-one-source-out ROC AUC among all declared D1 and D2 configs
(including either direction for univariate morphology). “Largest” is the
worst case over the predeclared defence suite, not the best favourable
result. Source-level cluster bootstrap intervals use the frozen seed.
Per-feature values, all configs, failures and degenerate folds are also
reported.

- hard target: best AUC ≤ 0.700 (equivalent to a declared simple detector
  being little better than random);
- research aim: best AUC ≤ 0.600;
- detecting a signal at AUC > 0.700 is an honest negative result for the
  stealth claim, not a reason to hide or replace that detector.

The final reports state both development and confirmation outcomes. Passing
speed/compiled-core checks does not rescue a failed detector gate.
