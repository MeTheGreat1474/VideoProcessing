# G5 — Statistical detector study report

**Verdict: FAIL.** Simple detectors separated cover from stego on both the
original dense placement and the one predeclared sparser retry. The best
held-out AUC was **1.000** originally and **0.778** after sparse scheduling;
both exceed the hard threshold of 0.70. The aim of AUC at most 0.60 was also
not met. No further schedule tuning was attempted.

## What ran

The study used the six frozen G2 v2 CAVLC covers and six corresponding
30-byte-packet (240-bit) stego streams. Each clip contributes exactly one
cover and one stego, giving 12 rows grouped into six source clips. There was
no new encoder setting for the first study and no clip was dropped.

The predeclared suite has **57 configurations**: 21 single-feature threshold
detectors on sign histograms, sign windows, block-local pair co-occurrences,
and their prefixes; 36 L2 logistic regressions (individual signal families,
all-signal union, leave-one-family-out ablations, and the three occupancy
negative controls). Occupancy is not a signal family. Folds are
leave-one-source-out: both rows from a held-out clip are always in the test
set, so no source appears on both sides of a split. Scores are pooled
out-of-fold ROC AUC. Uncertainty is a 10,000-resample source-cluster
bootstrap percentile interval (seed `20261224`). All means, scales,
directions, thresholds, and coefficients are fitted on the training folds.

### Original dense placement

The first dataset paired each G2 v2 cover with its primary G3 stego
(`outputs/g3/stego/<clip>__p64-30b.h264`). That embedding used the first 240
eligible sites in each IDR interval. The original protocol and evidence were
not modified after this result.

Selected top signal detectors, ranked by pooled out-of-fold AUC:

| Detector | AUC | 95% cluster-bootstrap CI | Held-out paired wins |
|---|---:|---:|---:|
| `single_threshold::block_pairs_prefix[00]` | 1.000 | [1.000, 1.000] | 6/6 |
| `single_threshold::block_pairs_prefix[11]` | 1.000 | [1.000, 1.000] | 6/6 |
| `single_threshold::prefix_class_sign[luma_ac]` | 0.972 | [0.889, 1.000] | 6/6 |
| `single_threshold::sign_windows[w1_0_240]` | 0.972 | [0.889, 1.000] | 6/6 |
| `logistic::block_pairs_prefix::C=0.1` | 0.972 | [0.889, 1.000] | 6/6 |

Of the 54 signal configurations, 34 exceeded 0.70 and 41 exceeded 0.60. All
three occupancy negative controls scored exactly 0.500, as expected because
embedding does not alter site eligibility or class positions. The original
G5 verdict is **FAIL**: the best detector was far above 0.70 and the aim was
missed. The original dense result is preserved in
`outputs/g5/evidence/g5_detector_results.json`.

## One-shot sparse-schedule remediation

The failure action was to try a sparser schedule once. The amendment was
frozen in `docs/g5_sparse_trial_protocol.md` before generating a new stream.
It changes placement only: per IDR interval, all eligible sites are ranked by
HMAC-SHA256 under a scheduling subkey derived from that trial's master key;
the first 240 ranked sites carry the new packet bits in order. Untargeted
signs stay unchanged. Fresh per-clip encryption keys and packets were used,
and the original covers, carrier code, and G3 dense streams were untouched.

All six generated sparse streams passed the embedding checks: same byte
length and eligible coordinates as the cover, all changed signs within the
240 selected sites, untargeted sites unchanged, exact packet recovery and
AEAD plaintext at the receiver, replay rejection, and clean FFmpeg and
OpenH264 decodes. These checks establish the trial's mechanical validity,
not undetectability.

| Clip | Eligible sites | Selected | Signs actually changed / 240 | Display frames with a changed sign / total |
|---|---:|---:|---:|---:|
| UVG Bosphorus 1080p | 210,334 | 240 | 117 | 58 / 150 |
| UVG HoneyBee 1080p | 5,222 | 240 | 117 | 48 / 150 |
| UVG Jockey 720p | 73,199 | 240 | 126 | 38 / 150 |
| UVG Yacht Ride 720p | 650,215 | 240 | 121 | 62 / 150 |
| CCTV Retail 720p | 298 | 240 | 133 | 80 / 900 |
| CCTV Residential 720p | 29,230 | 240 | 121 | 102 / 900 |

The sparser placement spread changes across many frames instead of
concentrating them in one display frame. For example, Bosphorus previously
put every targeted site in display frame 1; the sparse stream changed signs
in 58 display frames. This is the intended change of exposure, not an
improvement to the payload or tag.

The sparse detector run reused the original feature extraction and model
implementation without changing numeric constants. Only the stego input
paths and output locations were rebound; all 57 configurations, folds, and
bootstrap settings were again reported. The best sparse signal detector was
`logistic::global_class_sign::C=1` with pooled AUC **0.777778**, 95%
cluster-bootstrap CI **[0.666667, 1.000000]**, and paired wins **6/6**.

| Sparse signal detector | AUC | 95% cluster-bootstrap CI | Paired wins |
|---|---:|---:|---:|
| `logistic::global_class_sign::C=1` | 0.778 | [0.667, 1.000] | 6/6 |
| `single_threshold::block_pairs_global[11]` | 0.750 | [0.639, 0.944] | 6/6 |
| `logistic::global_class_sign::C=0.1` | 0.750 | [0.667, 0.972] | 6/6 |
| `single_threshold::global_class_sign[luma_ac]` | 0.722 | [0.611, 0.944] | 6/6 |
| `logistic::global_class_sign::C=10` | 0.722 | [0.611, 0.944] | 6/6 |

Five of 54 sparse signal configurations exceeded 0.70 and 34 exceeded 0.60.
All three occupancy controls again scored 0.500. The sparse verdict is
therefore **FAIL** on the predeclared decision rule (`best AUC <= 0.70` is
false; `best AUC <= 0.60` is false). The retry was used once and no further
schedule, feature, model, threshold, or clip change is planned.

The intervention reduced the best observed AUC from 1.000 to 0.778 and
reduced the number of signal detectors above 0.70 from 34 to 5. That is a
useful direction for further research, but it is not a pass: the highest
sparse score remains above the hard limit, all six sparse pairs were ordered
correctly by the best sparse detector, and the interval is wide with only six
source clips and many predeclared comparisons. This small-sample study does
not establish undetectability in general, nor does a detector family's
failure prove that no stronger detector exists.

## Decision and limits

Per the frozen plan, the steganographic undetectability claim is rejected for
this prototype. The permitted sparse retry has been exhausted, so the result
must be framed as **encryption-only viability**: the authenticated-encryption
machinery can be evaluated as a confidentiality/integrity mechanism, but the
modified bitstreams should not be presented as covert or undetectable. G0's
cryptographic tests and G4's lightweight-claim failure remain separate
results. An overall “G0–G7 passed” statement must never be made for this run.

## Evidence and commands

Environment: Windows, Python 3.14.5, NumPy, FFmpeg 6.1.1, bundled OpenH264
2.5.0. Run from the project root with `PYTHONPATH=src`.

```text
C:/Python314/python.exe scripts/generate_g5_sparse.py
C:/Python314/python.exe -u scripts/run_g5_sparse_detectors.py
C:/Python314/python.exe -u scripts/run_g5_detectors.py   # original dense study, already preserved
```

- Dense protocol: [`docs/g5_detector_protocol.md`](g5_detector_protocol.md),
  SHA-256 `6f54a0c05b57bbb6b3a5c92a2691870cb6586a4a7b8d544dcb4102ac91a7dd59`.
- Dense dataset manifest: `outputs/g5/evidence/g5_dataset_manifest.json`.
- Dense results: `outputs/g5/evidence/g5_detector_results.json`, schema
  `scss264.g5.detector_results.v1`; table
  `outputs/g5/evidence/g5_detectors.csv`.
- Sparse trial protocol: `docs/g5_sparse_trial_protocol.md`, SHA-256
  `7d81bee6cd327f0eec3b24318abfc3d323b53dc821c7ff80324081904dd6b23e`.
- Sparse embedding evidence: `outputs/g5_sparse/evidence/g5_sparse_embedding_evidence.json`,
  SHA-256 `ab1546bea089a3c5d48964c4dae6fb4e2b88fa406b0ef879c615842b5c91bcc9`.
- Sparse dataset manifest: `outputs/g5_sparse/evidence/g5_sparse_dataset_manifest.json`,
  SHA-256 `c7e486b27997298be32f2f6c92d62f6c09cf78e3843ffe332dda0ecb13a148d9`.
- Sparse results: `outputs/g5_sparse/evidence/g5_sparse_detector_results.json`,
  schema `scss264.g5.sparse_detector_results.v1`; table
  `outputs/g5_sparse/evidence/g5_sparse_detectors.csv`.
- Frozen detector implementation: `scripts/run_g5_detectors.py`, SHA-256
  `3751b71869cd85cc7aabe760e98966429c3f1ad46db533e210c9e7a2d81b2113`.
  Sparse wrapper: `scripts/run_g5_sparse_detectors.py`, SHA-256 recorded in
  the sparse result.

**Next action:** retain both FAIL verdicts and the encryption-only reframing.
Proceed to G6 and G7 as integrity/robustness and engineering demonstrations
only; do not describe their results as rescuing the failed undetectability or
lightweight-CPU claims.
