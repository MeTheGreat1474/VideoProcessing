# I2 broad-pool follow-up

## Primary confirmation, cost and selector ablations, and expanded-site feasibility

Date: 2026-12-26  
Branch: `research/broad-i2`  
Base commit: `2425849`  
Implementation freeze: `eef6105637223ef1a9295ac07c7ed7f08352247e`

## Verdict

The broad-pool primary arm passed the engineering checks and the
pre-registered hard detector limit, but **missed the stronger research aim**.
Its worst pooled leave-one-source-out ROC AUC was **0.694444** (95% interval
0.638889–0.944444) across the frozen 74-configuration D1+D2 detector suite.
The hard limit was 0.700; the research aim was 0.600.

That makes this attempt a **partial success**, not evidence of general
undetectability. It does not reverse the original G4 or G5 failures, nor the
overall no-go verdict for a lightweight undetectable channel in the original
prototype. The interval also includes the 0.700 limit, and the result comes
from six clips.

Uniform per-flip costing produced the lowest observed AUC, 0.583333, in an
exploratory arm on the same six clips. This is a signal for a new
pre-registered comparison, not a confirmed replacement for the primary
method. The slice-stratified selector missed the hard limit (0.722222), and
the local-consistency cost stayed close to the primary result (0.694444).

## Frozen primary design

The protocol and implementation were frozen before new keys, embeddings or
detector outcomes were generated:

- Protocol: [`docs/i2_broad_followup_protocol.md`](../../docs/i2_broad_followup_protocol.md),
  SHA-256 `fd13252b4fe8c3ebf8881617b1850a419339c9590e18582e2fff22d97277e84d`.
- Freeze record:
  [`evidence/implementation_freeze.json`](evidence/implementation_freeze.json),
  written at 2026-12-25T15:35:46Z on branch `research/broad-i2`.
- Six public Xiph/DERF Y4M clips: `fourpeople`, `johnny`, `vidyo1`,
  `ducks`, `in_to_tree`, `sintel`.
- Covers use the frozen H.264 construction: FFmpeg 6.1.1 and libx264,
  preset `medium`, CRF 23, Main profile, level 4.0, 4:2:0, single-thread
  encoding, CAVLC, closed GOP and Annex-B output. Each whole available
  source is encoded; nothing is trimmed to improve an outcome.
- Each clip carries one real 30-byte `p64-30b` SCSS-264 packet (240 payload
  bits) for the 16-byte plaintext `I2 adaptive pkt!`, with fresh operating
  system random key material and a distinct per-clip domain.
- The primary arm is the Python `embed_adaptive` broad-pool design B with
  the original `local-penalized` settings: 12 payload bits per block,
  20 blocks, at most 256 sites per block, at least 12 required sites per
  block, integer costs 18–26 and a fixed 16-quarter penalty per flip.
- The primary detector statistic is the worst leave-one-source-out pooled
  ROC AUC over all 74 configurations in D1 and D2. D1 contains 21
  single-feature rules and 36 L2 logistic models over 12 feature sets with
  C in {0.1, 1, 10}. D2 contains 14 univariate morphological features and
  three L2 logistic models. Both rows for a held-out clip are tested
  together, and scoring uses no key, packet, selected positions or cover
  label.
- The reported 95% intervals are source-clip percentile cluster bootstrap
  intervals (10,000 resamples, seed 20261224, both rows per selected clip).
  All arms use the same six sources, so an exploratory AUC also has a wide,
  coarse interval.

## Detector outcomes

| Arm | Role | Total flips | Changed bytes | Worst pooled ROC AUC | 95% interval | Hard ≤0.700 | Aim ≤0.600 |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| `local-penalized` | Primary confirmation | 245 | 243 | **0.694444** | 0.638889–0.944444 | Observed met | Not met |
| `uniform-control` | Exploratory cost ablation | 245 | 245 | **0.583333** | 0.444444–0.750000 | Observed met | Observed met |
| `local-consistency` | Exploratory cost ablation | 303 | 302 | 0.694444 | 0.638889–0.944444 | Observed met | Not met |
| `local-penalized-slice-stratified` | Exploratory selector ablation | 242 | 242 | 0.722222 | 0.638889–0.944444 | Not met | Not met |

The primary worst configuration was D2 univariate sign agreement
(`agreement_3_of_4_fraction`). The exploratory worst configurations were
D1 logistic `global_class_sign` for uniform, the same D2 agreement feature
and D2 morphology logistic for local-consistency, and D2 morphology
logistic for the slice-stratified selector.

The exploratory arms were fixed comparisons, but they reuse the six sources
that produced the primary result. They are not separate confirmations and
cannot replace the primary verdict. In particular, uniform costing happened
to lower the worst AUC while flipping the same total number of sites as the
primary arm; six clips do not establish that it is better in general.

## Engineering and integrity checks

All four arms passed exact 240-bit recovery, plaintext authentication,
immediate replay rejection, unchanged file length and controlled rejection
for all six clips. FFmpeg and OpenH264 decoded every cover and every stego
stream without error. Visual results cover 4,056 frames per arm.

| Arm | Python embed + check per clip (s): median (range) | Worst per-frame PSNR-Y (dB) | Worst per-frame SSIM-Y | Carrier mutations rejected | Packet mutations rejected |
| --- | ---: | ---: | ---: | ---: | ---: |
| `local-penalized` (primary) | 63.197 (17.224–379.989) | 59.49 | 0.999937 | 243 / 243 | 1,440 / 1,440 |
| `uniform-control` | 63.776 (17.488–375.480) | 66.46 | 0.999961 | 245 / 245 | 1,440 / 1,440 |
| `local-consistency` | 63.005 (17.240–380.037) | 66.39 | 0.999954 | 302 / 302 | 1,440 / 1,440 |
| `local-penalized-slice-stratified` | 54.530 (22.281–313.110) | 65.76 | 0.999976 | 242 / 242 | 1,440 / 1,440 |
| Acceptance target | No native-speed claim here | ≥ 45 | ≥ 0.995 | All rejected, no plaintext | All rejected, no plaintext |

The primary arm made 245 flips in 243 distinct bytes because two selected
sign sites shared a byte in `johnny`. The new integrity checker therefore
filters changed-byte fast recovery to the sites that actually flipped
between cover and stego. An earlier version recovered every selected site
in a changed byte and could mis-handle that collision. Synthetic validation
caught the checker bug before real-data auditing; only the newly written
checker was changed. No frozen stream, detector input or prior evidence was
edited. Every rejected carrier mutation returned no plaintext.

These are **Python** embedding-and-check timings for the broad-pool follow-up.
No clean native broad-carrier benchmark was built or run for this branch,
so these numbers make no compiled throughput or memory claim. They also do
not reopen the original G4 speed result.

## Expanded legal sign sites: feasibility only

A read-only scan of the same six holdout covers looked beyond the frozen
carrier scope. It found the following EBSP-safe, CAVLC trailing-sign sites:

| Clip | Frozen-scope safe sites | All scanned safe sites |
| --- | ---: | ---: |
| `fourpeople` | 15,799 | 426,482 |
| `johnny` | 1,165 | 196,615 |
| `vidyo1` | 5,061 | 355,831 |
| `ducks` | 1,061,823 | 9,231,799 |
| `in_to_tree` | 38,260 | 2,433,342 |
| `sintel` | 155,706 | 1,649,594 |
| **Total** | **1,277,814** | **14,293,663** |

The scan therefore found **13,015,849 additional safe sites**, making the
all-scope pool 11.186 times the frozen-scope pool. The raw scan contained
29,425,024 trailing-sign sites. The extra positions include chroma blocks
and slice types outside the frozen non-reference B/luma scope. Nothing in
the quantitative arms above uses them.

A deterministic sample of 1,257 extra sites across 82 populated
slice-scope × block-category strata was applied as sign flips without
changing stream length. Every decoded frame of every sampled stego
completed with both FFmpeg and OpenH264, but this is a legality and
decoder-compatibility check only. The sample changed 1,245 distinct bytes
and carried no payload. It was not tested against D1/D2, did not measure
complete usable capacity, and provides no evidence of improved stealth.

## Artifacts and reproducibility

- Primary and exploratory evidence:
  [`evidence/combined_detector_summary.json`](evidence/combined_detector_summary.json).
  Each arm is under `conditions/<arm>/evidence/`, with visual evidence
  under `visual/evidence/` and integrity evidence under `integrity/evidence/`.
- Expanded-site feasibility:
  [`expanded_sites_feasibility/expanded_sign_sites_feasibility.json`](expanded_sites_feasibility/expanded_sign_sites_feasibility.json)
  plus the six per-clip JSON files in that directory.
- Implementation:
  [`scripts/assess_i2_expanded_sign_sites.py`](../../scripts/assess_i2_expanded_sign_sites.py),
  [`scripts/evaluate_i2_broad_followup_combined.py`](../../scripts/evaluate_i2_broad_followup_combined.py),
  [`scripts/measure_i2_broad_followup_visual.py`](../../scripts/measure_i2_broad_followup_visual.py)
  and
  [`scripts/check_i2_broad_followup_integrity.py`](../../scripts/check_i2_broad_followup_integrity.py).
- [`src/videoprocessing/cavlc.py`](../../src/videoprocessing/cavlc.py) gains an
  opt-in parser mode for the expanded-site scan. Its default remains the
  frozen carrier scope, so embedding, recovery and the historical
  experiments are unchanged.
- Syntax compilation and synthetic positive/negative checks for the new
  visual and integrity scripts passed. The focused POC-order unit tests
  passed. The existing carrier unit test could not load in this checkout
  because its git-ignored G1 stream fixture is absent; the full legacy
  unit suite was not rerun. The six-clip evidence above was generated
  separately by the frozen broad-pool pipeline.

## Limits and next action

This remains a six-clip, bounded result. Source-level bootstrap intervals
are wide, AUC values are coarse with only six paired sources, and the
primary interval includes 0.700. Passing the hard limit is not a guarantee
for new clips or adaptive adversaries. The exploratory comparisons cannot
establish a significant or causal ordering between cost models. Expanded
sign-site counts are not payload capacity and not a stealth result.

The next scientific step is a **separately pre-registered confirmation on a
larger, unseen, source-balanced corpus** with a tighter AUC estimate. The
exploratory results motivate uniform per-flip costing as a simple candidate
to freeze for that new corpus. They do not justify tuning again on these
six clips or describing the current branch as fully meeting the research
aim. Expanded-site embedding should wait for a separate protocol, since
more legal positions and unknown syntax effects alone say nothing about
detectability.
