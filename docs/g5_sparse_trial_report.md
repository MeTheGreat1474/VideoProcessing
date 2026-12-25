# G5 sparse-scheduling trial — standalone report

**Verdict: FAIL.** This is the one predeclared remediation permitted after the
original G5 dense-placement detector study failed. It is retained separately
because the frozen protocol names this report as an output. The full record
of both studies is in [`g5_detector_report.md`](g5_detector_report.md).

## What changed and what did not

The trial changed placement only. For each IDR interval, every eligible site
was ranked by HMAC-SHA256 using the scheduling subkey derived from a fresh
per-clip key; the first 240 ranked sites carried a fresh 30-byte packet. The
carrier, six covers, payload length, feature definitions, 21 threshold
detectors, 33 logistic configurations, leave-one-source-out folds, and
cluster-bootstrap settings were unchanged. No parameter was selected from the
score. All six new streams passed byte-length, eligibility-position, targeted
change, untargeted-sign, packet recovery, replay, and dual-decoder checks.

## Result

The original dense placement scored best pooled out-of-fold AUC **1.000**
(95% source-cluster bootstrap CI 1.000–1.000; 6/6 paired wins). The sparse
placement reduced this to **0.777778** (CI 0.666667–1.000000; 6/6 paired
wins) for `logistic::global_class_sign::C=1`. Five of 54 signal
configurations exceeded 0.70 and 34 exceeded 0.60. All three occupancy
negative controls scored 0.500. Both the `<= 0.70` hard limit and the `<= 0.60`
aim were missed. The single allowed retry is exhausted; no further tuning was
done. This prototype is framed as encryption-only, not undetectable.

## Evidence

- Protocol: [`g5_sparse_trial_protocol.md`](g5_sparse_trial_protocol.md)
- Embedding evidence: [`g5_sparse_embedding_evidence.json`](../outputs/g5_sparse/evidence/g5_sparse_embedding_evidence.json)
- Detector results: [`g5_sparse_detector_results.json`](../outputs/g5_sparse/evidence/g5_sparse_detector_results.json)
- Detector table: [`g5_sparse_detectors.csv`](../outputs/g5_sparse/evidence/g5_sparse_detectors.csv)
- Scope, methods, and limits: [`g5_detector_report.md`](g5_detector_report.md)
