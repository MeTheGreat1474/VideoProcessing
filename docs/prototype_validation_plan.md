# SCSS-264 Prototype Validation Plan

**Status:** Validation runs G0–G7 complete. G0 PASS; G1 PASS; G2 PASS after the permitted interval-length pivot (primary FAIL retained); G3 PASS; G4 FAIL (lightweight CPU claim rejected); G5 FAIL after the one permitted sparse retry (encryption-only reframing); G6 PASS for safe rejection at the stated scope; G7 PASS on the single bounded engineering test case. **Overall feasibility: no-go for lightweight, undetectable covert video transmission; the tested pipeline works as an encryption-only engineering demonstration only.**  
**Started:** 2026-12-24 (Asia/Kuala_Lumpur).  
**Source:** [`Video_Steganography_Feasibility_Report.pdf`](<C:/Users/ahmad/Documents/deepseek-harness/VP Research/Video_Steganography_Feasibility_Report.pdf>), especially Sections 8–9 and the 48-hour falsification sprint.  
**Gate results:** Each gate gets a `docs/gN_*_report.md` decision record and machine-readable evidence under `outputs/reports/gN/`.

## 1. Purpose and claim boundary

SCSS-264 is a **conditional** candidate: flip the sign of selected trailing ±1 luma residuals in non-reference H.264/AVC B-slices, preserving bitstream length and carrying one authenticated 16–64 byte packet per selected GOP. This plan converts the report's recommendations into falsifiable gates.

A gate verdict applies only to the stated test inputs and criteria. Passing G0 does not show that the covert channel works; passing G0–G7 would support a limited feasibility claim, not "undetectable", "robust to transcoding", or "secure against all adversaries". A failed gate is a result: apply its failure action and preserve the evidence.

Out of scope for the first prototype: CABAC, resizing/cropping/re-encoding robustness, live joins or dropped IDRs, key management, side-channel resistance, forward secrecy, and digital signatures.

## 2. Execution rules

1. **Run gates in order:** G0 → G1 → G2 → G3 → G4 → G5 → G6 → G7. Do not claim a later gate passed while an earlier required gate is failed.
2. **Record the verdict before moving on.** Every gate ends as `PASS` or `FAIL` with a reason in `docs/`. On failure, apply the gate's prescribed pivot. Never relax a threshold, drop inconvenient clips, or tune until the numbers look acceptable.
3. **Freeze parameters before measuring.** Commit the configuration, random seeds, encoder settings, payload/rate profile, and clip list before collecting results. Report all clips and all detectors attempted.
4. **Crypto stays standalone at G0.** Build and test the AEAD wrapper only. Do not integrate it with the CAVLC carrier until G1 and G2 have reported, following the report's 48-hour sprint ordering.
5. **Keep raw evidence.** Generated JSON/CSV/logs go under `outputs/reports/gN/`; reusable code goes under `src/videoprocessing/`; one-off runners under `scripts/`; tests under `tests/`. No secrets or large media in version control.
6. **Report distributions.** Use per-clip minima and the full set of measurements, not just means. State the machine, Python version, FFmpeg version, decoder versions, and exact commands.

Working environment for the first run: Windows, Python 3.14.5, NumPy and Pillow already present, no `pytest`/`ruff`/`mypy` installed, FFmpeg/FFprobe 6.1.1 available. G0 uses only the Python standard library and `unittest`.

## 3. Gate summary

| Gate | Question | Pass criterion | Failure action |
|---|---|---|---|
| **G0** | Are AEAD, tag truncation, nonce uniqueness, and replay policy correct? | All official Ascon-AEAD128 known-answer vectors pass; every reused/modified nonce or tag is rejected by policy tests; zero key/nonce reuse across ≥100,000 test packets. | Fix the wrapper before carrier work; never parameterise around AEAD misuse. |
| **G1** | Does legal sign flipping survive real H.264/CAVLC bitstreams? | 20 mixed CAVLC streams: FFmpeg and a second H.264 decoder report no errors/warnings; output length equals CAVLC cover; only targeted non-reference B-pictures differ from cover decode; every embedded bit recovered with authentication disabled. | Redesign slice/EBSP guard or narrow the profile; if legal flips cannot be guaranteed, abandon the baseline. |
| **G2** | Are there enough EBSP-safe sites in ordinary video? | ≥6 clips, UVG 720p/1080p plus surveillance-like content, all IDR intervals: ≥240 safe sites per selected GOP (16 B + 64-bit tag), stretch target 688 sites (64 B + 128-bit tag). Report distribution. | Lengthen interval, lower payload to 16 B or tag to 64 bits; if 240 bits are not found in 30 s of ordinary content, stop. |
| **G3** | Is the visual distortion small? | On the G2 clips: PSNR ≥45 dB and SSIM ≥0.995 per clip, no visible flicker/local blocking versus decoded CAVLC cover. | PSNR 40–45 dB: reduce payload or restrict smoother GOPs honestly; below 40 dB stop claiming "no visible artefact". |
| **G4** | Is it lightweight on CPU? | Timed 720p sender (analyse, embed, write) and receiver (parse, recover, verify) both ≥30 fps, with memory far below a research-codec stack. | 15–30 fps is near-real-time; below 10 fps or requiring GPU rejects the lightweight claim. |
| **G5** | Do simple statistical detectors separate stego from cover? | Clip-disjoint supervised tests on sign/coefficient histograms and block co-occurrences report held-out AUC; aim ≤0.60 and no simple detector >0.70. | Any simple detector >0.70 means undetectability failed: try sparser scheduling once, otherwise reframe as encryption-only. |
| **G6** | Does it fail safely under corruption, re-encoding, and replay? | Corrupted/truncated/re-encoded packets fail authentication 100% without plaintext release; replayed accepted packets rejected; no crash or uninitialised output. | Fix protocol inconsistencies; if robust recovery is required, pivot to the Section 7 fallback. |
| **G7** | Does the complete system work on a real clip? | 30–60 s 720p clip: one 16 B (stretch 64 B) telemetry record per selected GOP; exact recovery, 100% tag-valid acceptance, 100% forged rejection, full reproducible logs. | No demonstration, no feasibility claim. Package the partial/negative result. |

Thresholds are provisional research gates from the feasibility report, not security proofs.

## 4. Gate execution details

### G0 — AEAD, tag, nonce, and replay policy

**Deliverable:** a standalone `videoprocessing.crypto` package with a pure-Python NIST SP 800-232 `Ascon-AEAD128` primitive and the SCSS-264 key/packet/replay wrapper.

- **Primitive verification:** implement encryption and decryption from NIST SP 800-232 (August 2025), Section 4, and check every one of the 1,089 vectors in the official `ascon-c` KAT file. Pin the upstream commit and SHA-256 in `tests/data/asconaead128/PROVENANCE.md`.
- **Key profile:** 128-bit key, 128-bit nonce, full 128-bit tag from the primitive. The wrapper accepts only 64-bit or 128-bit tag profiles; the profile is fixed when a key/session is created. A 64-bit profile uses the leftmost 64 bits (first 8 bytes) of the full tag. There is no per-packet arbitrary tag length or downgrade.
- **Key separation:** derive independent 16-byte `K_enc` and `K_sched` from the 128-bit master key with HKDF-SHA256 and distinct labels. The master key is never passed directly to Ascon-AEAD128. Verify against RFC 5869 known-answer vectors and add separation tests.
- **Packet format:** 6-byte header `version_flags || payload_len || counter_le32` as associated data, ciphertext, then 8- or 16-byte tag. `version_flags` carries version 1 in the high nibble and the tag selector in bit 0; reserved bits are zero. Total wire size is 30–86 bytes for the prototype's 16–64 byte plaintexts. Sender enforces the 16–64 byte working range; the receiver uses `payload_len` to locate the tag.
- **Nonce construction:** `N = epoch_le64 || counter_le32 || 0^32`; sender counter increments for every packet. New sessions default to a fresh random 64-bit epoch and can export/restore state so a resumed sender continues its counter rather than resetting it. Counter exhaustion raises rather than wraps.
- **Replay policy:** receiver reconstructs the nonce from its expected epoch and the header counter; it requires a strictly increasing counter that has not been accepted, and updates state only after successful authentication. Replayed, stale, wrong-epoch, wrong-key, wrong-profile, malformed, and tampered packets are rejected without returning plaintext.
- **Evidence:** unit-test command with counts; KAT source hash; 100,000-packet uniqueness run using a fixed test key/epoch and varied 16–64 byte plaintexts, recording every nonce and asserting no duplicates; JSON in `outputs/reports/g0/` and decision in `docs/g0_aead_report.md`.
- **Explicit non-goal:** a Python-level functional audit, not a side-channel or production hardening review. Durable storage of exported state across process crashes is an integration requirement; the wrapper provides state export/restore and fresh-epoch default, and any caller that deliberately reuses an old key/epoch snapshot violates the protocol.

### G1 — Carrier map and legal flip test

Start with one stock H.264/CAVLC clip as the report's 48-hour sprint requires, then expand to 20 mixed CAVLC streams covering varied content and encoder settings. Freeze the encoder/profile settings before testing.

1. Parse slices and identify non-reference B-slices (`nal_ref_idc == 0`, slice type B), CAVLC residual blocks, and trailing ±1 luma coefficients.
2. Define the candidate order/permutation and EBSP-safe guard. A site is eligible only if flipping its sign cannot create a forbidden start-code emulation byte in the EBSP.
3. Embed pseudo-random bits by sign flips only; do not rewrite token lengths, re-encode, change containers, or alter reference slices.
4. Decode cover and stego with stock FFmpeg and a second independent H.264 decoder. Fail on any error/warning.
5. Parse before and after: total byte length must equal the CAVLC cover; only targeted non-reference B-picture output frames may differ; with authentication disabled, recover every embedded bit.

Record commands, encoder/decoder versions, per-stream results, byte counts, decoder logs, frame-difference summaries, and recovery counts.

### G2 — EBSP-safe capacity

Use at least six ordinary clips spanning UVG 720p/1080p and surveillance-like content; record exact source, license, clip IDs, frame counts, bitrates, and encoder settings before counting. For every IDR interval, count eligible trailing ±1 luma sites after the EBSP guard over all non-reference B-slices. Report per-clip, per-GOP, and overall distributions (minimum, median, maximum, percentiles), plus the fraction of eligible sites needed. Do not extrapolate from one clip. Evaluate the default 240-site target and the 688-site stretch target separately.

### G3 — Visual quality

Use the same clips and GOPs as G2. Compute PSNR and SSIM of decoded stego against decoded CAVLC cover, with per-clip minima and frame-level distributions. Perform a blinded visual spot check for flicker, local blocking, and repeated-pattern artifacts. Do not substitute PSNR for visual inspection or claim perceptual transparency from one metric. If PSNR falls in 40–45 dB, either reduce payload/rate or restrict to smoother GOPs and label the restriction as a limitation.

### G4 — CPU timing

Benchmark on the named study machine at 720p. Time end-to-end sender (parse/analyse, embed, write) and receiver (parse, recover, verify) separately and combined; report fps, wall-clock distributions over repeated runs, payload/tag profile, clip set, warm-up policy, and peak memory. Keep baseline cover-only timing to separate parsing cost from embedding overhead. A GPU-dependent or research-codec-dependent path does not meet the lightweight target.

### G5 — Detector study

Freeze stego and cover datasets before training. Use clip-disjoint train/test folds to prevent leakage from the same source appearing in both. Supervised classifiers use interpretable features from sign/coefficient histograms and block co-occurrences; record every model, hyperparameter, fold, feature ablation, and confidence interval. The target is held-out AUC ≤0.60 and no simple detector >0.70. This is a bounded empirical test, not a proof of undetectability.

### G6 — Integrity and robustness stress

Test bit corruption in header, ciphertext, and tag; truncation at multiple offsets; insertion of extra bytes; wrong key/epoch/nonce; replay of accepted and stale packets; and re-encoding at multiple CRFs/resolutions/containers. Every modified packet must fail authentication without releasing plaintext or partial state, and re-encoded carriers must normally fail tag verification. Log each test vector and expected/actual outcome. Robust recovery after re-encoding is not promised; if it becomes a requirement, use the report's fallback and re-plan.

### G7 — End-to-end demonstration

Use a 30–60 s 720p CAVLC clip prepared with frozen settings. Embed a 16-byte telemetry record per selected GOP (and the 64-byte stretch where capacity allows), transmit/consume the modified bitstream, and recover with the receiver. Include positive tests (all valid payloads recovered exactly) and negative tests (forged tag, tampered header/ciphertext, replayed packet, wrong key/epoch rejected). Save the source clip manifest, parameters, commands, packet log, recovery log, decoded-video checks, and final report. Only after this passes may the prototype be described as demonstrated at the tested scope.

## 5. Evidence layout and reporting

```text
configs/                  frozen parameters/seeds for each gate
scripts/                  reproducible runners (for example run_g0_validation.py)
src/videoprocessing/      reusable implementation
tests/                    unit/integration tests and pinned KAT data
outputs/reports/gN/       raw JSON/CSV/logs from gate runs
docs/gN_*_report.md       verdict, commands, evidence, limitations, next action
docs/prototype_validation_plan.md
```

Each gate report answers: what ran, on what inputs, what thresholds applied, what happened (including every failure), the verdict, and the next action. A gate marked `PASS` links its machine-readable evidence; a gate marked `FAIL` names the pivot chosen or the stopping decision.

## 6. Current status

| Gate | Status | Evidence / note |
|---|---|---|
| plan | Created | This document. |
| G0 | PASS | 52/52 unit tests; all 1,089 official Ascon-AEAD128 KAT vectors pass; 100,000 packets per tag profile (200,000 total) with 200,000 unique nonces recorded and 0 duplicates. Evidence: [`docs/g0_aead_report.md`](g0_aead_report.md), [`outputs/reports/g0/g0_evidence.json`](<../outputs/reports/g0/g0_evidence.json>). |
| G1 | PASS | 20/20 frozen Main/CAVLC streams passed all 31 checks each: 58 unit tests OK; 31,402/31,402 carrier bits recovered; FFmpeg 6.1.1 and OpenH264 2.5.0 both decoded 401 cover and 401 stego frames cleanly; both changed exactly the 141 targeted non-reference B display frames; cover and stego total 1,038,469 bytes each. Evidence: [`docs/g1_carrier_report.md`](g1_carrier_report.md), [`outputs/g1/evidence/g1_validation.json`](<../outputs/g1/evidence/g1_validation.json>). Crypto stayed standalone; the corpus is a legality test, not a capacity sample. |
| G2 | PASS after permitted pivot; primary FAIL retained | Primary frozen 5 s GOP: 10/16 intervals met 240 sites; the retail clip had only 23–83 per interval and failed the gate. All six primary streams decoded cleanly in both decoders. The pre-registered failure action lengthened only both CCTV intervals to 30 s; the revised six selected intervals all met 240 (minimum 298, retail), 5/6 met the 688 stretch target, and all six decoded cleanly in FFmpeg and OpenH264. Evidence: [`docs/g2_capacity_report.md`](g2_capacity_report.md), primary [`outputs/g2/evidence/g2_capacity.json`](../outputs/g2/evidence/g2_capacity.json), revised [`outputs/g2_v2/evidence/g2_capacity.json`](../outputs/g2_v2/evidence/g2_capacity.json), combined [`outputs/g2/evidence/g2_intervals.csv`](../outputs/g2/evidence/g2_intervals.csv). No embedding occurred; crypto stayed standalone. |
| G3 | PASS | All 6 primary streams (30-byte real packet, 240 bits) passed every technical and quality check: lowest per-frame luma PSNR 52.13 dB and SSIM 0.999426 (both far above 45 dB / 0.995); chroma byte-identical; all packets recovered/authenticated, replay rejection and untargeted-site checks passed; FFmpeg and OpenH264 clean. A static blinded sheet review of 13 rows found no obvious local blocking, repeated pattern or flicker-like difference; it was completed before unblinding and is not a human perceptual study. Optional 86-byte profile passed on 5/5 eligible clips (Retail not eligible at 298 sites); lowest 47.62 dB / 0.998311. A sampling amendment (all changed frames when at most five exist) is recorded, with no change to carrier or thresholds. Evidence: [`docs/g3_visual_report.md`](g3_visual_report.md), [`outputs/g3/evidence/g3_visual_quality.json`](../outputs/g3/evidence/g3_visual_quality.json), [`outputs/g3/evidence/visual_review.json`](../outputs/g3/evidence/visual_review.json). |
| G4 | **FAIL** | Three timed rounds on four 720p clips: only 1/8 required sender/receiver medians reached 30 fps; slowest was Yacht Ride sender at 2.82 fps. Sender medians 6.67, 2.82, 14.35, 18.13 fps; receiver medians 13.58, 5.76, 28.84, 36.41 fps. Highest sampled RSS 1061 MiB. Per protocol, below 10 fps rejects the lightweight claim. Evidence: [`docs/g4_cpu_timing_report.md`](g4_cpu_timing_report.md), [`outputs/g4/evidence/g4_cpu_timing.json`](../outputs/g4/evidence/g4_cpu_timing.json), [`outputs/g4/evidence/g4_cpu_timing.csv`](../outputs/g4/evidence/g4_cpu_timing.csv). |
| G5 | **FAIL** | Original dense placement: best held-out AUC 1.000 (prefix block-pair detector), 34/54 signal configurations above 0.70. The one predeclared sparse-schedule retry reduced the best AUC to 0.778 (95% source-cluster bootstrap CI 0.667–1.000, 6/6 paired wins) but still exceeded the 0.70 hard limit and missed the 0.60 aim; occupancy controls stayed 0.500. No further schedule tuning. Undetectability is rejected; reframe as encryption-only. Evidence: [`docs/g5_detector_report.md`](g5_detector_report.md), [`outputs/g5/evidence/g5_detector_results.json`](../outputs/g5/evidence/g5_detector_results.json), [`outputs/g5_sparse/evidence/g5_sparse_embedding_evidence.json`](../outputs/g5_sparse/evidence/g5_sparse_embedding_evidence.json), [`outputs/g5_sparse/evidence/g5_sparse_detector_results.json`](../outputs/g5_sparse/evidence/g5_sparse_detector_results.json). |
| G6 | PASS | Packet stage: 3007/3007 mutations safely rejected with zero plaintext; carrier stage: 6/6 primary streams reconstructed exactly, 18/18 mutants safely rejected, replay rejected, state intact. Re-encoding: 40/40 raw/MP4 artifacts valid, decoded, and parsed; 0/40 returned plaintext; 30 were rejected at framing/policy and 10 (Retail) were capacity-limited below 240 sites. None of the 30 reached AEAD tag verification, so this is safe rejection and non-recoverability, not re-encoding recovery. G4 FAIL and G5 FAIL remain. Evidence: [`docs/g6_auth_integrity_report.md`](g6_auth_integrity_report.md), [`outputs/g6/evidence/g6_auth_integrity.json`](../outputs/g6/evidence/g6_auth_integrity.json), [`outputs/g6/evidence/g6_reencoding.json`](../outputs/g6/evidence/g6_reencoding.json). |
| G7 | PASS (single bounded demo) | One lossless-concatenated 60 s 1800-frame 1280x720 Main/CAVLC clip: 12,049,231 bytes cover and stego, 1800 slices with IDRs at 0/900. All 1168 assigned bits correct; 599 signs/508 EBSP bytes changed only at assigned sites. Primary 16 B telemetry recovered exactly in both GOPs with counters 0→1; stretch 64 B recovered exactly in GOP 1 (GOP 0 capacity-limited: 298<688). 7/7 controlled negative cases, no plaintext/state damage. FFmpeg and OpenH264 both decoded 1800 cover and stego frames cleanly. This bounded demo does not reverse G4/G5 FAILs or imply re-encoding recovery or overall feasibility. Evidence: [`docs/g7_end_to_end_report.md`](g7_end_to_end_report.md), [`outputs/g7/evidence/g7_demo_evidence.json`](../outputs/g7/evidence/g7_demo_evidence.json), [`outputs/g7/manifest.json`](../outputs/g7/manifest.json). |

## 7. Follow-up I2: adaptive embedding and compiled core (2026-12-25)

This separately pre-registered follow-up is **not** a replacement or reversal
of the original G0–G7 row outcomes. G4 and G5 remain historical **FAIL**
results for the original Python/research formulation. I2 asks whether a
cost-guided choice among adaptive syndrome solutions can reduce the fixed
statistical footprint while a compiled sender/receiver meets the lightweight
targets. It uses prepared CAVLC H.264 files only.

| Target | Result | Verdict |
|---|---|---|
| One-shot held-out detector AUROC hard limit ≤ 0.70 | Pre-declared legacy best 0.666667 (source-cluster bootstrap 95% interval 0.611111–0.777778); best morphology 0.666667; occupancy negative controls 0.500 | **PASS** for the hard limit |
| Research aim ≤ 0.60 | 0.666667 | **NOT MET** |
| Compiled sender and receiver each ≥ 30 fps median in every tested mode | Clean isolated benchmark: worst sender 266.11 fps, worst receiver 273.84 fps; all 12 clip/mode paired outputs match Python | **PASS** |
| Peak working set ≤ 256 MiB | Maximum sampled 41.86 MiB | **PASS** |
| Correctness, controlled rejection, objective visual quality | 6/6 confirmation streams exact packet/authentication/replay/site/dual-decoder checks; visual worst PSNR 60.84 dB, SSIM 0.999967 over 3,116 frames; packet audit 1,440/1,440 bit mutants and carrier audit 233/233 changed-byte mutants rejected with no plaintext; valid next counter accepted after chained rejections | **PASS** |

**Interpretation:** all pre-registered hard engineering gates passed, but the
stronger research aim did not. The six-clip confidence interval still includes
values above 0.70, so this is bounded evidence for the fixed test, not proof of
general or universal undetectability. It does not establish recovery after
re-encoding, live-video operation, or an overall feasibility pass.

The freeze, method, confirmation evidence, exact acceptance table, detector
results, clean benchmark, integrity audit, and execution deviations are in
[`docs/i2_adaptive_detection_report.md`](i2_adaptive_detection_report.md).
The first native benchmark ran concurrently with two scientific evaluators,
was contaminated and is retained only as `_contaminated`; it is excluded from
the claim above. A clean rerun observed no other Python process at start or
end.
