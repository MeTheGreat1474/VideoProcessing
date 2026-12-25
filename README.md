# VideoProcessing

A workspace for video-processing code, experiments, documentation, and results.

> **Status:** The SCSS-264 prototype validation gates G0–G7 have been run. The tested pipeline works as a bounded, encryption-only engineering demonstration, but the overall feasibility result is **no-go** for a lightweight, undetectable covert video channel. A 2026-12-25 follow-up (I2) introduced cost-guided adaptive embedding and a compiled implementation. It **passed the pre-registered hard gates** — held-out detector AUROC 0.666667 ≤ 0.70, worst sender 266.11 fps and receiver 273.84 fps, peak RSS 41.86 MiB, and all integrity checks — but **missed the stronger ≤ 0.60 detection aim** and remains a six-clip bounded result. A 2026-12-26 broad-pool follow-up again passed the hard detector limit (worst AUC 0.694444) but missed the ≤ 0.60 aim; its uniform-cost arm reached 0.583333 exploratorily on the same six clips. The compiled native receiver was then completed for the missing slice-stratified arm; all four broad-pool arms passed the G4 throughput and memory check on the six prepared clips (worst sender 338.84 fps, worst receiver 350.15 fps, maximum sampled RSS 113.92 MiB). This engineering pass does not erase the original Python G4/G5 failures or reverse the overall feasibility result. See [Prototype validation](#prototype-validation), the [original I2 report](docs/i2_adaptive_detection_report.md), the [broad-pool follow-up report](outputs/i2_broad_followup/i2_broad_followup_report.md), and the [native broad-pool G4 report](docs/g4_broad_native_report.md).

## Prototype validation

This project tests SCSS-264: authenticated payloads hidden as sign changes in selected H.264/AVC CAVLC residual coefficients. The implementation is Python under `src/videoprocessing/`; frozen protocols, decision reports, and machine-readable evidence are under `docs/` and `outputs/`.

| Gate | Result | Plain summary |
|---|---|---|
| G0 | PASS | Ascon-AEAD128 passed all 1,089 official vectors; 200,000 packets had unique nonces. |
| G1 | PASS | All 31,402 carrier bits recovered across 20 frozen streams; FFmpeg and OpenH264 decoded cover/stego cleanly. |
| G2 | PASS after permitted pivot; primary FAIL retained | Five-second GOPs lacked enough sites on CCTV. Lengthening only those two clips to 30 seconds met the 240-site target; Retail still could not fit the 688-site stretch. |
| G3 | PASS | Lowest per-frame luma PSNR 52.13 dB and SSIM 0.999426 on the six primary streams; blinded static review found no obvious difference. |
| G4 | **FAIL** | Only 1 of 8 required sender/receiver medians reached 30 fps; slowest was 2.82 fps. The lightweight CPU claim is rejected. |
| G5 | **FAIL** | Best held-out detector AUC was 1.000 dense and 0.778 after the one permitted sparse retry, still above the 0.70 limit. Only encryption — not undetectability — is retained. |
| G6 | PASS for safe rejection | 3,007/3,007 packet mutations and 18/18 carrier mutants were rejected without plaintext. All 40 re-encoded artifacts decoded; none returned plaintext, 30 failed framing and 10 were capacity-limited. No re-encoded artifact reached tag verification. |
| G7 | PASS on one bounded demo | One 60 s 720p clip: two primary 16-byte records and one 64-byte stretch record recovered exactly; 7/7 negative checks and dual decoding passed. |

Start with [`docs/prototype_validation_plan.md`](docs/prototype_validation_plan.md) for criteria and links to each gate report. The demo does not reverse G4 or G5, prove re-encoding robustness, or support an overall feasibility pass.

### I2 adaptive follow-up (2026-12-25)

Separate from the original frozen G0–G7 results, I2 tested a pre-declared
cost-guided selection of which eligible sign bits to flip. The one-shot
confirmation used six fresh clips and design B/local-penalized.

| Target | I2 result | Verdict |
|---|---|---|
| Held-out statistical detector AUROC, hard limit ≤ 0.70 | 0.666667 (95% source-cluster bootstrap interval 0.611111–0.777778; morphology best 0.666667) | PASS for the hard limit |
| Research aim ≤ 0.60 | 0.666667 | **Not met** |
| Compiled sender and receiver, every tested mode median ≥ 30 fps | Worst across modes: sender 266.11 fps, receiver 273.84 fps | PASS |
| Peak sampled RSS ≤ 256 MiB | Maximum 41.86 MiB | PASS |
| Exact recovery, dual decoding, objective visual quality, packet and carrier integrity | 6/6 streams; worst PSNR 60.84 dB / SSIM 0.999967; 1,440/1,440 packet-bit mutants and 233/233 changed-byte carrier mutants rejected without plaintext | PASS |

The detector hard gate is an engineering threshold, not proof of universal
undetectability: the small six-clip interval still reaches 0.777778. The
earlier Python G4/G5 failures remain historical FAIL results, and this
prepared-file experiment does not establish re-encoding recovery or live-video
performance. Details, procedure deviations (including a contaminated first
native run that was excluded and retained), and evidence are in the
[I2 report](docs/i2_adaptive_detection_report.md).

### Broad-pool follow-up (2026-12-26)

The broad-pool design B repeated the I2 question with the frozen Python cost
selector and the same 74-configuration D1+D2 detector suite on six new clips.
The primary arm passed exact recovery, dual decoding, visual quality and
integrity checks, but its worst pooled AUC was 0.694444 (hard limit ≤ 0.70
met; research aim ≤ 0.60 missed). Intentional exploratory ablations on those
same clips observed AUC 0.583333 for uniform costing, 0.694444 for
local-consistency costing and 0.722222 for slice-stratified selection. These
are descriptive, not confirmation.

A read-only scan also found 13,015,849 additional EBSP-safe trailing-sign
sites (11.186 times the frozen-scope pool total). A 1,257-site sample decoded
cleanly with FFmpeg and OpenH264, but carried no payload and was not tested
against detectors. See the [broad-pool follow-up report](outputs/i2_broad_followup/i2_broad_followup_report.md)
and its [pre-registered protocol](docs/i2_broad_followup_protocol.md).

## Project structure

```text
VideoProcessing/
├── .agents/
│   └── skills/
│       └── remove-code-comments/
│           └── SKILL.md
├── AGENTS.md
├── README.md
├── assets/                  # static supporting files: icons, fonts, sample clips
├── configs/                 # pipeline and experiment configuration
├── data/
│   ├── raw/                 # original inputs (never edit these by hand)
│   ├── interim/             # temporary, partially processed data
│   └── processed/           # clean data ready for processing or analysis
├── docs/                    # notes, reports, diagrams, and references
├── notebooks/               # exploratory analysis and throwaway prototypes
├── outputs/
│   ├── figures/             # charts, plots, and visual checks
│   ├── models/              # trained models and checkpoints
│   ├── reports/             # evaluation tables and generated summaries
│   └── videos/              # rendered or processed video files
├── scripts/                 # short, runnable entry points
├── src/
│   └── videoprocessing/     # reusable application and library code
└── tests/
    ├── unit/                # fast, isolated tests
    └── integration/         # end-to-end tests
```

Empty folders contain a zero-byte `.gitkeep` file so the directory layout is preserved when Git is added later.

## Folder rules

- **Source code:** reusable code belongs in `src/videoprocessing/`; keep one-off commands in `scripts/`.
- **Data:** treat `data/raw/` as read-only. Write intermediate results to `data/interim/` and finished datasets to `data/processed/`.
- **Outputs:** every generated artifact belongs under `outputs/`. Do not mix generated files with source code.
- **Configuration:** keep tunable values in `configs/` instead of hard-coding them. Never store passwords, API keys, or other secrets there.
- **Tests:** mirror source modules with focused tests in `tests/unit/`; place cross-component or full-pipeline checks in `tests/integration/`.
- **Documentation:** record decisions and findings in `docs/`. Use `notebooks/` for exploration, then move stable logic into `src/`.
- **Large media:** keep large videos, datasets, and model checkpoints out of version control once Git is initialized. Add ignore rules before the first commit.

## Agent guidance and skills

Read [`AGENTS.md`](AGENTS.md) before changing code. It defines the project's **Remove Code Comments** skill: when asked to strip comments, an agent removes ordinary comments without changing program behavior, while preserving functional directives, legal headers, and comment markers inside strings. The full reusable skill lives at [`.agents/skills/remove-code-comments/SKILL.md`](.agents/skills/remove-code-comments/SKILL.md).

## Reproduce

From this folder on the tested Windows machine (Python 3.14):

```sh
PYTHONPATH='src;.tools/pydeps' C:/Python314/python.exe -m unittest discover -s tests -p 'test_*.py'
```

Each gate runner lives in `scripts/` and each protocol/report in `docs/`; results already collected are in `outputs/` and are large, so avoid rerunning full gates unless you intend to replace evidence. The G6 re-encoding study and G7 decoder checks use FFmpeg and a pinned OpenH264 binary under `tools/bin/`.
