# I2 method freeze before one-shot confirmation

Date: 2026-12-25 (Asia/Kuala_Lumpur). This file is written before the first
stego embedding of any confirmation cover. It records the chosen method,
code, inputs and analysis. Do not edit it after confirmation begins; put
outcomes in a separate report.

## Selected method and the development evidence supporting it

The selected adaptive method is **design B, `local-penalized`**, one of the
two cost designs allowed by `docs/i2_adaptive_detection_protocol.md` §4.3.
It uses the same deterministic HMAC site selection, 12-row parity columns
per 20 blocks, syndrome equation, 30-byte SCSS-264 packet, AEAD keys,
visual path and receiver as design A. Only the additive flip weights
differ: `16 + local_consistency_quarters`, integer range 18–26. The protocol
concretely named B's weights before any B stream was generated:
`docs/i2_design_b_protocol.md`, SHA-256
`079cc3e7e4d8925888514d4739906807c48a237f40006f3456e01492955595d2`.

Development was the original six prepared UVG/CCTV covers only. All six B
streams passed exact embedding/recovery, immediate replay rejection,
unchanged length and eligible counts, and clean FFmpeg and OpenH264 decodes.
The B evidence is `outputs/i2_adaptive/evidence/i2_adaptive_embedding_evidence.json`,
SHA-256 `960fca5220b84b6c23be384275ebe8b54f3d91416cc719c6dd59defffef34491`
(18 rows: A-local, A-uniform control and B). B's flip counts for
Bosphorus/Honeybee/Jockey/Yacht/Retail/Residential were 38/36/39/40/100/40.

Two frozen detector families scored these six development pairs:

- D1 copied G5 legacy suite: B's largest signal AUC was **0.6667**, from
  `single_threshold::block_pairs_prefix[11]`, cluster-bootstrap 95% interval
  [0.5000, 0.8889]. It passes the ≤0.700 hard gate but not the ≤0.600 aim.
  Evidence: `outputs/i2_adaptive/detector_legacy/local-penalized/evidence/i2_legacy_detector_results.json`.
- D2 local-sign morphology suite: B's largest AUC including univariate
  direction was **0.69444**, for `isolated_fraction` and
  `agreement_0_of_4_fraction` (directional AUCs 0.30556/0.69444); the three
  logistic pooled AUCs were 0.52778, 0.58333 and 0.58333. It also passes the
  hard gate, not the aim. Evidence:
  `outputs/i2_adaptive/detector_development/local-penalized/morphology_results.json`.

Thus the overall development worst case is **0.69444 ≤ 0.700**, while the
research aim of ≤0.600 was not reached. These are small-sample development
estimates with wide intervals and multiple predeclared comparisons; they
must not be described as unseen confirmation. Uniform-control and design A
failed at least one family and are not substituted. No constants, features
or thresholds are retuned after this freeze.

## Frozen implementation and tools

Python 3.14.5; NumPy 2.4.6; Zig 0.14.1 ReleaseFast; Windows machine with
FFmpeg and bundled OpenH264 decoder `tools/bin/openh264_decode.exe`.

SHA-256 of frozen files:

| File | SHA-256 |
|---|---|
| `docs/i2_adaptive_detection_protocol.md` | `acff2b8e0d797d90b73c9c5612d11db03655e8cc6aea4d64a3232ac137a98d37` |
| `docs/i2_design_b_protocol.md` | `079cc3e7e4d8925888514d4739906807c48a237f40006f3456e01492955595d2` |
| `docs/i2_holdout_protocol.md` | `597d4df708d7f1b73f43b394576819a5643c582c6149fdaa3ed2cfd8e5fa93da` |
| `src/videoprocessing/syndrome.py` | `9e5e66cd5cfdbb9ba56c3ccc17d4e1163d290074f0403058bc5faa68c2bad4af` |
| `src/videoprocessing/carrier.py` | `9a549281b50551cd68a389ec19b8ef28352f39b9bc5e5d9695c721ecd0159623` |
| `src/videoprocessing/cavlc.py` | `02d76d76f7cc65819f4e1709e3e6cf692f48917d5f960a7467eb9ba6e0ea0c72` |
| `src/videoprocessing/crypto/scss264.py` | `5831933f2f9be91e38313d35a26cec7c06c2b835b46d111416d55cdda2d4ab95` |
| `scripts/generate_i2_confirmation.py` | `c9cac153a912b2d2bf089e8e269685b79d04b70563fd541e8344dfdafdaaa236` |
| `scripts/evaluate_i2_confirmation_legacy.py` | `4d90002c5c7f6a4f0f4e3581b09636a53df1a054104e66d5a8d099f5d699ecb4` |
| `scripts/evaluate_i2_confirmation_morphology.py` | `afdca545b5e3efd5ebe582ceaf67ae18970416fb84d56dc96f7a7b797516e0e8` |
| `native/zig-out/bin/vp_native.exe` | `6c7f7909833b61c48a64807acf35f06d0beb8b19e54866033f19fdef5dcaad62` |
| `outputs/i2_adaptive/holdout/evidence/holdout_build_manifest.json` | `aba34dd9654d42d0d286d5fdff7cf4f9df9017839e035b2d63905fb94e55ded9` |

The confirmation evaluators are copies of the frozen development D1/D2
implementations with only dataset locations, mode constrained to B,
confirmation labels and provenance text changed; feature formulas, folds,
thresholds and seeds are unchanged. The compiled core reproduces all 18
Python development reference streams byte-for-byte and provides the same
B mode; Python generates the one-shot evidence.

## Confirmation inputs and keys

Inputs are the six fixed external Xiph/DERF covers listed in
`docs/i2_holdout_protocol.md`, already encoded and hashed in the holdout
manifest. The generator verifies each cover SHA-256 before embedding and
records it again. It was run only after this freeze, selecting
`--modes local-penalized`, with all six clips.

Each confirmation clip gets a fresh 128-bit AEAD master key and fresh
64-bit epoch from Python `secrets.token_bytes` using operating-system
randomness. No development or G0–G7 secret is reused. The scheduling key is
derived from that fresh master by the frozen SCSS-264 KDF; key material is
recorded in confirmation evidence for reproducibility. The packet is the
real fixed `p64-30b` profile for plaintext `I2 adaptive pkt!`.

## Analysis commitment

Score the six generated stego streams against their six holdout covers
once with D1 and D2. Report both families and the maximum AUC over their
predeclared configurations, including both univariate directions. Hard gate
≤0.700; research aim ≤0.600. No failed confirmation source, capacity
failure, or unfavourable detector is dropped. The one-shot outcome will be
reported separately whether pass or fail.
