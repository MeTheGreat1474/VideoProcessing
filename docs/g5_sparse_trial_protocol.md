# G5 sparse-scheduling trial protocol

Status: frozen before generating any sparse-schedule stream or inspecting its
detector scores.

## Why this trial exists

The predeclared G5 study found that the dense G3 placement was easy to
separate from cover: the first 240 eligible signs in each GOP were replaced
by packet bits, and prefix sign and block-pair features reached out-of-fold
AUC 1.000. The source report permits one remediation: “Try sparser
scheduling only once; otherwise reframe as encryption-only and say so.”
This is that single trial. The original G5 evidence is retained unchanged.

The G3 placement selected the first 240 eligible sites in each IDR interval.
The report's intended design instead calls for a keyed pseudorandom schedule
over the carrier sites in the GOP. This trial implements that placement.
It does not change the carrier, the cover, the packet, the number of bits
carried per GOP, the detector features, the folds, the models or the scoring.

## One declared change

For each IDR interval, rank every eligible site in that interval by a keyed
pseudorandom function derived from a scheduling key, then use the first 240
sites in that ranking. On a cover that starts at IDR keyint 900, the Bosphorus
interval has 210,334 eligible sites; selecting 240 therefore spreads changes
across the interval instead of concentrating them at its start. For example,
the dense G3 stream changed only display frame 1, whereas the sparse schedule
is expected to touch sites throughout the GOP. No threshold or parameter is
selected from the result.

### Keys and fresh encryption

This is a new sender configuration, so it uses fresh AEAD keys and fresh
nonces; it does not reuse a G3 encryption key or packet. For each clip:

- `domain = "SCSS-264/G5-sparse-trial/v1/" + clip + "/p64-30b"`
- `master = SHA256(UTF8(domain + "|master-key"))[:16]`
- `epoch = little_endian_uint64(SHA256(UTF8(domain + "|epoch"))[:8])`
- `AeadKey.generate(TagProfile.BITS_64, master_key=master, epoch=epoch)`

The existing HKDF in `derive_scss264_subkeys(master)` returns `(K_enc,
K_sched)` with distinct SCSS-264 labels. `K_enc` is used only by the AEAD;
the scheduler below uses `K_sched` as an HMAC-SHA256 key. The deterministic
key material is published so the experiment can be reproduced. It is not a
claim of secrecy for this trial; a real deployment must generate a fresh
secret master key.

Each clip's single sender session starts at counter zero. The plaintext is
the same 16-byte `SCSS-264 G3 P64!` test payload used by G3. The BITS_64
profile produces a 30-byte (240-bit) packet. Each stream has only one packet
because each G2 v2 stream has one IDR interval (the measured manifests show
one IDR per cover). If an interval cannot fit 240 sites, the trial stops
rather than changing a parameter.

### Keyed site order

Eligible sites are the frozen G1 EBSP-safe trailing-sign sites in decode
order. Let `j` be the zero-based index of a site in the cover's complete
eligible-site list, and let `i` be the zero-based IDR interval containing
that site. For each site in interval `i`, compute

```
HMAC-SHA256(
    key = K_sched,
    message = UTF8("SCSS-264/G5-sparse-trial/v1/site-order")
              || uint32_big_endian(i)
              || uint32_big_endian(j),
)
```

Sort that interval's sites by the 32-byte digest ascending, breaking a tie
by smaller `j`. Assign the 240 packet bits, most significant bit first in
wire order, to the first 240 sites in this order. Set those sites to their
assigned bits using the unchanged `embed_bits` carrier operation. All other
eligible sites keep their cover sign. The receiver reconstructs the same
ranking from `K_sched`, interval number and candidate ordinal, reads the bits
in rank order, parses the packet, and calls the unchanged receiver. It must
recover and authenticate the packet and reject an immediate replay.

## Validity checks on the generated streams

Before detectors run, generation must confirm for every clip: byte length is
unchanged; the eligible-site count and positions are unchanged; changes are
confined to the 240 selected signs; every selected bit equals its packet bit;
every untargeted sign is unchanged; all interval packets authenticate;
immediate replay raises `ReplayError`; and both FFmpeg and the bundled
OpenH264 decoder return successfully. Failure stops the trial.

New streams are written under `outputs/g5_sparse/stego/`; they do not replace
the G3 files. Generation evidence and file hashes go under
`outputs/g5_sparse/evidence/`.

## Detector test and decision rule

The sparse detector test uses the same six G2 v2 covers and the six new
sparse-schedule stegos. It runs the identical feature definitions, 21
single-feature threshold models, 33 L2 logistic models (including the
predeclared C grid and ablations), occupancy negative control, leave-one-
clip-out folds, pooled out-of-fold ROC AUC, six-cluster bootstrap (10,000
resamples, seed 20261224), and all-reporting rule from the original G5
protocol. No new feature is invented after seeing the sparse results. The
original dense G3 streams are not included in this retest.

The original decision thresholds still apply to the best signal-feature
detector:

- AUC greater than 0.70: the hard no-simple-detector condition fails; the
  sparse retry did not rescue it and the allowed retry is exhausted.
- AUC in (0.60, 0.70]: the hard threshold is not crossed, but the stated aim
  of no simple detector above 0.60 is missed.
- AUC at most 0.60 for every signal detector: the aim is met for this fixed
  detector suite and these six clips, with the same small-sample caveat. It
  is not proof of universal undetectability.

Both the original G5 result and this one-shot sparse result must be reported.
There will be no second scheduling attempt, parameter search or threshold
change.

## Outputs

- `outputs/g5_sparse/stego/` — six new sparse-schedule H.264 streams.
- `outputs/g5_sparse/evidence/g5_sparse_embedding_evidence.json` — keys,
  schedule lists/digests, packet recovery and validity checks.
- `outputs/g5_sparse/evidence/g5_sparse_dataset_manifest.json` — hashes of
  protocol, covers, new stegos and original manifest.
- `outputs/g5_sparse/evidence/g5_sparse_detector_results.json` and
  `g5_sparse_detectors.csv` — complete scores and decision.
- `docs/g5_sparse_trial_report.md` — result and interpretation.
