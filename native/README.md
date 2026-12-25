# Native compiled core for I2 adaptive VideoProcessing

Zig 0.14.1 implementation of the I2 adaptive sender and receiver: CAVLC H.264
parsing, eligible-site selection, adaptive/uniform/penalized weight
computation, GF(2) syndrome DP, Ascon-AEAD128 encryption and authentication
with SCSS-264 header/nonce/replay rules, and key derivation
(SHA-256/HMAC-SHA-256/HKDF-SHA-256). There is no Python in the hot path.
Global HMAC selection and the broad-pool slice-stratified selector are both
implemented.

## Build and test

From the repository root (substitute the Zig executable on your machine):

```bash
cd native
"$ZIG" build -Doptimize=ReleaseFast    # -> native/zig-out/bin/vp_native(.exe)
"$ZIG" build test                      # Zig unit tests (DP brute-force, VLC, crypto, weights)
cd ..
python scripts/run_i2_native_bench.py  # warmup + 3 rounds/clip, samples RSS
PYTHONPATH=src python -m unittest tests.unit.test_native_i2 -v
python scripts/run_g4_native_bench.py  # all four broad-pool arms, six clips
PYTHONPATH=src python -m unittest tests.unit.test_native_i2_broad -v
```

`cavlc_tables.zig` is generated from `src/videoprocessing/cavlc_tables.py` by
`gen_cavlc_tables.py` and checked in so the native build has no Python
dependency.

## CLI

```
vp_native embed   --cover cover.h264 --out stego.h264 --key <clip> [--mode MODE] [--selector SELECTOR]
                  [--trace FILE [--trace-weights]] [--plaintext TEXT | --plaintext-hex HEX]
vp_native recover --cover stego.h264 --key <clip> [--mode MODE] [--selector SELECTOR] [--out plaintext.bin]
                  [--last-accepted-counter N] [--trace FILE]
vp_native inspect --cover cover.h264 [--trace sites.txt] [--quiet]
```

`--key <clip>` derives the same domain-separated SCSS-264 key material as the
Python generator (`SCSS-264/I2-adaptive/v1/<clip>/p64-30b`). Explicit
`--master-key-hex`, `--epoch`, `--tag-bits` overrides are available for tests.

Cost modes:

* `local-consistency` (design A): weight = `6 + 2*agree - available` in `[2, 10]`
* `uniform-control` (design A control): weight 4 for every candidate
* `local-penalized` (design B): local-consistency weight + 16 in `[18, 26]`
* `local-penalized-slice-stratified`: penalized costs with balanced per-slice quotas

`--selector global` (default; alias `hmac-global`) ranks all eligible sites
together. `--selector slice-stratified` (alias `hmac-slice-stratified`) ranks
slices and candidates separately with HMAC-SHA-256, gives slices balanced
quotas in keyed order, and then takes the highest-ranked candidates within
each slice. The original three `--mode` values use the global selector by
default, so their output is unchanged.

Both sender and receiver parse the cover stream, select the `20*n_b` sites,
read the signs from the input bytes, and apply the same block parity columns.
The sender solves each 4096-state DP and XORs the sign bit of the chosen bytes
in place, so the EBSP length and emulation prevention bytes are unchanged. The
receiver reconstructs the 240-bit packet, parses the SCSS-264 header, rejects
stale counters (`Replay`), and authenticates the payload with Ascon-AEAD128
(`AuthenticationFailed` on tamper/wrong key).

Exit codes: `0` ok, `2` authentication failed, `3` replay, `4` other packet
format/profile errors, `64` usage, `65` parse/embed error, `66` I/O error.
Successful runs print one JSON object on stdout.

The original six-clip benchmark evidence is in
`outputs/i2_adaptive/native/i2_native_bench.json` and `.md`. The six broad-pool
clips, all four registered arms, byte-for-byte parity, recovery and replay
checks, raw per-round wall-clock times and sampled RSS are in
`outputs/i2_adaptive/native_broad_g4/g4_native_bench.json` and `.md`.
