# Native compiled-core I2 benchmark

- Timestamp (UTC): 2026-12-25T05:39:36.187050+00:00
- Binary: `native\zig-out\bin\vp_native.exe` (sha256 `6c7f7909833b61c4…`, 1125376 bytes)
- Platform: Windows-11-10.0.26300-SP0; CPU count: 12
- Warmup pairs per clip/mode: 1; measured rounds: 3
- RSS sampling interval: 5.0 ms; target: median ≥ 30.0 fps and sampled peak RSS ≤ 256.0 MiB

| clip | frames | mode | sender median fps | sender peak RSS MiB | receiver median fps | receiver peak RSS MiB | fps pass | RSS pass | parity vs Python |
|---|---:|---|---:|---:|---:|---:|:---:|:---:|:---:|
| uvg_jockey_720p | 150 | local-consistency | 801.57 | 11.48 | 871.06 | 11.34 | PASS | PASS | MATCH |
| uvg_jockey_720p | 150 | uniform-control | 715.79 | 11.52 | 897.46 | 11.25 | PASS | PASS | MATCH |
| uvg_jockey_720p | 150 | local-penalized | 809.63 | 11.52 | 957.17 | 11.35 | PASS | PASS | MATCH |
| uvg_yacht_ride_720p | 150 | local-consistency | 202.36 | 41.86 | 215.07 | 41.80 | PASS | PASS | MATCH |
| uvg_yacht_ride_720p | 150 | uniform-control | 197.93 | 41.86 | 222.57 | 41.70 | PASS | PASS | MATCH |
| uvg_yacht_ride_720p | 150 | local-penalized | 210.21 | 41.86 | 227.74 | 41.70 | PASS | PASS | MATCH |
| cctv_retail_720p | 900 | local-consistency | 2628.15 | 20.68 | 2908.61 | 13.96 | PASS | PASS | MATCH |
| cctv_retail_720p | 900 | uniform-control | 2498.27 | 20.67 | 2535.91 | 13.96 | PASS | PASS | MATCH |
| cctv_retail_720p | 900 | local-penalized | 2745.61 | 20.68 | 2763.63 | 13.96 | PASS | PASS | MATCH |
| cctv_residential_720p | 900 | local-consistency | 3084.38 | 16.91 | 3475.86 | 12.64 | PASS | PASS | MATCH |
| cctv_residential_720p | 900 | uniform-control | 3387.80 | 14.34 | 3292.17 | 12.64 | PASS | PASS | MATCH |
| cctv_residential_720p | 900 | local-penalized | 2906.12 | 16.91 | 3082.64 | 12.64 | PASS | PASS | MATCH |

Per-mode summary (all clips must pass both sender and receiver):

- `local-consistency`: fps pass=True, RSS pass=True, overall pass=True
- `uniform-control`: fps pass=True, RSS pass=True, overall pass=True
- `local-penalized`: fps pass=True, RSS pass=True, overall pass=True

Sender and receiver both include process startup, cover/stego file I/O, CAVLC parsing,
syndrome coding, Ascon-AEAD128 authentication and output-file writing.
