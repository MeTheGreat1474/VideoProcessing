# Native compiled-core I2 benchmark

- Timestamp (UTC): 2026-12-25T06:41:04.386129+00:00
- Binary: `native\zig-out\bin\vp_native.exe` (sha256 `6c7f7909833b61c4…`, 1125376 bytes)
- Platform: Windows-11-10.0.26300-SP0; CPU count: 12
- Warmup pairs per clip/mode: 1; measured rounds: 3
- RSS sampling interval: 5.0 ms; target: median ≥ 30.0 fps and sampled peak RSS ≤ 256.0 MiB

| clip | frames | mode | sender median fps | sender peak RSS MiB | receiver median fps | receiver peak RSS MiB | fps pass | RSS pass | parity vs Python |
|---|---:|---|---:|---:|---:|---:|:---:|:---:|:---:|
| uvg_jockey_720p | 150 | local-consistency | 990.12 | 11.20 | 1103.28 | 11.18 | PASS | PASS | MATCH |
| uvg_jockey_720p | 150 | uniform-control | 981.02 | 11.20 | 1120.78 | 11.34 | PASS | PASS | MATCH |
| uvg_jockey_720p | 150 | local-penalized | 1011.09 | 11.52 | 1142.20 | 11.18 | PASS | PASS | MATCH |
| uvg_yacht_ride_720p | 150 | local-consistency | 266.98 | 41.73 | 276.74 | 41.70 | PASS | PASS | MATCH |
| uvg_yacht_ride_720p | 150 | uniform-control | 269.92 | 41.86 | 275.01 | 41.72 | PASS | PASS | MATCH |
| uvg_yacht_ride_720p | 150 | local-penalized | 266.11 | 41.86 | 273.84 | 41.86 | PASS | PASS | MATCH |
| cctv_retail_720p | 900 | local-consistency | 3414.87 | 20.18 | 3522.12 | 14.12 | PASS | PASS | MATCH |
| cctv_retail_720p | 900 | uniform-control | 3500.93 | 20.67 | 3510.44 | 13.96 | PASS | PASS | MATCH |
| cctv_retail_720p | 900 | local-penalized | 3398.37 | 14.64 | 3455.78 | 14.12 | PASS | PASS | MATCH |
| cctv_residential_720p | 900 | local-consistency | 4081.08 | 16.91 | 4393.43 | 12.64 | PASS | PASS | MATCH |
| cctv_residential_720p | 900 | uniform-control | 4124.87 | 16.90 | 4479.56 | 12.64 | PASS | PASS | MATCH |
| cctv_residential_720p | 900 | local-penalized | 4026.38 | 16.91 | 4407.35 | 12.64 | PASS | PASS | MATCH |

Per-mode summary (all clips must pass both sender and receiver):

- `local-consistency`: fps pass=True, RSS pass=True, overall pass=True
- `uniform-control`: fps pass=True, RSS pass=True, overall pass=True
- `local-penalized`: fps pass=True, RSS pass=True, overall pass=True

Sender and receiver both include process startup, cover/stego file I/O, CAVLC parsing,
syndrome coding, Ascon-AEAD128 authentication and output-file writing.
