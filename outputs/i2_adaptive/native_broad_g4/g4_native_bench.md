# Broad-pool native G4 benchmark

- Timestamp (UTC): `2026-12-25T17:04:28.824327+00:00`
- Binary: `native\zig-out\bin\vp_native.exe`; SHA-256 `4e2038810d54453452fff4915bcd13f6c8283b5615334929be6d9ca1c10b9173`; 1242112 bytes
- Platform: Windows-11-10.0.26300-SP0; CPU count 12; Python 3.14.5
- Warmup pairs per clip/arm: 1; measured rounds: 5
- Thresholds: median sender **and** receiver ≥ 30.0 fps; peak sampled RSS ≤ 256.0 MiB.
- Measured medians: 48 sender/receiver directions over 24 clip × arm pairs.

| arm | clip | frames | sender fps | sender RSS MiB | receiver fps | receiver RSS MiB | parity | replay rejected | G4 |
|---|---|---:|---:|---:|---:|---:|:---:|:---:|:---:|
| local-penalized | ducks | 500 | 342.38 | 85.74 | 355.36 | 85.74 | MATCH | YES | PASS |
| local-penalized | fourpeople | 601 | 5549.05 | 8.59 | 6582.63 | 7.41 | MATCH | YES | PASS |
| local-penalized | in_to_tree | 500 | 1570.28 | 19.97 | 1636.79 | 13.67 | MATCH | YES | PASS |
| local-penalized | johnny | 601 | 9536.66 | 6.84 | 10163.07 | 5.57 | MATCH | YES | PASS |
| local-penalized | sintel | 1253 | 3466.68 | 22.30 | 3643.91 | 20.93 | MATCH | YES | PASS |
| local-penalized | vidyo1 | 601 | 5767.56 | 8.13 | 7070.21 | 6.58 | MATCH | YES | PASS |
| uniform-control | ducks | 500 | 344.95 | 85.73 | 350.15 | 85.74 | MATCH | YES | PASS |
| uniform-control | fourpeople | 601 | 5818.46 | 8.27 | 6553.96 | 7.26 | MATCH | YES | PASS |
| uniform-control | in_to_tree | 500 | 1552.39 | 19.97 | 1667.95 | 13.67 | MATCH | YES | PASS |
| uniform-control | johnny | 601 | 9143.30 | 6.85 | 7290.15 | 5.77 | MATCH | YES | PASS |
| uniform-control | sintel | 1253 | 3466.96 | 21.42 | 3632.97 | 20.77 | MATCH | YES | PASS |
| uniform-control | vidyo1 | 601 | 6181.75 | 8.14 | 6871.59 | 6.58 | MATCH | YES | PASS |
| local-consistency | ducks | 500 | 338.84 | 85.73 | 354.43 | 85.57 | MATCH | YES | PASS |
| local-consistency | fourpeople | 601 | 5577.86 | 8.59 | 6614.51 | 7.41 | MATCH | YES | PASS |
| local-consistency | in_to_tree | 500 | 1419.09 | 19.97 | 1474.76 | 13.66 | MATCH | YES | PASS |
| local-consistency | johnny | 601 | 9551.57 | 6.85 | 10235.87 | 5.77 | MATCH | YES | PASS |
| local-consistency | sintel | 1253 | 3370.51 | 22.30 | 3033.27 | 20.93 | MATCH | YES | PASS |
| local-consistency | vidyo1 | 601 | 4574.88 | 8.13 | 5829.72 | 6.59 | MATCH | YES | PASS |
| local-penalized-slice-stratified | ducks | 500 | 381.83 | 113.92 | 396.93 | 89.87 | MATCH | YES | PASS |
| local-penalized-slice-stratified | fourpeople | 601 | 5501.55 | 9.25 | 6625.88 | 7.38 | MATCH | YES | PASS |
| local-penalized-slice-stratified | in_to_tree | 500 | 1402.85 | 20.20 | 1493.95 | 13.59 | MATCH | YES | PASS |
| local-penalized-slice-stratified | johnny | 601 | 9302.30 | 6.88 | 10485.22 | 5.82 | MATCH | YES | PASS |
| local-penalized-slice-stratified | sintel | 1253 | 3622.17 | 28.28 | 3871.87 | 21.42 | MATCH | YES | PASS |
| local-penalized-slice-stratified | vidyo1 | 601 | 5839.74 | 8.36 | 7026.49 | 6.64 | MATCH | YES | PASS |

## Summary

- Worst sender median: **338.84 fps**
- Worst receiver median: **350.15 fps**
- Maximum sampled RSS: **113.92 MiB**
- Byte-for-byte parity: 24/24 pairs
- Replay rejected: 24/24 pairs
- G4 throughput pass: **True**
- Memory bound pass: **True**
- Overall G4: **True**

Sender and receiver timings include process startup, file I/O, parsing, embedding or recovery,
authentication and output writing. They are wall-clock measurements on this Windows host.
The original Python prototype result remains in the historical G4 record.
