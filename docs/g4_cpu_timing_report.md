# G4 — CPU timing report

**Verdict: FAIL.** On the four 720p clips, only one of eight required
sender/receiver measurements reached 30 frames per second: the residential
receiver. The slowest required median was **2.82 fps** (Yacht Ride sender).
Under the protocol this is below 10 fps, so the **lightweight CPU claim is
rejected** for the tested pure-Python implementation. This is a result about
this implementation on this machine, not a proof that a compiled or redesigned
codec could not meet the target.

## What ran

- Protocol: [`docs/g4_cpu_protocol.md`](g4_cpu_protocol.md), SHA-256
  `3b969ac35a6f647ea1b8883e890ea3c45428e4e903717fcb783d11bef086a40c`.
- Runner: [`scripts/benchmark_g4.py`](../scripts/benchmark_g4.py), SHA-256
  `55831638c0695c41a4473b2c3b21fcc3b317560468353b371087f7a1e5519398`.
- Machine: Windows 11 (`Windows-11-10.0.26300-SP0`), Python 3.14.5 (64-bit),
  12 logical CPUs reported to Python; the Windows query recorded six cores and
  an Intel Core i5-11400H at 2.70 GHz. Benchmark process PID 3620. All work ran
  in one process with no GPU and no worker threads inside timed operations.
- Inputs: the four frozen 720p G2 v2 CAVLC covers. UVG Jockey and Yacht Ride
  have 150 frames; CCTV Retail and Residential have 900 frames.
- Payload: the primary profile only, one 30-byte authenticated packet
  (16-byte plaintext, 64-bit tag, 6-byte header; 240 bits) per stream. Each
  clip used its deterministic G4 test key and epoch.
- Warm-up: one untimed cover parse per clip in the run process. Then three
  timed rounds per clip in the fixed order Jockey, Yacht Ride, Retail,
  Residential. No outlier was removed.
- Sender timing includes reading the cover, parsing for capacity, encrypting,
  calling the existing `embed_bits` (which parses internally again), and
  writing the stego bytes. Receiver timing includes reading those bytes,
  recovering and authenticating the packet, and checking the exact plaintext.
  Baseline is cover read plus `CavlcParser.parse` only. Combined is the sum of
  the immediately adjacent sender and receiver durations, not a third run.
- Peak memory is the maximum process RSS sampled every 20 ms during an
  operation. It is an upper-bound observation, not an exact heap peak.
  Combined peak is the larger of its adjacent sender and receiver peaks.
- Command: `cd '/c/Users/ahmad/Documents/Programming/VideoProcessing' &&
  PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python -u scripts/benchmark_g4.py`.

## Timing results

The gate requires each clip's sender **and** receiver median to be at least
30 fps. Values below are the median of three rounds; bracketed ranges are the
minimum–maximum among those rounds.

| Clip | Frames | Baseline parse fps (median seconds) | Sender fps [range] (median seconds) | Receiver fps [range] (median seconds) | Combined fps (median seconds) |
|---|---:|---:|---:|---:|---:|
| UVG Jockey 720p | 150 | 13.53 (11.09 s) | **6.67** [6.57–6.81] (22.49 s) | **13.58** [13.53–13.85] (11.04 s) | 4.47 (33.53 s) |
| UVG Yacht Ride 720p | 150 | 5.95 (25.21 s) | **2.82** [2.79–2.88] (53.16 s) | **5.76** [5.65–5.85] (26.03 s) | 1.89 (79.18 s) |
| CCTV Retail 720p | 900 | 28.95 (31.09 s) | **14.35** [14.24–14.63] (62.71 s) | **28.84** [28.49–29.07] (31.21 s) | 9.58 (93.92 s) |
| CCTV Residential 720p | 900 | 36.21 (24.86 s) | **18.13** [17.99–18.34] (49.64 s) | **36.41** [35.91–36.48] (24.72 s) | 12.10 (74.36 s) |

- Required measurements meeting 30 fps: **1 of 8**.
- Sender medians meeting 30 fps: **0 of 4**.
- Receiver medians meeting 30 fps: **1 of 4** (Residential).
- Slowest required median: **2.82 fps**, Yacht Ride sender.
- Fastest sender median: **18.13 fps**, Residential; still below 30.
- Baseline parsing alone is below 30 fps on three clips and only just reaches
  30 on Residential. The sender is slower than the receiver on every clip,
  consistent with the sender doing the analysis parse plus the internal parse
  in `embed_bits`, while the receiver's recovery parses once.
- Protocol classification: `BELOW_10_FPS_REJECTS_LIGHTWEIGHT_CLAIM`.

## Peak memory

| Clip | Baseline peak RSS | Sender peak RSS | Receiver peak RSS | Combined peak (derived) |
|---|---:|---:|---:|---:|
| UVG Jockey 720p | 173.4 MiB | 308.1 MiB | 174.1 MiB | 308.1 MiB |
| UVG Yacht Ride 720p | 545.1 MiB | **1061.0 MiB** | 549.8 MiB | 1061.0 MiB |
| CCTV Retail 720p | 315.3 MiB | 595.7 MiB | 315.3 MiB | 595.7 MiB |
| CCTV Residential 720p | 259.4 MiB | 492.7 MiB | 259.9 MiB | 492.7 MiB |

The highest sampled process RSS was about **1.04 GiB** during Yacht Ride
sending. The protocol gave no numeric memory threshold, so memory does not
change the gate decision; the measured footprint is recorded rather than
described as small.

## Correctness checks

All 12 timed rounds across the four clips completed: the sender found at
least 240 eligible sites and flipped sites, cover and stego byte lengths
matched, and the receiver recovered and authenticated the exact 16-byte
plaintext. The four temporary stego outputs were rewritten each round; the
final run's per-round stego hashes are in the raw evidence. No decoding or
authentication-failure exception occurred.

## Failures encountered

The first execution of the frozen protocol completed all 12 timed rows, then
the reporting step raised `KeyError: 'combined'` in the memory-summary loop:
combined is computed as sender plus receiver, so it had no separate memory
entry. No JSON evidence had been written at that point. The reporting-only bug
was fixed by recording the combined memory peak as the larger of the two
adjacent stage peaks, as described above; partial JSON checkpoints were also
added after each round. Timing semantics and the frozen protocol were not
changed. All rounds were rerun from scratch, and
[`outputs/g4/evidence/g4_cpu_timing.json`](../outputs/g4/evidence/g4_cpu_timing.json)
contains only the rerun's 12 rows and records this failed attempt in its
`attempt_note`.

## Evidence

- Raw JSON with every per-round time, fps, memory sample, key metadata,
  environment, hashes, and the final gate object:
  [`outputs/g4/evidence/g4_cpu_timing.json`](../outputs/g4/evidence/g4_cpu_timing.json)
- Per-clip summary CSV:
  [`outputs/g4/evidence/g4_cpu_timing.csv`](../outputs/g4/evidence/g4_cpu_timing.csv)
- Temporary stego streams from the final round:
  `outputs/g4/work/*__g4_stego.h264` (not part of the evidence gates).

## Decision and next action

Record G4 as **FAIL**. Per the plan's failure action, below 10 fps rejects the
lightweight claim; do not describe this implementation as real-time or
near-real-time. No threshold was changed and no fast clip was cherry-picked.
G5 can still be reported as a separate detector result in its planned order,
but any later gate result must be read alongside this failed requirement and
must not be used to claim an overall low-cost prototype. If low CPU cost
becomes a requirement, the next engineering step would be a profiled,
presumably compiled implementation; that is outside this frozen pure-Python
benchmark.
