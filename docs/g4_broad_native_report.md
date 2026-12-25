# Compiled broad-pool G4 throughput and memory check

Date: 2026-12-26 (Asia/Kuala_Lumpur)

## Result

The compiled Zig sender and receiver passed the G4 engineering thresholds on
the six broad-pool holdout clips across all four registered embedding arms.
The worst median throughput was **338.84 frames per second (fps)** for the
sender and **350.15 fps** for the receiver, against the 30 fps threshold. The
largest sampled process RSS was **113.92 MiB**, below the 256 MiB limit.
All 24 clip and arm pairs matched the frozen Python reference stego
byte-for-byte, recovered the exact authenticated payload, preserved file
length, and rejected a replay with exit code 3 and the `Replay` error.

These are wall-clock measurements from prepared H.264 files on one Windows
host. The timing includes process startup, file input and output, CAVLC
parsing, site selection, syndrome coding, Ascon-AEAD128 authentication, and
writing the result. They do not establish live capture or streaming
performance.

This is an engineering pass for G4 throughput and memory in the compiled
broad-pool implementation. It does not change the original Python G4 result
or the original frozen G4 record, and it does not reverse the overall no-go
for the lightweight undetectable-channel claim. The broad-pool detector's
worst held-out AUROC was 0.694444: the hard limit was met, but the stronger
0.60 research aim was missed.

## What changed in the native core

The Python reference already supported four arms: three cost modes with
global HMAC selection and a fourth arm that combined penalized costs with
slice-stratified selection. The native command line exposed the first three.
It was missing the fourth selector and its CLI alias.

The change in `native/syndrome.zig` adds the slice-stratified selector. It
groups eligible sites by slice, ranks slices and sites with separate
domain-separated HMAC-SHA-256 values, gives slices balanced quotas in keyed
order, and takes the highest-ranked candidates within each slice. The
128-bit integer implementation and existing global selection path are
unchanged. `native/vp_native.zig` maps
`--mode local-penalized-slice-stratified` to penalized costs plus
slice-stratified selection and also exposes `--selector`. The three existing
modes still use global selection by default, so their output is unchanged.

A Zig golden test compares the native slice-stratified selection with a
Python-generated trace over uneven slice sizes. The new Python integration
test exercises all four arms on the broad-pool references, including exact
recovery and replay rejection.

## Measurement method

The run used `scripts/run_g4_native_bench.py` with a ReleaseFast build of
`native/vp_native.exe` (SHA-256
`4e2038810d54453452fff4915bcd13f6c8283b5615334929be6d9ca1c10b9173`).
The host was Windows 11 with 12 logical CPUs and Python 3.14.5.

For each of 24 clip and arm pairs, the script ran one warm-up and five
measured sender runs followed by one warm-up and five measured receiver runs.
Each run launched a fresh native process with the arm's registered master
key, epoch, cover stream, and mode. The receiver consumed the sender's new
stego output. Process wall time was measured around `Popen` and
`communicate`; RSS was sampled every 5 ms until process exit.

The benchmark checked, for every measured round, the native JSON status,
packet bytes, required plaintext, and output file. It also compared the
final stego byte-for-byte with the registered Python reference and checked
the cover and stego file lengths. A further receiver invocation with
`--last-accepted-counter 0` had to reject packet counter 0. The reference
evidence and cover files were read only; generated work files went under
`outputs/i2_adaptive/native_broad_g4/work`.

Run from the repository root after building:

```bash
python scripts/run_g4_native_bench.py --rounds 5 --warmup 1
PYTHONPATH=src python -m unittest tests.unit.test_native_i2_broad -v
```

## Results by arm

The values below are the slowest median among that arm's six clips and the
largest sampled RSS among its sender and receiver runs.

| Arm | Worst sender fps | Worst receiver fps | Max sampled RSS MiB | Reference parity | Replay rejected | Throughput + memory |
|---|---:|---:|---:|---:|---:|---|
| local-penalized | 342.38 | 355.36 | 85.74 | 6/6 | 6/6 | PASS |
| uniform-control | 344.95 | 350.15 | 85.74 | 6/6 | 6/6 | PASS |
| local-consistency | 338.84 | 354.43 | 85.73 | 6/6 | 6/6 | PASS |
| local-penalized-slice-stratified | 381.83 | 396.93 | 113.92 | 6/6 | 6/6 | PASS |

Across the full run there were 48 measured sender or receiver medians from
240 timed processes. The slowest direction was the local-consistency sender
on `ducks`. The slice-stratified arm was slower than the other arms on
`ducks` but still above 380 fps at the median; its higher sampled RSS
remained well below the memory limit. The full per-clip table, round timings,
RSS samples, packet evidence and build hashes are in the
[benchmark markdown](../outputs/i2_adaptive/native_broad_g4/g4_native_bench.md)
and [machine-readable evidence](../outputs/i2_adaptive/native_broad_g4/g4_native_bench.json).

## Limits

The six clips are the same public-clip holdout used by the broad-pool
detector follow-up. This check did not retrain or rerun the detector, add
clips, measure objective visual quality again, or test re-encoded carriers.
Those results remain where they were recorded. In particular, this G4 pass
is a statement about throughput and memory for the tested files; it does not
make the method undetectable, universally lightweight, or robust to
transcoding.
