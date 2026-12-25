# G4 — CPU timing protocol

This protocol was fixed before the first timed G4 measurement. It uses the
existing pure-Python CAVLC parser/carrier and SCSS-264 AEAD code without
optimising them for the benchmark.

## Question and decision rule

Can one CPU sender and one CPU receiver each process a 720p stream at
**≥30 frames per second**, while peak memory stays far below a research-codec
stack?

The gate passes only if, for **every** tested 720p clip, the median of the
repeated timed runs reaches ≥30 fps for both the sender and the receiver.
The baseline and combined timings describe cost but do not replace either
required measurement. If the gate fails, apply the plan's provisional labels:
15–30 fps is near-real-time, and below 10 fps or a GPU requirement rejects
the lightweight claim. Values between 10 and 15 fps satisfy neither label and
must be reported as such rather than rounded into either band. No threshold
is changed after seeing results.

## Inputs and payload

- Covers: the four 720p streams from the frozen G2 v2 build:
  `uvg_jockey_720p.h264`, `uvg_yacht_ride_720p.h264`,
  `cctv_retail_720p.h264`, and `cctv_residential_720p.h264`.
- Primary profile only: one 30-byte SCSS-264 packet (16-byte plaintext,
  64-bit tag, 6-byte header = 240 bits) per stream's one IDR interval.
  The optional 86-byte profile is not benchmarked in G4.
- Each clip uses a deterministic G4 test key and epoch derived from its name
  via SHA-256; the 16-byte plaintext is `SCSS-264 G4 P64!`. No secret is
  stored or reused outside this validation benchmark.
- All timing runs in one Python process on this machine. No GPU, worker
  threads computing inside a timed operation, or research codec is used. A
  light memory-sampling thread observes RSS as described below.

## Operations timed

Each operation is a Python function measured with
`time.perf_counter_ns()` and includes its own file I/O:

1. **Baseline parse-only:** read the cover bytes from disk and call
   `CavlcParser.parse(cover)`. This separates the dominant cover parsing cost
   from embedding work. The returned object is discarded after the call.
2. **Sender:** read cover bytes, parse and find eligible sites, create a
   fresh `SenderSession` and encrypt the 16-byte plaintext, call
   `embed_bits(cover, packet_bits)`, and write the resulting Annex-B stego
   bytes to disk (same path overwritten each round). Capacity, byte length
   and packet-size assertions are inside the timed function. This is the
   current library API; `embed_bits` reparses the cover internally, so the
   measured sender includes that real implementation cost.
3. **Receiver:** read the just-written stego bytes, call
   `recover_bits(stego, 240)`, convert bits to packet bytes, create a fresh
   `ReceiverSession`, decrypt and verify that the returned plaintext is
   exactly the expected 16 bytes. Auth-failure exceptions are not caught.
4. **Combined:** the elapsed time of the sender plus the immediately
   following receiver on its written output in the same round. Both stages
   are validated as above; it is not a separate third execution.

`recover_bits` and `embed_bits` each parse the stream internally. The sender's
extra initial parse is used for its capacity/analysis check. Those costs are
reported, not hidden. Frame rate is `frames / elapsed_seconds`, using 150
frames for the two UVG streams and 900 for the two CCTV streams.

## Warm-up, repetitions, and memory

- **Warm-up:** one untimed baseline parse of each clip in this process before
  any timed round. This warms Python, the cover-file cache, and the parser.
- **Timed rounds:** 3 rounds per clip. In each round run baseline, sender,
  then receiver; record all individual values and compute combined as their
  sum. The clips are processed in the fixed order listed above. No outlier
  is removed.
- **Memory:** a light sampling thread reads the process's RSS every 20 ms
  during each timed operation and records the maximum; the Windows process
  peak working set is also read with `psutil`. Sampled RSS is an upper-bound
  observation, not an exact heap-allocation peak. The machine, OS, Python
  version, CPU model/logical count, process id, command, and script hash are
  recorded with the evidence.

## Outputs

Raw per-round JSON is `outputs/g4/evidence/g4_cpu_timing.json` (schema
`scss264.g4.cpu_timing.v1`), with a copy of this protocol's frozen SHA-256.
Temporary stego outputs are under `outputs/g4/work/`. A CSV summary and the
verdict report are written after the run. All distributions (min, median,
max, mean over the three per-round values) and every clip are reported.
