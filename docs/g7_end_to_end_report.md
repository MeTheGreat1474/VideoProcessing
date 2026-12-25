# G7 end-to-end telemetry demonstration report

**Verdict: PASS on the single bounded test case specified below.**  
**Permitted claim only:** “the SCSS-264 carrier/encryption pipeline was demonstrated end to end on this 60 s 720p CAVLC clip under these test conditions.”

This is an engineering demonstration, not recovery of the overall feasibility position. The earlier **G4 lightweight-CPU FAIL and G5 detectability FAIL remain**, and G6 did not establish recovery after re-encoding. No undetectability, lightweight-speed, re-encoding-robustness, general deployment, or overall G0–G7 pass claim is made.

## What ran

- **Run:** 25 December 2026, 00:47:39–00:49:37 local time (Asia/Kuala_Lumpur); runner elapsed 118.162 s.
- **Protocol:** [`docs/g7_demo_protocol.md`](g7_demo_protocol.md), frozen before embedding/results, SHA-256 `059e05d98bba2a10237bf18fa40239ec9f11bd9690c605bb3564317dc744587c`.
- **Runner:** [`scripts/run_g7_demo.py`](../scripts/run_g7_demo.py).
- **Command:**

```sh
cd 'C:/Users/ahmad/Documents/Programming/VideoProcessing'
PYTHONPATH=src C:/Python314/python.exe -u scripts/run_g7_demo.py
```

The runner exited 0 and wrote [`outputs/g7/evidence/g7_demo_evidence.json`](../outputs/g7/evidence/g7_demo_evidence.json), [`outputs/g7/manifest.json`](../outputs/g7/manifest.json), packet/recovery CSV logs, and four decoder logs under [`outputs/g7/logs/`](../outputs/g7/logs/).

## Prepared cover

One 60.000 s, 1280x720, 30 fps, 1800-frame Main-profile CAVLC stream was prepared by lossless Annex B byte concatenation of two frozen G2 v2 covers, in this order:

| Source | Frames | Bytes | SHA-256 |
|---|---:|---:|---|
| [`outputs/g2_v2/streams/cctv_retail_720p.h264`](../outputs/g2_v2/streams/cctv_retail_720p.h264) | 900 | 6869081 | `e5e5ff5ab16395c3045d4de11aee33ce23988bdea047ebc5bdb33f259941da4d` |
| [`outputs/g2_v2/streams/cctv_residential_720p.h264`](../outputs/g2_v2/streams/cctv_residential_720p.h264) | 900 | 5180150 | `aaf506b80eb264f32d7e016f4dcbd734987693b3e90929b2121f7c2c71c1e520` |

The concatenation changes no source bytes. Resulting cover: [`outputs/g7/cover/g7_telemetry_cover.h264`](../outputs/g7/cover/g7_telemetry_cover.h264), **12,049,231 bytes**, SHA-256 `82a939a40bf3a38f54f1d201fa1c6390a22141f5992ac2d636476acfb8e8a2e8`. Before embedding it parsed as 1800 slices, Main profile 1280x720, CAVLC, with exactly two IDRs at display/slice indices 0 and 900. Frozen eligible-site capacities were **[298, 29230]** by GOP, total **29528**.

The clip is intentionally assembled from the two existing CCTV clips to satisfy the frozen 30–60 s scope without new hidden tuning. It is not an independent capture and does not represent the whole source corpus.

## Messages, keys, and placement

All encryption used fresh ephemeral random keys generated with `secrets` for this demonstration; master keys were not written to evidence. Evidence records key IDs, epochs, packet lengths, packet hex in packet log, and counters.

- **Primary profile:** fresh key/epoch, 64-bit tag, 16-byte plaintext → 30-byte / 240-bit packet, first 240 eligible sites of each GOP. One `SenderSession` produced counters 0 and 1.
  - GOP 0: `G7|gop=0|temp=24`
  - GOP 1: `G7|gop=1|temp=21`
  - Key ID `fb96116ad9d357ce35a27e0ea6d123af`, epoch `ec37b5849bcb68af`, sender final counter 2.
- **Stretch profile:** separate fresh key/epoch, 128-bit tag, 64-byte plaintext padded with spaces → 86-byte / 688-bit packet, in the next 688 eligible sites of GOP 1 after its primary sites (choice indices 240–927). Its key ID was `80c99499fdbc3d93f39c56bc5abae4da`, epoch `178a7d6d5d0728f0`, sender final counter 1.
  - `G7|stretch|gop=1|temp=21.0C|humidity=55%|battery=97%` plus trailing spaces to 64 bytes.
- **GOP 0 stretch is capacity-limited:** 298 eligible sites < 688 required bits; it was not embedded and is not counted as a rejection. All GOP 0 primary sites plus the GOP 1 primary/stretch ranges cover 1168 distinct carrier sites; no site is reused.

Read-back stego: [`outputs/g7/stego/g7_telemetry.h264`](../outputs/g7/stego/g7_telemetry.h264), **12,049,231 bytes** (same length as cover), SHA-256 `041cbc42cd0704cb246c538db1e6755c9bc85084dfb4c196428b8113c0ac8f1e`. All 1168 assigned signs were verified correct on reparse: **599 flipped**, 508 actual EBSP file bytes changed, eligible coordinates identical (29528), 1800 slices with IDRs at slice/display 0 and 900 retained, and changed file positions equal exactly the assigned-site byte offsets. Unassigned bytes remained identical.

## Positive recoveries from read-back stego

The receiver consumed packets recovered from the stego file, not from the originals.

| Packet | Bits / payload | Recovered bits match sent | Authentication | Plaintext exact | Primary accepted counter |
|---|---|---|---:|---:|---|
| Primary GOP 0 | 240 bits → 16 B | yes | accepted | yes | empty → 0 |
| Primary GOP 1 | 240 bits → 16 B | yes | accepted | yes | 0 → 1 |
| Stretch GOP 1 | 688 bits → 64 B | yes | accepted | yes | empty → 0 (separate receiver) |

**3/3 positive recoveries passed**, including the exact 64-byte padded stretch record. The primary session accepted packets in GOP order and advanced 0 then 1.

## Negative checks

All seven cases used fresh receivers except the stated replay preparations. Each required a controlled rejection, no returned plaintext bytes, and unchanged accepted-counter state.

| Case | Mutation / condition | Actual exception | Counter before → after | Pass |
|---|---|---|---|---:|
| Forged tag | Flip bit 239 of primary packet 0 | `AuthenticationError`: Ascon-AEAD128 authentication failed | empty → empty | yes |
| Tampered header | Flip bit 0 of primary packet 0 | `PacketFormatError`: unsupported packet version | empty → empty | yes |
| Tampered ciphertext | Flip bit 120 of primary packet 1 | `AuthenticationError`: Ascon-AEAD128 authentication failed | empty → empty | yes |
| Wrong key | Fresh 64-bit-profile key, original packet 0 | `AuthenticationError` | empty → empty | yes |
| Wrong epoch | Same master as primary, epoch+1 mod 2^64, original packet 0 | `AuthenticationError` | empty → empty | yes |
| Immediate replay | Accept packet 0, then send it again on same receiver | `ReplayError`: stale or already accepted | 0 → 0 | yes |
| Stale replay | Accept packet 0 then packet 1, then resend packet 0 | `ReplayError`: stale or already accepted | 1 → 1 | yes |

**7/7 negative checks passed.** No case returned plaintext or advanced replay state. Packet/carrier/receiver state details are in JSON evidence; the human-readable logs are [`packet_log.csv`](../outputs/g7/logs/packet_log.csv) and [`recovery_log.csv`](../outputs/g7/logs/recovery_log.csv).

## Decoder checks

| Decoder | Stream | Result | Frames / bytes |
|---|---|---|---:|
| FFmpeg `-xerror` on full stego and cover | cover + stego | exit 0, stderr empty, FFprobe count correct, both clean | 1800 / 1800, Main 1280x720 30/1 |
| Pinned OpenH264 2.5.0 CLI | cover + stego | exit 0, stderr empty, reported frame count and raw output size equal actual and expected, both clean | 1800 / 1800; 2,488,320,000 / 2,488,320,000 output bytes |

Raw OpenH264 outputs were temporary and removed after size checks; logs remain under `outputs/g7/logs/`. The stego byte length equals the cover byte length.

## Decision, evidence, and limitations

**G7 PASS at this one-clip engineering scope.** Gate checks all passed: prepared structure/configuration, byte-identical length, eligible-site identity, all assigned bits, changed-byte confinement, 3/3 positive exact recoveries, 7/7 controlled negatives, and clean dual-decoder counts. No threshold or scope changed after results.

Evidence integrity:

- Protocol: `059e05d98bba2a10237bf18fa40239ec9f11bd9690c605bb3564317dc744587c`
- Evidence JSON: `98b8b6a4f1c49fbcc1b6443a64d1d56d7a4113b4a22820449333a17ba9a59686`
- Stego: `041cbc42cd0704cb246c538db1e6755c9bc85084dfb4c196428b8113c0ac8f1e`

The test shows the pipeline worked end to end under these exact inputs and configuration only. It does **not** establish undetectability (G5 dense best AUC 1.000; sparse retry best 0.778 > 0.70), lightweight CPU performance (G4 only 1/8 medians reached 30 fps; slowest 2.82 fps), recovery after re-encoding (G6 all 30 frameable re-encoded attempts failed framing and 10 were capacity-limited), or overall feasibility. Those negative results and the encryption-only framing are retained in [`docs/prototype_validation_plan.md`](prototype_validation_plan.md), [`docs/g4_cpu_timing_report.md`](g4_cpu_timing_report.md), [`docs/g5_detector_report.md`](g5_detector_report.md), and [`docs/g6_auth_integrity_report.md`](g6_auth_integrity_report.md).
