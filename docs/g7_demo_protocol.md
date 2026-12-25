# G7 — End-to-end telemetry demonstration protocol

**Frozen:** 2026-12-25, before generating the G7 stego or collecting any G7
result. This is an engineering demonstration at the tested scope only. The
earlier G4 lightweight-CPU FAIL and G5 detector-study FAIL are retained; a G7
PASS cannot turn the overall feasibility decision into a pass.

## Input clip and preparation

Prepare one 60.000 s, 1280x720, 30 fps, 1800-frame Main-profile CAVLC stream
by lossless Annex B byte concatenation of two frozen G2 v2 covers, in this
order:

1. `outputs/g2_v2/streams/cctv_retail_720p.h264` — 900 frames, first GOP;
2. `outputs/g2_v2/streams/cctv_residential_720p.h264` — 900 frames, second GOP.

Both were encoded with the frozen G2 v2 x264 settings
`keyint=900:min-keyint=900:scenecut=0:open-gop=0:cabac=0:repeat-headers=1`.
Concatenation changes no bytes. The prepared cover goes to
`outputs/g7/cover/g7_telemetry_cover.h264`. Before embedding, the runner must
confirm 1800 parsed slices, exactly two IDRs at display indices 0 and 900,
CAVLC entropy mode, Main profile, 1280x720 geometry, and the eligible-site
counts of each GOP. If those fail, stop and report preparation failure; do
not retune settings on an outcome.

## Messages, keys, and placement

Each 16-byte plaintext is a distinct fixed ASCII telemetry record, one per
selected GOP. Both GOPs are selected. A fresh random 128-bit master key and
random 64-bit epoch are generated for the primary profile; each packet uses
the unchanged `SenderSession` with the 64-bit tag profile, producing a
30-byte / 240-bit packet. The 16-byte plaintext records are:

- GOP 0: `G7|gop=0|temp=24`
- GOP 1: `G7|gop=1|temp=21`

In each GOP, the first 240 eligible sites in deterministic decode order carry
that GOP's primary packet. GOP 1 additionally carries the 64-byte stretch:
a separate fresh random key/epoch with the 128-bit tag profile, a 64-byte
ASCII telemetry record padded with spaces to exactly 64 bytes, and an
86-byte / 688-bit packet. It is placed in the next 688 eligible sites of GOP
1 after the primary sites. GOP 0 has fewer than 688 eligible sites; the
stretch is therefore explicitly capacity-limited there and is not embedded.
No site is assigned twice. Unassigned signs stay byte-for-byte unchanged.
Master keys are ephemeral test keys and are not written to evidence; key IDs,
epochs, profile, packet hex, and counters are recorded. A second fresh key
of the same profile and a same-master/different-epoch key are generated only
for negative checks.

Embedding must preserve stream byte length, NAL framing, and eligible-site
coordinates, and change only the assigned carrier bits. The modified stream
is written to `outputs/g7/stego/g7_telemetry.h264` and read back from disk for
the receiver checks.

## Positive and negative checks

Positive: recover the per-GOP primary carrier bits from the read-back stego
and decrypt in GOP order with one fresh 64-bit-tag `ReceiverSession`; both
16-byte records must equal the originals and counters advance 0 then 1.
Recover the 688 stretch bits from GOP 1's assigned sites and decrypt with one
fresh 128-bit-tag receiver; the 64-byte record must equal the original.
A positive with an accepted packet but wrong plaintext is a failure.

Negative: on fresh receivers unless stated, require controlled rejection and
no plaintext for (a) forged tag bit in primary packet 0, (b) tampered header
in primary packet 0, (c) tampered ciphertext bit in primary packet 1,
(d) wrong fresh 64-bit-profile key, (e) same-master different-epoch key,
(f) replay of packet 0 immediately after accepting it on a receiver, and
(g) stale replay of packet 0 after counters 0 and 1 were accepted. Record
each exception class, returned plaintext flag, and receiver counter before
and after. A failed attempt must not advance the accepted counter.

Decode the cover and stego with FFmpeg under `-xerror` and with the pinned
OpenH264 decoder; require clean completion and the expected decoded frame
counts. Check that both covers and stego parse to 1800 slices and that every
changed EBSP byte is within the assignment log's NAL offsets/sites.

**G7 passes only if** clip/configuration checks, all three positive packet
recoveries, all seven negative checks, read-back hash checks, and FFmpeg and
OpenH264 decode/count checks pass. Record limitations. The permitted claim is
only: "the SCSS-264 carrier/encryption pipeline was demonstrated end to end
on this 60 s 720p CAVLC clip under these test conditions." Do not claim
undetectability, lightweight speed, re-encoding robustness, or overall
G0–G7 pass.

## Outputs

`outputs/g7/manifest.json`, `outputs/g7/evidence/g7_demo_evidence.json`,
`outputs/g7/logs/packet_log.csv`, `outputs/g7/logs/recovery_log.csv`,
decoder logs, `docs/g7_end_to_end_report.md`, and the updated validation plan
and timeline. Evidence includes input/output hashes, bytes, parser/IDR/capacity
stats, packet/placement summary, every positive and negative result, and
decoder checks. No threshold or scope may be changed after results appear;
procedural defects are disclosed as dated amendments.
