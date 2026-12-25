# G6 authentication and robustness protocol

Status: frozen before any G6 adversarial result was collected.

## Claim under test and scope

G6 asks whether tampering and ordinary video re-encoding can make the receiver
return unauthenticated or stale plaintext. The claim is limited to the
software interface and test conditions actually exercised here. No timing,
power, memory-access, side-channel, malicious-code, or adaptive-attacker claim
is made.

The primary profile is the 30-byte SCSS-264 packet used by the six G3 primary
stego streams. Packet-level coverage adds the 86-byte full-tag boundary so
both fixed tag profiles and both permitted payload-length extremes are
exercised. The G3 primary evidence, keys, streams, and frozen carrier are not
modified.

## A. Packet integrity sweep

Two profiles, `BITS_64` and `BITS_128`, are tested at the minimum 16-byte and
maximum 64-byte plaintext lengths (four representative packets). Their packets
are emitted by fresh deterministic test sessions under a public G6 test
master key. Every packet starts with a fresh receiver whose accepted-counter
state is empty.

For each representative packet:

1. Positive control: the unmodified packet returns the exact plaintext once.
   On a fresh receiver, an immediate replay is rejected and the accepted
   counter stays unchanged. Accept packet 0, packet 1, then replay packet 0:
   both later packets are rejected as stale; packet 2 still accepts.
2. Single-bit flips: flip each of the `8 * packet_length` bits, one at a time.
   Each mutated packet goes to a fresh receiver and must raise a controlled
   SCSS-264 rejection. A receiver that rejects a mutation must remain usable:
   the original valid packet is then accepted and returns the exact plaintext.
3. Byte substitutions: replace each byte position with `0x00` and `0xFF`, one
   at a time, using the same rejection and unchanged-state checks.
4. Truncation: try every proper prefix length from zero through
   `packet_length - 1`; each must reject and leave the receiver able to accept
   the original.
5. Insertion: insert one extra `0x00` or `0xA5` byte at every position from
   before the first byte through immediately after the last; each must reject
   without changing receiver state.
6. Wrong key, epoch, and profile: a fresh receiver with a master differing in
   one bit, with epoch differing in one bit, or with the other tag profile
   must reject the original packet without consuming or returning it.
7. Boundary checks: empty input and non-byte-like input must reject with a
   controlled exception rather than return plaintext. Only public interfaces
   are used; no state fields are changed directly.

For each rejection the sweep records the exception class, verifies no plaintext
was returned, and checks accepted-counter state. Exceptions derived from
`PacketFormatError`, `PolicyError`, or `AuthenticationError` count as
controlled rejections; an unexpected exception class, a return value, or an
advanced counter after failure is a failure. Header mutations are allowed to
take the protocol-policy rejection path instead of reaching tag verification.

## B. Carrier-level tampering and replay

For every one of the six G3 primary 30-byte-packet stego streams:

- Reconstruct the expected packet bits and selected first-240 carrier sites
  from the cover and the frozen G3 key in `g3_visual_quality.json`. Confirm the
  reconstructed stego SHA-256 equals the G3 stego file before mutating it.
- Positive control: recover the packet from the untouched stego, decrypt it
  with a fresh primary receiver, and compare with the G3 plaintext. Confirm
  immediate replay is rejected.
- Make three carrier mutations per stream: flip recovered packet bit 0 (first
  header bit), bit 120 (ciphertext region), and bit 239 (last tag bit). Each
  is made by calling the unchanged carrier embedding operation on the stego
  with that one desired sign bit changed, so only one selected carrier sign
  changes. Confirm the recovered packet equals the intended single-bit mutant
  and no other selected packet bit changed.
- Send each mutant to a fresh receiver. It must reject. On that same receiver,
  the original valid packet must then be accepted with exact plaintext,
  proving the failed attempt did not advance state. The original valid packet
  already accepted on its first receiver must be rejected on replay.

This layer tests authentication at the end of the actual carrier pipeline, not
just on hand-fed byte strings.

## C. Re-encoding and container suite

Inputs are the six G3 primary 30-byte-packet stego streams, which have already
been checked for visual quality and correct packet recovery. FFmpeg with
`libx264` decodes each input, optionally scales once with Lanczos, and encodes
anew as Main-profile, CAVLC, one-slice, progressive H.264 with key interval
900 frames (a single IDR for these 150- or 900-frame streams). The long single
GOP is fixed here to isolate re-encoding survival from the short-interval
capacity limitation already reported in G2; it is not a setting selected from
G6 results. Fixed encoder parameters are:

```
-preset medium -crf <CRF> -profile:v main -level:v 4.0 -pix_fmt yuv420p
-threads 1 -x264-params keyint=900:min-keyint=900:scenecut=0:open-gop=0:cabac=0:repeat-headers=1
```

The suite is fixed as follows:

- All six clips: native resolution, CRF 23, delivered as raw Annex B `.h264`
  and remuxed to `.mp4` without another video encode.
- `uvg_bosphorus_1080p` (the first UVG clip) and
  `cctv_retail_720p` (the first CCTV clip): additionally native and a reduced
  resolution at every CRF in `{18, 23, 28, 32}`, both containers. Reduced
  resolution is 1280x720 for a 1920x1080 input and 854x480 for a 1280x720
  input. The already-declared native CRF-23 condition is shared, not repeated.

This is 20 distinct encode conditions and 40 artifacts after raw/MP4 container
duplication: eight conditions for each of the two representative clips and
one for each remaining clip. There is no selection based on test outcome.

Each artifact must be a valid decodable video with the intended geometry,
frame count, and single initial IDR. The MP4 is demuxed with FFmpeg's H.264
bitstream conversion to Annex B bytes without re-encoding those bytes; those
bytes are the extraction input. For each artifact, parse the CAVLC carrier,
count EBSP-safe sites, and use the original G3 primary key and a fresh
receiver. Read the first 240 sites (if available) and try to decrypt the
resulting packet. Record decoded video validation, parser/IDR checks, capacity,
the rejection exception, and whether any plaintext was returned. A return of
plaintext by a re-encoded artifact is a false acceptance and fails G6.
Capacity below 240 after re-encoding is recorded separately as
`capacity_limited`, not as a successful authentication rejection. A parse
error is recorded as such, not hidden as a cryptographic rejection.

## Pass rule and reporting

G6 passes only if every positive control works, every adversarial packet and
carrier mutation is rejected without plaintext or state damage, every replay
and wrong-key/epoch/profile case is rejected, and every one of the 40
re-encoded artifacts is valid and either rejects a recovered packet or is
explicitly listed as capacity-limited without any false acceptance. The final
report states the number of artifacts that actually reached tag verification
and distinguishes authentication failure from framing rejection and capacity.
G6 is an integrity result only. It cannot repair the G4 performance failure or
the G5 detectability failure, so the overall feasibility decision remains
no-go.

Evidence, scripts, and logs are written under `outputs/g6/` and the report to
`docs/g6_auth_integrity_report.md`. No later protocol edit is permitted after
result collection begins; limitations found during execution are appended as
dated amendments and disclosed in the report.

## Dated execution amendment — 2026-12-25: container creation order

Before any valid Section C artifact result was collected, the first runner
encoded raw Annex B first and remuxed to MP4 with stream copy. The raw files
were valid, but the remuxed MP4s lost end frames when decoded (for example,
146 or 147 decoded frames instead of 150; ffprobe `nb_read_frames` 147).
The cause is missing timestamps on B-frame packets in raw-first stream-copy
remuxing. Those partial artifacts were discarded and do not count as G6
results. Section C was corrected to encode directly to the MP4 container
(explicit 30,000 timescale), allowing FFmpeg to assign timestamps, then
extract the Annex B `.h264` artifact from that MP4 with stream copy and
`h264_mp4toannexb`. Both artifacts therefore contain the same access units;
the raw file is not a separate encode. The encoder, CRF values, resolution
conditions, stream count, decoding checks, extraction logic, and pass rule
are unchanged. This amendment changes only how the two containers are
produced so the frozen "valid decodable video with intended frame count"
requirement can hold.
