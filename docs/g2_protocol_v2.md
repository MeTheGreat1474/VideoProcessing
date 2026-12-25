# G2 protocol revision v2 — longer surveillance interval (dated 2026-12-24)

**Status: frozen before any v2 stream is encoded or counted.** This revision is
the first step of the failure action in the frozen
[G2 protocol](g2_protocol.md), the [validation plan](prototype_validation_plan.md)
and the feasibility report. It does not edit or erase the primary v1 run.

## Trigger and permitted pivot

The primary v1 run is complete and recorded in
[`outputs/g2/evidence/g2_capacity.json`](../outputs/g2/evidence/g2_capacity.json)
(protocol SHA-256 `c947086b01c2896de89b426e5b7b62f6fb46fb84639672721306f8bdaf4b181e`).
Its verdict is **FAIL**: the retail CCTV clip has 23–83 eligible sites in each
of its six 5 s IDR intervals, below the 240-bit minimum. The full 30 s retail
window contains 330 eligible sites, and the residential window contains 28,446.
The lowest permitted packet is already being tested (16-byte plaintext plus
64-bit tag = 30 bytes = 240 bits), so payload/tag reduction has no remaining
step. The only remaining ladder action is to lengthen the selected IDR interval.

## Frozen v2 design

- **Sources, extraction, frame clock, colour format, scaler, encoder build,
  preset, CRF, Main profile, CAVLC, single slice, single thread and quality
  point are unchanged from v1.** No source is dropped or added. The four UVG
  inputs contain only 5 s, so their v1 150-frame streams and one 5 s selected
  interval each are inherited byte-for-byte and remeasured. The two CCTV inputs
  keep their frozen first 30 s (900 frames at 30 fps).
- **The only setting change applies to both CCTV clips:** x264
  `keyint=900:min-keyint=900:scenecut=0:open-gop=0:cabac=0:repeat-headers=1`
  instead of the v1 `keyint=150:min-keyint=150:...`. Both surveillance clips
  receive the same longer interval; the revision is not applied only to the
  failing clip. The same `-preset medium -crf 23 -profile:v main -level:v 4.0
  -pix_fmt yuv420p -threads 1` settings are retained. The selected CCTV interval
  is now the full available 30 s window (900 frames, one IDR at frame 0), the
  longest interval this frozen source window permits. We will not search over
  intermediate GOP lengths after seeing v2 counts.
- **Six clips and six selected intervals:** four inherited UVG 5 s intervals
  and two revised CCTV 30 s intervals. All intervals are reported individually.
- **Carrier definition is unchanged:** the G1 `carrier.py` / `cavlc.py` code
  is frozen. The exact executable guard is `Site.mask <= 0x08` (a sign bit in
  the low nibble of an EBSP byte) with a non-zero high nibble. Counting still
  includes all non-reference B slices and reports raw and eligible totals,
  categories, per-clip and per-interval distributions. No embedding occurs.
- **Pass and stretch thresholds are unchanged:** every selected interval must
  contain at least 240 eligible sites for G2 v2 to pass; 688 is reported
  separately as the stretch target. Both stock FFmpeg 6.1.1 (strict error mode)
  and OpenH264 2.5.0 must decode every stream cleanly with frame-count and
  decoded-byte-size checks before any capacity result is accepted.
- **Decision rule fixed in advance:** if all six selected intervals meet 240,
  record G2 as passed only after this permitted interval-length pivot, retain
  the primary v1 FAIL prominently as a limitation, and G3 may proceed on these
  selected intervals. If any selected interval still has fewer than 240 sites,
  record STOP for the SCSS-264 G2 carrier capacity claim and do not tune CRF,
  thresholds, payload, or sources further. A v2 technical/measurement failure
  is also recorded as FAIL, not hidden.

## Evidence

New outputs go under `outputs/g2_v2/`; `outputs/g2/` and the v1 report remain
untouched as the primary evidence. `scripts/build_g2_v2_streams.py` builds both
CCTV streams and copies the four hash-verified v1 UVG streams; the v2 manifest
records both provenance paths. `scripts/measure_g2_v2.py` remeasures all six
streams and writes `outputs/g2_v2/evidence/g2_capacity.json`. The v1 protocol
SHA recorded in that file stays the pointer to the original design; this v2
document's SHA is recorded separately.
