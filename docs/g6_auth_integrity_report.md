# G6 authentication, tampering, and re-encoding report

**Verdict: PASS for safe rejection under the frozen G6 protocol.**  
**Scope:** software packet/carrier perturbations and the fixed re-encoding suite only. G6 does not reverse G4 FAIL or G5 FAIL and does not support an overall feasibility claim.

**Run:** 25 December 2026, 00:22:44–00:45:54 local time (Asia/Kuala_Lumpur), fresh full run after the disclosed container-order correction.  
**Protocol:** [`g6_auth_integrity_protocol.md`](g6_auth_integrity_protocol.md), SHA-256 `2217f7c6ad598e83371052cca70d94da01ede1bd84d6b7ff66c9bf7be27aee6c`.  
**Runner:** [`scripts/run_g6_auth_integrity.py`](../scripts/run_g6_auth_integrity.py), invoked as:

```sh
cd 'C:/Users/ahmad/Documents/Programming/VideoProcessing'
PYTHONPATH=src C:/Python314/python.exe scripts/run_g6_auth_integrity.py --stage all
```

## Outcome

| Stage | What was tested | Result | Evidence |
|---|---|---:|---|
| A. Packet integrity | Four packets covering both tag sizes and both plaintext-length extremes; 3007 single-bit, byte-substitution, insertion, and truncation mutations | **3007/3007** controlled rejections; **0** returned plaintext; all positive controls and receiver-state recovery checks passed | [`g6_packet_integrity.json`](../outputs/g6/evidence/g6_packet_integrity.json) |
| B. Carrier tampering | All six frozen G3 primary stego streams; reconstructed and bit-exact checked before use; three carrier-level packet mutations per stream plus replay | **6/6 clips passed**; **18/18** mutants rejected, **0** plaintext returned, state stayed usable, replay rejected | [`g6_carrier_tampering.json`](../outputs/g6/evidence/g6_carrier_tampering.json) |
| C. Re-encoding | 20 fixed encode conditions from the six primary stego inputs, delivered as 40 raw/MP4 artifacts | **40/40 valid, decoded, and parsed**; **0/40 returned plaintext**; 30 rejected at framing; 10 declared capacity-limited | [`g6_reencoding.json`](../outputs/g6/evidence/g6_reencoding.json) |
| Aggregate | Requires A, B, and C all to pass | **PASS** | [`g6_auth_integrity.json`](../outputs/g6/evidence/g6_auth_integrity.json) |

## A. Packet integrity sweep

Four representative packets were generated with the public G6 test key: 16-byte and 64-byte plaintexts under each 64-bit and 128-bit tag profile. Their byte lengths were 30, 78, 38, and 86 respectively. Every modified packet went to a fresh receiver, and after each rejection the original valid packet had to be accepted exactly.

| Mutation family | Count | Controlled rejection classes |
|---|---:|---|
| Single-bit flips | 1856 | `AuthenticationError`, `PacketFormatError` where header/policy failed first |
| Byte substitutions (`00`, `FF`) | 447 | `AuthenticationError`, `PacketFormatError`, `TagProfileMismatchError` |
| Insertions (`00`, `A5`) | 472 | Controlled parsing/policy failures |
| Truncations at every shorter length | 232 | Controlled parsing/policy failures |
| **Total** | **3007** | **2223 `AuthenticationError`; 780 `PacketFormatError`; 4 `TagProfileMismatchError`** |

A controlled rejection was required to raise one of the accepted exception classes, return no bytes, and leave the receiver's accepted counter unchanged. All 3007 mutations met that rule. Positive controls, replay checks, wrong-key/epoch/profile cases, and receiver reuse after rejection all passed in the runner. Header mutations that failed packet version/profile policy before tag verification are recorded as such, not mislabelled as cryptographic authentication failures.

## B. Carrier-level tampering and replay

For each of the six G3 primary 30-byte-packet streams, the runner reconstructed the expected packet and first 240 carrier sites using the frozen G3 key and compared the reconstructed stego file with the recorded G3 stego SHA-256. All six matched exactly. The untouched packet recovered and decrypted to the expected plaintext.

Three single recovered-packet bit changes were then made on the carrier: bit 0 (header), bit 120 (ciphertext region), and bit 239 (final tag bit). Each mutant was verified to have exactly its intended recovered-packet bit change before decryption.

- **18/18** carrier mutants rejected.
- **12** raised `AuthenticationError` (ciphertext/tag region); **6** raised `PacketFormatError` (header bit).
- **0** returned plaintext.
- Each rejecting receiver accepted the original valid packet afterwards, proving rejected input did not consume state.
- Immediate replay of the original accepted packet raised `ReplayError` on all six streams and left the accepted counter at 0.

## C. Re-encoding and container suite

### Fix disclosed before valid results

The first attempt encoded raw Annex B and then stream-copied it to MP4. Its MP4 artifacts lost end frames on decode (for example 146 or 147 instead of 150) because of missing timestamps on B-frame packets in raw-first remuxing. That attempt was stopped; its partial outputs are not G6 results. The protocol has a dated execution amendment: encode libx264 directly to MP4 with an explicit 30,000 timescale, then extract the Annex B artifact from that MP4 with stream copy and `h264_mp4toannexb`. Encoder parameters, CRF/resolution conditions, stream count, decoder checks, extraction rules, and pass criteria did not change. All stages were then rerun from the start under the amended protocol hash above.

### Fixed suite and observed results

Each condition produced two artifacts (raw Annex B and MP4), 20 conditions and 40 artifacts in total. Both artifacts from every condition had matching eligible-site counts and outcome. Every artifact passed the intended geometry, frame-count, single-initial-IDR, full FFmpeg decode, FFprobe checks, CAVLC parse, 150 or 900 slices as applicable, and entropy mode 0 (CAVLC).

| Clip | Resolution | CRF | Eligible sites | Outcome of each of raw + MP4 |
|---|---|---:|---:|---|
| uvg_bosphorus_1080p | 1920x1080 native | 18 | 180369 | rejected framing/policy |
| uvg_bosphorus_1080p | 1920x1080 native | 23 | 98423 | rejected framing/policy |
| uvg_bosphorus_1080p | 1920x1080 native | 28 | 24306 | rejected framing/policy |
| uvg_bosphorus_1080p | 1920x1080 native | 32 | 7280 | rejected framing/policy |
| uvg_bosphorus_1080p | 1280x720 reduced | 18 | 164364 | rejected framing/policy |
| uvg_bosphorus_1080p | 1280x720 reduced | 23 | 51172 | rejected framing/policy |
| uvg_bosphorus_1080p | 1280x720 reduced | 28 | 13036 | rejected framing/policy |
| uvg_bosphorus_1080p | 1280x720 reduced | 32 | 3675 | rejected framing/policy |
| uvg_honeybee_1080p | native | 23 | 3299 | rejected framing/policy |
| uvg_jockey_720p | native | 23 | 50337 | rejected framing/policy |
| uvg_yacht_ride_720p | native | 23 | 486768 | rejected framing/policy |
| cctv_retail_720p | 1280x720 native | 18 | 916 | rejected framing/policy |
| cctv_retail_720p | 1280x720 native | 23 | 280 | rejected framing/policy |
| cctv_retail_720p | 1280x720 native | 28 | 161 | capacity-limited (below 240) |
| cctv_retail_720p | 1280x720 native | 32 | 149 | capacity-limited (below 240) |
| cctv_retail_720p | 854x480 reduced | 18 | 446 | rejected framing/policy |
| cctv_retail_720p | 854x480 reduced | 23 | 139 | capacity-limited (below 240) |
| cctv_retail_720p | 854x480 reduced | 28 | 82 | capacity-limited (below 240) |
| cctv_retail_720p | 854x480 reduced | 32 | 66 | capacity-limited (below 240) |
| cctv_residential_720p | native | 23 | 23097 | rejected framing/policy |

Summary of the 40 artifacts:

- **40/40** were valid decoded artifacts with the intended frame count and carrier structure.
- **30/40** had at least 240 eligible sites and a full 240-bit extraction was attempted. All **30** raised `PacketFormatError` (`unsupported packet version`); **0** returned plaintext.
- **10/40** had fewer than 240 eligible sites and are explicitly `capacity_limited`, not counted as authentication rejections.
- **0/40** produced a replay-format-valid packet or reached AEAD tag verification. Re-encoding changed the recovered bit framing enough that every frameable attempt failed earlier at packet policy. The result is therefore **safe rejection at framing/policy plus honest capacity limits**, not evidence that the AEAD tag caught re-encoded packets. Packet-level and carrier-level tag-region tests above do exercise that cryptographic rejection path.

This distinction matters: G6 demonstrates no unauthenticated plaintext release and no crash on the tested inputs. It does **not** show recoverability after re-encoding, and the frozen protocol did not promise it. Capacity losses at aggressive CRF/reduced resolution are recorded rather than hidden. No re-encode is used to modify the G3/G5 datasets or their verdicts.

## Evidence integrity

SHA-256 of the frozen/amended protocol and final evidence files:

| File | SHA-256 |
|---|---|
| `docs/g6_auth_integrity_protocol.md` | `2217f7c6ad598e83371052cca70d94da01ede1bd84d6b7ff66c9bf7be27aee6c` |
| `outputs/g6/evidence/g6_packet_integrity.json` | `e13d1795ad25ad0d74298f589d163fcf13df72e71f16dc624b88d211cd391533` |
| `outputs/g6/evidence/g6_carrier_tampering.json` | `aa07c959a128ebb60929cb02704461a72161d7a3ddbed222bc07888633044b86` |
| `outputs/g6/evidence/g6_reencoding.json` | `9d9ce56db4b107c4e53812d2351d7df79c5192c0f30c77b5c62e9b4a742ff27e` |
| `outputs/g6/evidence/g6_auth_integrity.json` | `7b6568fad5a47300fbd4f65668306d13b33fd9347dff5a751d580707df07feb9` |

Per-artifact paths, hashes, decoded stream details, recovered packet hashes, exception records, commands, and logs are under [`outputs/g6/`](../outputs/g6/). The encoding manifest is [`outputs/g6/evidence/g6_reencode_manifest.json`](../outputs/g6/evidence/g6_reencode_manifest.json). The aggregate file records the three stage evidence hashes.

## Decision and next action

**G6 PASS at the stated scope.** Proceed to G7 as the bounded engineering demonstration on one 60-second 720p CAVLC clip, retaining every earlier FAIL and the encryption-only framing. G7 must not be presented as restoring lightweight-speed, undetectability, or overall feasibility.
