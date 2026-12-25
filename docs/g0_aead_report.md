# G0 — AEAD, tag, nonce, and replay policy

**Verdict:** PASS  
**Date:** 2026-12-24 (Asia/Kuala_Lumpur)  
**Scope:** Python-level functional audit of a standalone SCSS-264 crypto wrapper and NIST Ascon-AEAD128 primitive. Not a side-channel, performance, or production-hardening review.

## What ran

Machine: Windows 11 (`Windows-11-10.0.26300-SP0`), Python 3.14.5. G0 uses only the Python standard library and `unittest`; no third-party packages are required.

Command 1 — unit tests (52 tests):

```bash
cd C:/Users/ahmad/Documents/Programming/VideoProcessing
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python -m unittest discover -s tests/unit -t . -v
```

Result: **52 tests ran, 52 passed, 0 failures, 0 errors, OK in 0.468 s**. Full per-test log: [`outputs/reports/g0/g0_unittest.log`](<../outputs/reports/g0/g0_unittest.log>).

Command 2 — nonce uniqueness and sequential round-trip audit:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python scripts/g0_nonce_audit.py
```

Result: **100,000 packets per tag profile, 200,000 packets total; 200,000 unique nonces; 0 duplicate nonces; all 200,000 packets decrypted with exact plaintext equality**. The fixed epoch is the same for all packets in a profile (`0x0123456789abcdef` for 128-bit tags, `0xfedcba9876543210` for 64-bit tags); counters run from 0 through 99,999 without reuse. The audit records every 16-byte nonce in [`outputs/reports/g0/g0_nonce_uniqueness.json`](<../outputs/reports/g0/g0_nonce_uniqueness.json>) (8.4 MB). The master keys embedded there are public reproduction vectors, not secrets, and must never be used in production.

Command 3 — aggregate evidence:

```bash
PYTHONDONTWRITEBYTECODE=1 python scripts/g0_evidence.py
```

This hash-checks the KAT and evidence files, checks the log summary and verbose pass lines, and writes [`outputs/reports/g0/g0_evidence.json`](<../outputs/reports/g0/g0_evidence.json>).

## Evidence against the pass criteria

| Criterion | Result | Evidence |
|---|---|---|
| Official Ascon-AEAD128 KAT fully passes | PASS | All 1,089 vectors encrypt and decrypt correctly. File SHA-256 `bbbc34692fe05e5fda0a3b025585622ab3e3747495e5e3655b29aae8c2a4bd33`, pinned upstream `ascon/ascon-c` commit `446347f21b209f3921c65ece70027c366cbe1693`; see [`PROVENANCE.md`](<../tests/data/asconaead128/PROVENANCE.md>). |
| Primitive parameters and 64-bit tag rule | PASS | 128-bit key, 128-bit nonce, full 128-bit tag; SCSS-264 64-bit profile uses the leftmost (first) 8 bytes only, checked against every KAT vector's expected full tag. |
| Tag profile fixed, no downgrade | PASS | Wrapper exposes only `BITS_64` and `BITS_128`; selector mismatch between packet and receiving key is rejected as `TagProfileMismatchError` before authentication; no per-packet tag-length argument. |
| Independent subkeys; master never sent to Ascon | PASS | HKDF-SHA256 matches all three RFC 5869 test vectors. `K_enc` and `K_sched` are derived independently from distinct labels and the primitive is called with `K_enc`, not the master key. |
| Packet format and key binding | PASS | Header is `version_flags || payload_len || counter_le32`, authenticated as associated data; wire size tests cover 30–86 bytes, payload limits 16–64 bytes, reserved-bit/version/length checks, and key IDs bind profile and key. |
| Nonce uniqueness across at least 100,000 packets | PASS | Exceeded: 100,000 packets for each of two profiles (200,000 total), zero duplicate 16-byte nonces reconstructed from `epoch_le64 || counter_le32 || 0x00000000`; all nonces recorded in the audit JSON. |
| Sender/receiver state and exhaustion | PASS | State export/restore resumes the counter; restoring a different profile/key/epoch is rejected; tests cover counter `MAX_COUNTER = 2^32 - 1` used once, then the next encryption raises `CounterExhaustedError` instead of wrapping. |
| Replay, stale, wrong-context, malformed, and tampered packets rejected | PASS | Tests cover wrong key, wrong epoch, wrong profile, malformed/truncated/extra-byte packets, modified header/ciphertext/AD, and single-bit flips across tag and ciphertext. Receiver state is updated only after successful authentication; failures do not advance or block valid next packets. |

### API implemented

- `src/videoprocessing/crypto/ascon_aead128.py` — pure-Python SP 800-232 Ascon-AEAD128 `encrypt`/`decrypt`, full 16-byte tag, constant-time tag comparison.
- `src/videoprocessing/crypto/kdf.py` — RFC 5869 HKDF-SHA256.
- `src/videoprocessing/crypto/scss264.py` — master-key subkey derivation, fixed tag profiles, `AeadKey`, `SenderSession`, `ReceiverSession`, strict packet/replay policy, JSON state export/restore, and explicit errors.
- `tests/unit/crypto/` — 52 tests across KAT, KDF, profile, policy, tamper, state, and boundary behavior.

## Failures and corrections during the G0 run

There were no unresolved failures. Earlier development attempts and their fixes:

1. The first KAT parser assumed `key = value` with a space after `=`, so empty `PT = ` and `AD = ` fields failed with `KeyError: 'PT'`. The parser now splits at the first `=`; the raw KAT file is unchanged and hash-pinned.
2. A smoke import failed because the wrapper export was misspelled `SCSS264Error` while the class is `Scss264Error`. The export was corrected.
3. Test expectations were corrected where the test, not the implementation, was wrong: a valid matching leftmost-64-bit tag is accepted (as required); `master_key=None`/`epoch=None` generation defaults apply; max-epoch arithmetic was fixed; malformed-profile length errors expect `PacketFormatError`, with the profile mismatch subclass covered separately. `key_id` was also tightened to bind the tag profile so a restored state with a different profile is rejected.
4. The aggregate-evidence helper first assumed one `Count = 1089` header; the upstream file instead has one `Count = n` line per vector. It now validates the complete `1..1089` sequence and counts 1,089 records.

The final unit run, nonce audit, and evidence aggregation all exited 0.

## Limits

- This is a functional, Python-level result. It does not establish side-channel resistance, constant-time Python execution, or production key-management readiness.
- The embedded audit keys are public fixed test vectors; only fresh random generation/default epoch handling belongs in real use.
- A caller that deliberately reuses an old exported key/epoch snapshot violates the protocol. Durable state preservation is a future integration requirement.
- G0 says nothing about whether sign flips survive H.264 decoding or whether the channel is hidden.

## Next action

G0 passes. Carry forward to **G1 — carrier map and legal flip test**, keeping crypto standalone until G1 and G2 have reported. No threshold was changed.
