# Ascon-AEAD128 known-answer test provenance

Pinned on 2026-12-24 for G0.

| Field | Value |
|---|---|
| Upstream repository | [`ascon/ascon-c`](https://github.com/ascon/ascon-c) |
| Upstream commit | `446347f21b209f3921c65ece70027c366cbe1693` |
| Upstream path | [`crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt`](https://github.com/ascon/ascon-c/blob/446347f21b209f3921c65ece70027c366cbe1693/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt) |
| Pinned raw URL | <https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt> |
| Upstream git blob SHA-1 | `59c21f0a13209f95567a06e3f9066a38ce223a16` |
| Local file | `LWC_AEAD_KAT_128_128.txt` (byte-for-byte copy) |
| Local file size | 260,253 bytes |
| Local file SHA-256 | `bbbc34692fe05e5fda0a3b025585622ab3e3747495e5e3655b29aae8c2a4bd33` |
| Vectors (`Count` records) | 1,089, numbered 1 through 1,089 |
| Upstream license | CC0-1.0 |

The tests in `tests/unit/crypto/test_ascon_aead128.py` hash-check this file
before running the 1,089 encrypt and decrypt vectors. The additional
leftmost-64-bit-tag check is an SCSS-264 profile test over the same vectors,
not an upstream KAT claim.

The test file is public test data, not a secret or production key.
