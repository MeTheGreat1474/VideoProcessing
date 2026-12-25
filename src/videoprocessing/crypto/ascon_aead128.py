"""Pure-Python Ascon-AEAD128 as specified in NIST SP 800-232 (August 2025).

The primitive exposes the full 128-bit tag. SCSS-264's fixed tag profile and
nonce/replay rules live in ``videoprocessing.crypto.scss264``.
"""

from __future__ import annotations

import hmac

__all__ = [
    "AuthenticationError",
    "KEY_BYTES",
    "NONCE_BYTES",
    "TAG_BYTES",
    "decrypt",
    "encrypt",
]

KEY_BYTES = 16
NONCE_BYTES = 16
TAG_BYTES = 16

_IV = 0x00001000808C0001
_MASK64 = (1 << 64) - 1
_ROUND_CONSTANTS = (
    0xF0,
    0xE1,
    0xD2,
    0xC3,
    0xB4,
    0xA5,
    0x96,
    0x87,
    0x78,
    0x69,
    0x5A,
    0x4B,
)
_RATE_BYTES = 16
_P8_START = 4


class AuthenticationError(Exception):
    """Raised when the supplied tag does not authenticate the input."""


def _as_bytes(value: object, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def _ror(value: int, count: int) -> int:
    return ((value >> count) | (value << (64 - count))) & _MASK64


def _permute(state: list[int], round_start: int) -> None:
    for rc in _ROUND_CONSTANTS[round_start:]:
        state[2] ^= rc
        x0, x1, x2, x3, x4 = state
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1

        t0 = x0 ^ (~x1 & x2)
        t1 = x1 ^ (~x2 & x3)
        t2 = x2 ^ (~x3 & x4)
        t3 = x3 ^ (~x4 & x0)
        t4 = x4 ^ (~x0 & x1)

        t1 ^= t0
        t0 ^= t4
        t3 ^= t2
        t2 = (~t2) & _MASK64

        x0 = t0 ^ _ror(t0, 19) ^ _ror(t0, 28)
        x1 = t1 ^ _ror(t1, 61) ^ _ror(t1, 39)
        x2 = t2 ^ _ror(t2, 1) ^ _ror(t2, 6)
        x3 = t3 ^ _ror(t3, 10) ^ _ror(t3, 17)
        x4 = t4 ^ _ror(t4, 7) ^ _ror(t4, 41)
        state[:] = [x0, x1, x2, x3, x4]


def _initialise(key: bytes, nonce: bytes) -> list[int]:
    state = [
        _IV,
        int.from_bytes(key[0:8], "little"),
        int.from_bytes(key[8:16], "little"),
        int.from_bytes(nonce[0:8], "little"),
        int.from_bytes(nonce[8:16], "little"),
    ]
    _permute(state, 0)
    state[3] ^= int.from_bytes(key[0:8], "little")
    state[4] ^= int.from_bytes(key[8:16], "little")
    return state


def _xor_padded_rate(state: list[int], remainder: bytes) -> None:
    state[0] ^= int.from_bytes(remainder[0:8], "little")
    if len(remainder) >= 8:
        high = remainder[8:]
        state[1] ^= int.from_bytes(high, "little") ^ (1 << (8 * len(high)))
    else:
        state[0] ^= 1 << (8 * len(remainder))


def _absorb_associated_data(state: list[int], associated_data: bytes) -> None:
    if not associated_data:
        return
    position = 0
    while len(associated_data) - position >= _RATE_BYTES:
        state[0] ^= int.from_bytes(associated_data[position : position + 8], "little")
        state[1] ^= int.from_bytes(associated_data[position + 8 : position + 16], "little")
        _permute(state, _P8_START)
        position += _RATE_BYTES
    _xor_padded_rate(state, associated_data[position:])
    _permute(state, _P8_START)


def _finalise(state: list[int], key: bytes) -> bytes:
    k0 = int.from_bytes(key[0:8], "little")
    k1 = int.from_bytes(key[8:16], "little")
    state[2] ^= k0
    state[3] ^= k1
    _permute(state, 0)
    state[3] ^= k0
    state[4] ^= k1
    return state[3].to_bytes(8, "little") + state[4].to_bytes(8, "little")


def encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    associated_data: bytes = b"",
) -> tuple[bytes, bytes]:
    """Encrypt plaintext and return ``(ciphertext, full_128_bit_tag)``."""
    key = _as_bytes(key, "key")
    nonce = _as_bytes(nonce, "nonce")
    plaintext = _as_bytes(plaintext, "plaintext")
    associated_data = _as_bytes(associated_data, "associated_data")
    if len(key) != KEY_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce must be {NONCE_BYTES} bytes")

    state = _initialise(key, nonce)
    _absorb_associated_data(state, associated_data)
    state[4] ^= 1 << 63

    ciphertext = bytearray()
    position = 0
    while len(plaintext) - position >= _RATE_BYTES:
        state[0] ^= int.from_bytes(plaintext[position : position + 8], "little")
        state[1] ^= int.from_bytes(plaintext[position + 8 : position + 16], "little")
        ciphertext += state[0].to_bytes(8, "little")
        ciphertext += state[1].to_bytes(8, "little")
        _permute(state, _P8_START)
        position += _RATE_BYTES

    remainder = plaintext[position:]
    _xor_padded_rate(state, remainder)
    ciphertext += state[0].to_bytes(8, "little")[: min(8, len(remainder))]
    if len(remainder) > 8:
        ciphertext += state[1].to_bytes(8, "little")[: len(remainder) - 8]

    tag = _finalise(state, key)
    return bytes(ciphertext), tag


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    associated_data: bytes = b"",
    *,
    tag_length: int = TAG_BYTES,
) -> bytes:
    """Authenticate and decrypt, returning plaintext only after tag verification.

    ``tag_length`` exists for the standard's truncation option. The SCSS-264
    wrapper restricts it to 8 or 16 bytes.
    """
    key = _as_bytes(key, "key")
    nonce = _as_bytes(nonce, "nonce")
    ciphertext = _as_bytes(ciphertext, "ciphertext")
    tag = _as_bytes(tag, "tag")
    associated_data = _as_bytes(associated_data, "associated_data")
    if len(key) != KEY_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce must be {NONCE_BYTES} bytes")
    if isinstance(tag_length, bool) or not isinstance(tag_length, int):
        raise TypeError("tag_length must be an integer")
    if not 1 <= tag_length <= TAG_BYTES:
        raise ValueError(f"tag_length must be between 1 and {TAG_BYTES}")
    if len(tag) != tag_length:
        raise ValueError("tag length does not match tag_length")

    state = _initialise(key, nonce)
    _absorb_associated_data(state, associated_data)
    state[4] ^= 1 << 63

    plaintext = bytearray()
    position = 0
    while len(ciphertext) - position >= _RATE_BYTES:
        c0 = int.from_bytes(ciphertext[position : position + 8], "little")
        c1 = int.from_bytes(ciphertext[position + 8 : position + 16], "little")
        plaintext += (state[0] ^ c0).to_bytes(8, "little")
        plaintext += (state[1] ^ c1).to_bytes(8, "little")
        state[0] = c0
        state[1] = c1
        _permute(state, _P8_START)
        position += _RATE_BYTES

    remainder = ciphertext[position:]
    if remainder:
        low_length = min(8, len(remainder))
        c0 = int.from_bytes(remainder[:low_length], "little")
        plaintext += (state[0] ^ c0).to_bytes(8, "little")[:low_length]
        if len(remainder) > 8:
            high = remainder[8:]
            c1 = int.from_bytes(high, "little")
            plaintext += (state[1] ^ c1).to_bytes(8, "little")[: len(high)]

    if len(remainder) >= 8:
        state[0] = int.from_bytes(remainder[0:8], "little")
        high = remainder[8:]
        high_mask = (1 << (8 * len(high))) - 1
        state[1] = (state[1] & (~high_mask & _MASK64)) | int.from_bytes(high, "little")
        state[1] ^= 1 << (8 * len(high))
    else:
        low_mask = (1 << (8 * len(remainder))) - 1
        state[0] = (state[0] & (~low_mask & _MASK64)) | int.from_bytes(remainder, "little")
        state[0] ^= 1 << (8 * len(remainder))

    expected_tag = _finalise(state, key)
    if not hmac.compare_digest(expected_tag[:tag_length], tag):
        raise AuthenticationError("Ascon-AEAD128 authentication failed")
    return bytes(plaintext)
