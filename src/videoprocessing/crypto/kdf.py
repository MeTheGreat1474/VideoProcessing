"""HKDF-SHA256 (RFC 5869), implemented with the standard library only."""

from __future__ import annotations

import hashlib
import hmac

__all__ = ["hkdf_sha256"]

_HASH_LENGTH = 32
_MAX_BLOCKS = 255


def _as_bytes(value: object, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def hkdf_sha256(
    ikm: bytes,
    length: int,
    salt: bytes | None = None,
    info: bytes = b"",
) -> bytes:
    """Extract and expand key material with HKDF-SHA256.

    An omitted or ``None`` salt is the RFC's all-zero HashLen salt. The output
    is limited to 255 SHA-256 blocks (8,160 bytes).
    """
    ikm_bytes = _as_bytes(ikm, "ikm")
    info_bytes = _as_bytes(info, "info")
    if salt is None:
        salt_bytes = bytes(_HASH_LENGTH)
    else:
        salt_bytes = _as_bytes(salt, "salt")
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("length must be an integer")
    if not 1 <= length <= _HASH_LENGTH * _MAX_BLOCKS:
        raise ValueError(f"length must be between 1 and {_HASH_LENGTH * _MAX_BLOCKS}")

    pseudorandom_key = hmac.new(salt_bytes, ikm_bytes, hashlib.sha256).digest()
    blocks = (length + _HASH_LENGTH - 1) // _HASH_LENGTH
    output_key_material = bytearray()
    previous = b""
    for block_index in range(1, blocks + 1):
        previous = hmac.new(
            pseudorandom_key,
            previous + info_bytes + bytes((block_index,)),
            hashlib.sha256,
        ).digest()
        output_key_material.extend(previous)
    return bytes(output_key_material[:length])
