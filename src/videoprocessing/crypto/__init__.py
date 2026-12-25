"""Standalone SCSS-264 crypto primitives for G0 (no carrier integration)."""

from .ascon_aead128 import AuthenticationError, decrypt, encrypt
from .kdf import hkdf_sha256
from .scss264 import (
    HEADER_BYTES,
    MAX_COUNTER,
    MAX_PAYLOAD_BYTES,
    MIN_PAYLOAD_BYTES,
    AeadKey,
    CounterExhaustedError,
    PacketFormatError,
    PayloadLengthError,
    PolicyError,
    ReceiverSession,
    ReplayError,
    Scss264Error,
    SenderSession,
    StateError,
    TagProfile,
    TagProfileMismatchError,
    derive_scss264_subkeys,
)

__all__ = [
    "AeadKey",
    "AuthenticationError",
    "CounterExhaustedError",
    "HEADER_BYTES",
    "MAX_COUNTER",
    "MAX_PAYLOAD_BYTES",
    "MIN_PAYLOAD_BYTES",
    "PacketFormatError",
    "PayloadLengthError",
    "PolicyError",
    "ReceiverSession",
    "ReplayError",
    "Scss264Error",
    "SenderSession",
    "StateError",
    "TagProfile",
    "TagProfileMismatchError",
    "decrypt",
    "derive_scss264_subkeys",
    "encrypt",
    "hkdf_sha256",
]
