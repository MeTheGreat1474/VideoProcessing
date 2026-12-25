"""SCSS-264 G0 prototype wrapper around the NIST Ascon-AEAD128 primitive.

This module owns protocol policy: key separation, the fixed 8/16-byte tag
profile, packet framing, deterministic nonce construction, sender counters,
state export/restore, and receiver replay protection. It is a functional
prototype, not a side-channel-hardened or production implementation.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Mapping
from enum import IntEnum

from .ascon_aead128 import (
    AuthenticationError,
    decrypt as _ascon_decrypt,
    encrypt as _ascon_encrypt,
)
from .kdf import hkdf_sha256

__all__ = [
    "AuthenticationError",
    "AeadKey",
    "CounterExhaustedError",
    "HEADER_BYTES",
    "MAX_COUNTER",
    "MAX_PAYLOAD_BYTES",
    "MIN_PAYLOAD_BYTES",
    "PacketFormatError",
    "PayloadLengthError",
    "PolicyError",
    "ReplayError",
    "ReceiverSession",
    "Scss264Error",
    "SenderSession",
    "StateError",
    "TagProfile",
    "TagProfileMismatchError",
    "derive_scss264_subkeys",
]

PROTOCOL_VERSION = 1
VERSION_FLAG = 0x10
HEADER_BYTES = 6
MIN_PAYLOAD_BYTES = 16
MAX_PAYLOAD_BYTES = 64
MIN_PACKET_BYTES = HEADER_BYTES + MIN_PAYLOAD_BYTES + 8
MAX_PACKET_BYTES = HEADER_BYTES + MAX_PAYLOAD_BYTES + 16
MASTER_KEY_BYTES = 16
MAX_COUNTER = (1 << 32) - 1
_COUNTER_SPACE = 1 << 32
_STATE_VERSION = 1
_MAX_EPOCH = (1 << 64) - 1

# Public, domain-separated HKDF context. K_enc and K_sched never share labels.
_HKDF_SALT = b"SCSS-264/v1/hkdf-salt"
_K_ENC_INFO = b"SCSS-264/v1/K_enc"
_K_SCHED_INFO = b"SCSS-264/v1/K_sched"
_KEY_ID_LABEL = b"SCSS-264/v1/key-id\x00"

_SENDER_STATE_KEYS = frozenset({"version", "key_id", "epoch", "next_counter"})
_RECEIVER_STATE_KEYS = frozenset(
    {"version", "key_id", "epoch", "last_accepted_counter"}
)


class Scss264Error(Exception):
    """Base class for wrapper policy errors."""


class PolicyError(Scss264Error):
    """Raised when a protocol policy rejects an operation."""


class PayloadLengthError(PolicyError, ValueError):
    """Raised when a sender plaintext is outside the 16–64 byte working range."""


class PacketFormatError(PolicyError, ValueError):
    """Raised for a malformed, unsupported, or mis-profiled wire packet."""


class TagProfileMismatchError(PacketFormatError):
    """Raised when a packet's tag selector disagrees with the receiver key."""


class ReplayError(PolicyError):
    """Raised for a duplicate or stale counter before authentication is tried."""


class CounterExhaustedError(PolicyError):
    """Raised instead of wrapping a sender's 32-bit counter."""


class StateError(PolicyError, ValueError):
    """Raised when exported sender or receiver state is invalid or mismatched."""


class TagProfile(IntEnum):
    """Supported fixed tag profiles; the value is the tag length in bits."""

    BITS_64 = 64
    BITS_128 = 128

    @property
    def tag_bytes(self) -> int:
        return int(self.value) // 8

    @property
    def selector(self) -> int:
        # version_flags bit 0: 0 selects the full 128-bit tag, 1 truncates.
        return 1 if self is TagProfile.BITS_64 else 0

    @property
    def bit_length(self) -> int:
        return self.tag_bytes * 8


def _as_bytes(value: object, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _coerce_tag_profile(profile: TagProfile | int) -> TagProfile:
    if isinstance(profile, TagProfile):
        return profile
    if _is_plain_int(profile):
        try:
            return TagProfile(profile)
        except ValueError:
            pass
    raise ValueError("tag_profile must be TagProfile.BITS_64 or TagProfile.BITS_128")


def derive_scss264_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    """Return ``(K_enc, K_sched)`` derived from a 16-byte SCSS-264 master key."""
    master = _as_bytes(master_key, "master_key")
    if len(master) != MASTER_KEY_BYTES:
        raise ValueError(f"master_key must be {MASTER_KEY_BYTES} bytes")
    encryption_key = hkdf_sha256(
        master,
        length=16,
        salt=_HKDF_SALT,
        info=_K_ENC_INFO,
    )
    scheduling_key = hkdf_sha256(
        master,
        length=16,
        salt=_HKDF_SALT,
        info=_K_SCHED_INFO,
    )
    return encryption_key, scheduling_key


class AeadKey:
    """Derived keys, fixed tag profile, and epoch used by both SCSS sessions.

    Generating a key chooses a fresh random 128-bit master key, derives two
    independent 128-bit subkeys, and defaults to a fresh random 64-bit epoch.
    The master is not retained and is never passed directly to Ascon; Ascon
    encrypts and decrypts only with ``K_enc``. ``K_sched`` is kept inside this
    object for later gates.
    """

    __slots__ = ("_enc_key", "_sched_key", "_epoch", "_tag_profile", "_key_id")

    def __init__(
        self,
        *,
        master_key: bytes,
        epoch: int,
        tag_profile: TagProfile | int = TagProfile.BITS_128,
    ) -> None:
        master = _as_bytes(master_key, "master_key")
        if not _is_plain_int(epoch):
            raise TypeError("epoch must be an integer")
        if not 0 <= epoch <= _MAX_EPOCH:
            raise ValueError("epoch must fit in an unsigned 64-bit integer")
        profile = _coerce_tag_profile(tag_profile)
        encryption_key, scheduling_key = derive_scss264_subkeys(master)
        self._enc_key = encryption_key
        self._sched_key = scheduling_key
        self._epoch = epoch
        self._tag_profile = profile
        # Local state binding: identifies both the derived encryption key and
        # the fixed tag profile, without serialising any secret key material.
        self._key_id = hashlib.sha256(
            _KEY_ID_LABEL + bytes((profile.tag_bytes,)) + encryption_key
        ).hexdigest()[:32]

    @classmethod
    def generate(
        cls,
        tag_profile: TagProfile | int = TagProfile.BITS_128,
        *,
        master_key: bytes | None = None,
        epoch: int | None = None,
    ) -> AeadKey:
        """Create a key profile; omitted material is generated with ``secrets``."""
        profile = _coerce_tag_profile(tag_profile)
        if master_key is None:
            material = secrets.token_bytes(MASTER_KEY_BYTES)
        else:
            material = _as_bytes(master_key, "master_key")
        if epoch is None:
            epoch_value = secrets.randbits(64)
        else:
            if not _is_plain_int(epoch):
                raise TypeError("epoch must be an integer")
            if not 0 <= epoch <= _MAX_EPOCH:
                raise ValueError("epoch must fit in an unsigned 64-bit integer")
            epoch_value = epoch
        return cls(master_key=material, epoch=epoch_value, tag_profile=profile)

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def tag_profile(self) -> TagProfile:
        return self._tag_profile

    @property
    def tag_bytes(self) -> int:
        return self._tag_profile.tag_bytes

    @property
    def key_id(self) -> str:
        return self._key_id

    def __repr__(self) -> str:
        return (
            f"AeadKey(tag_profile={self._tag_profile.name}, "
            f"epoch=0x{self._epoch:016x}, key_id={self._key_id})"
        )


def _make_nonce(epoch: int, counter: int) -> bytes:
    # N = epoch_le64 || counter_le32 || 0^32
    return epoch.to_bytes(8, "little") + counter.to_bytes(4, "little") + bytes(4)


def _require_key(key: object) -> AeadKey:
    if not isinstance(key, AeadKey):
        raise TypeError("key must be an AeadKey")
    return key


def _state_header(
    key: AeadKey, state: Mapping[str, object], expected_keys: frozenset[str]
) -> None:
    if not isinstance(state, Mapping):
        raise StateError("state must be a mapping")
    if set(state.keys()) != expected_keys:
        raise StateError("state has missing or unexpected fields")
    version = state["version"]
    if not _is_plain_int(version) or version != _STATE_VERSION:
        raise StateError("unsupported state version")
    key_id = state["key_id"]
    if not isinstance(key_id, str) or key_id != key.key_id:
        raise StateError("state key_id does not match this key")
    epoch = state["epoch"]
    if not _is_plain_int(epoch) or epoch != key.epoch:
        raise StateError("state epoch does not match this key")


class SenderSession:
    """Stateful sender: counter starts at 0 and increments for every packet.

    Available counter values are 0 through 2^32-1. After the last value is
    used, the next call raises ``CounterExhaustedError``; it never wraps.
    A session is not safe for concurrent use without external locking.
    """

    __slots__ = ("_key", "_next_counter")

    def __init__(self, key: AeadKey) -> None:
        self._key = _require_key(key)
        self._next_counter = 0

    @property
    def key(self) -> AeadKey:
        return self._key

    @property
    def epoch(self) -> int:
        return self._key.epoch

    @property
    def tag_profile(self) -> TagProfile:
        return self._key.tag_profile

    @property
    def next_counter(self) -> int:
        return self._next_counter

    @property
    def is_exhausted(self) -> bool:
        return self._next_counter >= _COUNTER_SPACE

    def export_state(self) -> dict[str, object]:
        """Return JSON-serialisable state for a later ``restore`` call."""
        return {
            "version": _STATE_VERSION,
            "key_id": self._key.key_id,
            "epoch": self._key.epoch,
            "next_counter": self._next_counter,
        }

    @classmethod
    def restore(cls, key: AeadKey, state: Mapping[str, object]) -> SenderSession:
        """Resume from exported state without resetting the counter."""
        validated_key = _require_key(key)
        _state_header(validated_key, state, _SENDER_STATE_KEYS)
        next_counter = state["next_counter"]
        if not _is_plain_int(next_counter) or not 0 <= next_counter <= _COUNTER_SPACE:
            raise StateError("next_counter must be in the range 0..2^32")
        session = cls(validated_key)
        session._next_counter = next_counter
        return session

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt one 16–64 byte payload into its complete wire packet."""
        data = _as_bytes(plaintext, "plaintext")
        if not MIN_PAYLOAD_BYTES <= len(data) <= MAX_PAYLOAD_BYTES:
            raise PayloadLengthError(
                f"plaintext must be {MIN_PAYLOAD_BYTES}..{MAX_PAYLOAD_BYTES} bytes"
            )
        if self._next_counter >= _COUNTER_SPACE:
            raise CounterExhaustedError("sender counter exhausted; no wrap is allowed")

        counter = self._next_counter
        version_flags = VERSION_FLAG | self._key.tag_profile.selector
        header = bytes((version_flags, len(data))) + counter.to_bytes(4, "little")
        nonce = _make_nonce(self._key.epoch, counter)
        ciphertext, full_tag = _ascon_encrypt(
            self._key._enc_key, nonce, data, header
        )
        packet = header + ciphertext + full_tag[: self._key.tag_bytes]
        self._next_counter = counter + 1
        return packet


class ReceiverSession:
    """Stateful receiver enforcing a strictly increasing accepted counter.

    The nonce is rebuilt from the receiver key's epoch and the packet's header
    counter. Authentication completes before accepted-counter state changes.
    A session is not safe for concurrent use without external locking.
    """

    __slots__ = ("_key", "_last_accepted_counter")

    def __init__(self, key: AeadKey) -> None:
        self._key = _require_key(key)
        self._last_accepted_counter: int | None = None

    @property
    def key(self) -> AeadKey:
        return self._key

    @property
    def epoch(self) -> int:
        return self._key.epoch

    @property
    def tag_profile(self) -> TagProfile:
        return self._key.tag_profile

    @property
    def last_accepted_counter(self) -> int | None:
        return self._last_accepted_counter

    @property
    def is_exhausted(self) -> bool:
        return self._last_accepted_counter == MAX_COUNTER

    def export_state(self) -> dict[str, object]:
        """Return JSON-serialisable state for a later ``restore`` call."""
        return {
            "version": _STATE_VERSION,
            "key_id": self._key.key_id,
            "epoch": self._key.epoch,
            "last_accepted_counter": self._last_accepted_counter,
        }

    @classmethod
    def restore(cls, key: AeadKey, state: Mapping[str, object]) -> ReceiverSession:
        """Resume replay state; packets at or below the saved counter stay stale."""
        validated_key = _require_key(key)
        _state_header(validated_key, state, _RECEIVER_STATE_KEYS)
        last_accepted = state["last_accepted_counter"]
        if last_accepted is not None and (
            not _is_plain_int(last_accepted)
            or not 0 <= last_accepted <= MAX_COUNTER
        ):
            raise StateError(
                "last_accepted_counter must be null or an unsigned 32-bit integer"
            )
        session = cls(validated_key)
        session._last_accepted_counter = last_accepted
        return session

    def decrypt(self, packet: bytes) -> bytes:
        """Validate framing/policy, authenticate, then return plaintext.

        Malformed fields raise ``PacketFormatError`` (or its profile-mismatch
        subclass), stale/duplicate counters raise ``ReplayError``, and tag
        failure raises ``AuthenticationError``. No failure returns plaintext
        or advances accepted-counter state.
        """
        raw = _as_bytes(packet, "packet")
        if len(raw) < HEADER_BYTES:
            raise PacketFormatError("packet is shorter than the 6-byte header")

        version_flags = raw[0]
        if version_flags >> 4 != PROTOCOL_VERSION:
            raise PacketFormatError("unsupported packet version")
        if version_flags & 0x0E:
            raise PacketFormatError("reserved version_flags bits must be zero")

        profile = self._key.tag_profile
        selector = version_flags & 0x01
        if selector != profile.selector:
            raise TagProfileMismatchError(
                "packet tag selector does not match the key's fixed tag profile"
            )

        payload_length = raw[1]
        if not MIN_PAYLOAD_BYTES <= payload_length <= MAX_PAYLOAD_BYTES:
            raise PacketFormatError(
                f"payload_len must be {MIN_PAYLOAD_BYTES}..{MAX_PAYLOAD_BYTES}"
            )
        tag_bytes = profile.tag_bytes
        expected_packet_bytes = HEADER_BYTES + payload_length + tag_bytes
        if len(raw) != expected_packet_bytes:
            raise PacketFormatError("packet length does not match payload_len and profile")

        header = raw[:HEADER_BYTES]
        counter = int.from_bytes(header[2:6], "little")
        last_accepted = self._last_accepted_counter
        if last_accepted is not None and counter <= last_accepted:
            raise ReplayError("packet counter is stale or already accepted")

        ciphertext = raw[HEADER_BYTES : HEADER_BYTES + payload_length]
        tag = raw[HEADER_BYTES + payload_length :]
        nonce = _make_nonce(self._key.epoch, counter)
        plaintext = _ascon_decrypt(
            self._key._enc_key,
            nonce,
            ciphertext,
            tag,
            header,
            tag_length=tag_bytes,
        )
        self._last_accepted_counter = counter
        return plaintext
