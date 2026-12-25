"""Functional policy tests for the SCSS-264 G0 crypto wrapper."""

from __future__ import annotations

import inspect
import json
import unittest

from videoprocessing.crypto import ascon_aead128 as ascon
from videoprocessing.crypto.scss264 import (
    HEADER_BYTES,
    MAX_COUNTER,
    MAX_PAYLOAD_BYTES,
    MIN_PAYLOAD_BYTES,
    AuthenticationError,
    AeadKey,
    CounterExhaustedError,
    PacketFormatError,
    PayloadLengthError,
    ReceiverSession,
    ReplayError,
    SenderSession,
    StateError,
    TagProfile,
    TagProfileMismatchError,
    derive_scss264_subkeys,
)
from videoprocessing.crypto.kdf import hkdf_sha256

MASTER_KEY = bytes(range(16))
EPOCH = 0x0102030405060708
PROFILES = (TagProfile.BITS_128, TagProfile.BITS_64)
HALF = TagProfile.BITS_128


def key_for(
    profile: TagProfile = TagProfile.BITS_128,
    *,
    master: bytes = MASTER_KEY,
    epoch: int = EPOCH,
) -> AeadKey:
    return AeadKey.generate(profile, master_key=master, epoch=epoch)


def payload_of(length: int, seed: int = 0) -> bytes:
    return bytes((seed + index * 37) % 256 for index in range(length))


class KeyPolicyTests(unittest.TestCase):
    def test_generated_default_is_128_bit_with_fresh_epoch(self) -> None:
        first = AeadKey.generate()
        second = AeadKey.generate()
        self.assertEqual(first.tag_profile, TagProfile.BITS_128)
        self.assertEqual(first.tag_bytes, 16)
        self.assertEqual(first.tag_profile.selector, 0)
        self.assertEqual(first.tag_profile.bit_length, 128)
        self.assertGreaterEqual(first.epoch, 0)
        self.assertLess(first.epoch, 1 << 64)
        self.assertEqual(len(first.key_id), 32)
        self.assertNotEqual(first.epoch, second.epoch)
        self.assertNotEqual(first.key_id, second.key_id)
        self.assertNotIn(MASTER_KEY.hex(), repr(first))

    def test_profile_values_and_coercion(self) -> None:
        self.assertEqual(int(TagProfile.BITS_64), 64)
        self.assertEqual(TagProfile.BITS_64.tag_bytes, 8)
        self.assertEqual(TagProfile.BITS_64.selector, 1)
        self.assertEqual(TagProfile.BITS_128.tag_bytes, 16)
        self.assertEqual(TagProfile.BITS_128.selector, 0)
        self.assertIs(key_for(64).tag_profile, TagProfile.BITS_64)
        self.assertIs(key_for(128).tag_profile, TagProfile.BITS_128)
        for bad_profile in (0, 8, 16, 32, 96, 256, True, "128", None):
            with self.subTest(profile=bad_profile), self.assertRaises(ValueError):
                key_for(bad_profile)  # type: ignore[arg-type]

    def test_master_key_and_epoch_validation(self) -> None:
        for bad_master in (b"", bytes(15), bytes(17), bytearray(15)):
            with self.subTest(master_length=len(bad_master)), self.assertRaises(ValueError):
                key_for(master=bad_master)
        for bad_master in ("A" * 16, 123):
            with self.subTest(master=bad_master), self.assertRaises(TypeError):
                key_for(master=bad_master)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AeadKey(master_key=None, epoch=EPOCH)  # type: ignore[arg-type]
        for bad_epoch in (-1, 1 << 64, (1 << 64) + 5):
            with self.subTest(epoch=bad_epoch), self.assertRaises(ValueError):
                key_for(epoch=bad_epoch)
        for bad_epoch in (True, 1.0, "1"):
            with self.subTest(epoch=bad_epoch), self.assertRaises(TypeError):
                key_for(epoch=bad_epoch)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            AeadKey(master_key=MASTER_KEY, epoch=None)  # type: ignore[arg-type]
        self.assertEqual(key_for(epoch=0).epoch, 0)
        self.assertEqual(key_for(epoch=(1 << 64) - 1).epoch, (1 << 64) - 1)

    def test_subkeys_are_deterministic_independent_and_not_master(self) -> None:
        enc, sched = derive_scss264_subkeys(MASTER_KEY)
        self.assertEqual(len(enc), 16)
        self.assertEqual(len(sched), 16)
        self.assertEqual((enc, sched), derive_scss264_subkeys(bytearray(MASTER_KEY)))
        self.assertNotEqual(enc, sched)
        self.assertNotEqual(enc, MASTER_KEY)
        self.assertNotEqual(sched, MASTER_KEY)
        self.assertEqual(
            enc,
            hkdf_sha256(
                MASTER_KEY,
                length=16,
                salt=b"SCSS-264/v1/hkdf-salt",
                info=b"SCSS-264/v1/K_enc",
            ),
        )
        self.assertEqual(
            sched,
            hkdf_sha256(
                MASTER_KEY,
                length=16,
                salt=b"SCSS-264/v1/hkdf-salt",
                info=b"SCSS-264/v1/K_sched",
            ),
        )
        changed_enc, changed_sched = derive_scss264_subkeys(bytes([1]) + MASTER_KEY[1:])
        self.assertNotEqual(changed_enc, enc)
        self.assertNotEqual(changed_sched, sched)
        for bad_master in (b"", bytes(15), bytes(17)):
            with self.subTest(length=len(bad_master)), self.assertRaises(ValueError):
                derive_scss264_subkeys(bad_master)
        with self.assertRaises(TypeError):
            derive_scss264_subkeys("A" * 16)  # type: ignore[arg-type]

    def test_wrapper_uses_k_enc_not_master_and_truncates_from_leftmost_bits(self) -> None:
        enc, sched = derive_scss264_subkeys(MASTER_KEY)
        plaintext = payload_of(33)
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                session = SenderSession(key)
                packet = session.encrypt(plaintext)
                header = packet[:HEADER_BYTES]
                ciphertext = packet[HEADER_BYTES:-key.tag_bytes]
                tag = packet[-key.tag_bytes:]
                nonce = (
                    EPOCH.to_bytes(8, "little")
                    + (0).to_bytes(4, "little")
                    + b"\x00" * 4
                )
                expected_ct, full_tag = ascon.encrypt(enc, nonce, plaintext, header)
                self.assertEqual(ciphertext, expected_ct)
                self.assertEqual(tag, full_tag[: key.tag_bytes])
                if key.tag_bytes == 16:
                    self.assertEqual(tag, full_tag)
                self.assertEqual(
                    ascon.decrypt(enc, nonce, ciphertext, tag, header, tag_length=key.tag_bytes),
                    plaintext,
                )
                master_ct, master_tag = ascon.encrypt(MASTER_KEY, nonce, plaintext, header)
                self.assertNotEqual(ciphertext, master_ct)
                self.assertNotEqual(full_tag, master_tag)
                self.assertNotEqual(enc, sched)

    def test_key_id_binds_profile(self) -> None:
        enc_key = key_for(TagProfile.BITS_128)
        half_key = key_for(TagProfile.BITS_64)
        self.assertNotEqual(enc_key.key_id, half_key.key_id)


class PacketFormatTests(unittest.TestCase):
    def test_header_layout_wire_sizes_and_counter_order(self) -> None:
        lengths = (16, 17, 23, 31, 32, 33, 47, 63, 64)
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                sender = SenderSession(key)
                receiver = ReceiverSession(key)
                expected_first_byte = 0x10 | profile.selector
                for counter, length in enumerate(lengths):
                    with self.subTest(length=length):
                        plaintext = payload_of(length, counter)
                        packet = sender.encrypt(plaintext)
                        self.assertEqual(packet[0], expected_first_byte)
                        self.assertEqual(packet[1], length)
                        self.assertEqual(
                            int.from_bytes(packet[2:6], "little"), counter
                        )
                        self.assertEqual(len(packet), 6 + length + key.tag_bytes)
                        self.assertGreaterEqual(len(packet), 30)
                        self.assertLessEqual(len(packet), 86)
                        self.assertEqual(sender.next_counter, counter + 1)
                        self.assertEqual(receiver.decrypt(packet), plaintext)
                        self.assertEqual(receiver.last_accepted_counter, counter)
                self.assertEqual(len(packet), 6 + MAX_PAYLOAD_BYTES + key.tag_bytes)

    def test_extreme_wire_sizes_are_30_and_86_bytes(self) -> None:
        sender64 = SenderSession(key_for(TagProfile.BITS_64))
        sender128 = SenderSession(key_for(TagProfile.BITS_128))
        smallest = sender64.encrypt(payload_of(MIN_PAYLOAD_BYTES))
        largest = sender128.encrypt(payload_of(MAX_PAYLOAD_BYTES))
        self.assertEqual(len(smallest), 30)
        self.assertEqual(len(largest), 86)
        self.assertEqual(smallest[0], 0x11)
        self.assertEqual(largest[0], 0x10)

    def test_sender_enforces_16_to_64_byte_plaintext_range(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                session = SenderSession(key_for(profile))
                for bad_length in (0, 1, 8, 15, 65, 66, 128):
                    with self.subTest(length=bad_length), self.assertRaises(PayloadLengthError):
                        session.encrypt(payload_of(bad_length))
                    self.assertEqual(session.next_counter, 0)
                for bad in (None, "A" * 16, [0] * 16, 42):
                    with self.subTest(type=type(bad).__name__), self.assertRaises(TypeError):
                        session.encrypt(bad)  # type: ignore[arg-type]
                    self.assertEqual(session.next_counter, 0)
                for length in (MIN_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES):
                    expected = payload_of(length)
                    packet = session.encrypt(memoryview(expected))
                    receiver = ReceiverSession(session.key)
                    self.assertEqual(receiver.decrypt(bytearray(packet)), expected)
                    self.assertIsInstance(packet, bytes)

    def test_header_is_authenticated_as_associated_data(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                sender = SenderSession(key)
                receiver = ReceiverSession(key)
                packet = sender.encrypt(payload_of(24))
                tampered = bytearray(packet)
                tampered[2:6] = (1).to_bytes(4, "little")
                with self.assertRaises(AuthenticationError):
                    receiver.decrypt(bytes(tampered))
                self.assertIsNone(receiver.last_accepted_counter)
                self.assertEqual(receiver.decrypt(packet), payload_of(24))

    def test_no_per_packet_tag_or_profile_override(self) -> None:
        self.assertEqual(
            list(inspect.signature(SenderSession.encrypt).parameters),
            ["self", "plaintext"],
        )
        self.assertEqual(
            list(inspect.signature(ReceiverSession.decrypt).parameters),
            ["self", "packet"],
        )


class TagProfilePolicyTests(unittest.TestCase):
    def test_profiles_cannot_interoperate_or_be_downgraded(self) -> None:
        key128 = key_for(TagProfile.BITS_128)
        key64 = key_for(TagProfile.BITS_64)
        packet128 = SenderSession(key128).encrypt(payload_of(24))
        packet64 = SenderSession(key64).encrypt(payload_of(24))
        self.assertNotEqual(packet128, packet64)
        cases = [
            ("128-key_receives_64-packet", key128, packet64),
            ("64-key_receives_128-packet", key64, packet128),
        ]
        for label, key, packet in cases:
            with self.subTest(case=label):
                receiver = ReceiverSession(key)
                with self.assertRaises(TagProfileMismatchError):
                    receiver.decrypt(packet)
                self.assertIsNone(receiver.last_accepted_counter)
                self.assertEqual(receiver.export_state()["last_accepted_counter"], None)

    def test_selector_flip_is_rejected_before_authentication(self) -> None:
        for profile, replacement in (
            (TagProfile.BITS_128, 0x11),
            (TagProfile.BITS_64, 0x10),
        ):
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                packet = SenderSession(key).encrypt(payload_of(24))
                altered = bytearray(packet)
                altered[0] = replacement
                receiver = ReceiverSession(key)
                with self.assertRaises(TagProfileMismatchError):
                    receiver.decrypt(bytes(altered))
                self.assertIsNone(receiver.last_accepted_counter)
                self.assertEqual(receiver.decrypt(packet), payload_of(24))

    def test_noise_or_padding_cannot_convert_profiles(self) -> None:
        key128 = key_for(TagProfile.BITS_128)
        key64 = key_for(TagProfile.BITS_64)
        packet128 = SenderSession(key128).encrypt(payload_of(24))
        packet64 = SenderSession(key64).encrypt(payload_of(24))
        with self.assertRaises(PacketFormatError):
            ReceiverSession(key64).decrypt(packet64 + b"\x00" * 8)
        with self.assertRaises(PacketFormatError):
            ReceiverSession(key128).decrypt(packet128[:6] + packet128[6:-8])


class MalformedPacketTests(unittest.TestCase):
    def assert_rejected(self, receiver: ReceiverSession, packet: bytes, error: type[BaseException]) -> None:
        before = receiver.export_state()
        with self.assertRaises(error):
            receiver.decrypt(packet)
        self.assertEqual(receiver.export_state(), before)

    def test_short_header_only_and_truncated_packets(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                packet = SenderSession(key).encrypt(payload_of(24))
                receiver = ReceiverSession(key)
                for malformed in (b"", packet[:1], packet[:5], packet[:6], packet[:-1]):
                    with self.subTest(length=len(malformed)):
                        self.assert_rejected(receiver, malformed, PacketFormatError)
                with self.assertRaises(ValueError):
                    ReceiverSession(key).decrypt(malformed)

    def test_extra_trailing_bytes_are_rejected(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                packet = SenderSession(key).encrypt(payload_of(24))
                receiver = ReceiverSession(key)
                for extra in (b"\x00", b"\x00" * 7, b"A"):
                    with self.subTest(extra=len(extra)):
                        self.assert_rejected(receiver, packet + extra, PacketFormatError)

    def test_unsupported_packet_versions_are_rejected(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                packet = SenderSession(key).encrypt(payload_of(24))
                receiver = ReceiverSession(key)
                valid = packet[0]
                for version_nibble in (0x0, 0x2, 0x7, 0xF):
                    with self.subTest(version=version_nibble):
                        altered = bytearray(packet)
                        altered[0] = (version_nibble << 4) | (valid & 0x0F)
                        self.assert_rejected(receiver, bytes(altered), PacketFormatError)

    def test_reserved_version_flags_bits_are_rejected(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                packet = SenderSession(key).encrypt(payload_of(24))
                receiver = ReceiverSession(key)
                for mask in (0x02, 0x04, 0x06, 0x08, 0x0E):
                    with self.subTest(mask=hex(mask)):
                        altered = bytearray(packet)
                        altered[0] |= mask
                        self.assert_rejected(receiver, bytes(altered), PacketFormatError)

    def test_invalid_payload_len_headers_are_rejected(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                packet = SenderSession(key).encrypt(payload_of(24))
                receiver = ReceiverSession(key)
                for bad_length in (0, 1, 15, 65, 128, 255):
                    with self.subTest(payload_len=bad_length):
                        altered = bytearray(packet)
                        altered[1] = bad_length
                        self.assert_rejected(receiver, bytes(altered), PacketFormatError)

    def test_packet_where_length_and_payload_disagree_is_rejected(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                packet = SenderSession(key).encrypt(payload_of(24))
                receiver = ReceiverSession(key)
                for new_length in (16, 23, 25, 32, 64):
                    with self.subTest(payload_len=new_length):
                        altered = bytearray(packet)
                        altered[1] = new_length
                        self.assert_rejected(receiver, bytes(altered), PacketFormatError)


class TamperAndAuthenticationTests(unittest.TestCase):
    def test_ciphertext_bit_flips_fail_without_state_change(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                plaintext = payload_of(64, seed=17)
                packet = SenderSession(key).encrypt(plaintext)
                for position in (0, 1, 7, 8, 15, 16, 31, 47, 63):
                    with self.subTest(position=position):
                        altered = bytearray(packet)
                        altered[HEADER_BYTES + position] ^= 0x01
                        receiver = ReceiverSession(key)
                        with self.assertRaises(AuthenticationError):
                            receiver.decrypt(bytes(altered))
                        self.assertIsNone(receiver.last_accepted_counter)
                        self.assertEqual(receiver.decrypt(packet), plaintext)

    def test_every_tag_byte_is_authenticated(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                key = key_for(profile)
                plaintext = payload_of(24)
                packet = SenderSession(key).encrypt(plaintext)
                tag_start = len(packet) - key.tag_bytes
                for offset in range(key.tag_bytes):
                    for mask in (0x01, 0x80):
                        with self.subTest(offset=offset, mask=mask):
                            altered = bytearray(packet)
                            altered[tag_start + offset] ^= mask
                            receiver = ReceiverSession(key)
                            with self.assertRaises(AuthenticationError):
                                receiver.decrypt(bytes(altered))
                            self.assertIsNone(receiver.last_accepted_counter)

    def test_every_single_bit_in_64_bit_tag_is_rejected(self) -> None:
        key = key_for(TagProfile.BITS_64)
        plaintext = payload_of(24)
        packet = SenderSession(key).encrypt(plaintext)
        for bit in range(64):
            altered = bytearray(packet)
            altered[-8 + bit // 8] ^= 1 << (bit % 8)
            with self.subTest(bit=bit), self.assertRaises(AuthenticationError):
                ReceiverSession(key).decrypt(bytes(altered))

    def test_wrong_master_key_or_epoch_is_rejected(self) -> None:
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                packet = SenderSession(key_for(profile)).encrypt(payload_of(24))
                wrong_master = key_for(profile, master=bytes([1]) + MASTER_KEY[1:])
                wrong_epoch = key_for(profile, epoch=EPOCH + 1)
                for receiver in (ReceiverSession(wrong_master), ReceiverSession(wrong_epoch)):
                    with self.assertRaises(AuthenticationError):
                        receiver.decrypt(packet)
                    self.assertIsNone(receiver.last_accepted_counter)
                    self.assertEqual(
                        receiver.export_state()["last_accepted_counter"], None
                    )

    def test_failed_authentication_does_not_advance_or_block_receiver(self) -> None:
        key = key_for(TagProfile.BITS_128)
        sender = SenderSession(key)
        receiver = ReceiverSession(key)
        packets = [sender.encrypt(payload_of(24 + index, seed=index)) for index in range(3)]
        self.assertEqual(receiver.decrypt(packets[0]), payload_of(24, seed=0))
        state_after_zero = receiver.export_state()
        forged_next = bytearray(packets[1])
        forged_next[2:6] = (100).to_bytes(4, "little")
        tampered_next = bytearray(packets[1])
        tampered_next[HEADER_BYTES] ^= 0x01
        for forged in (bytes(forged_next), bytes(tampered_next)):
            with self.assertRaises(AuthenticationError):
                receiver.decrypt(forged)
            self.assertEqual(receiver.export_state(), state_after_zero)
        self.assertEqual(receiver.decrypt(packets[1]), payload_of(25, seed=1))
        self.assertEqual(receiver.last_accepted_counter, 1)
        self.assertEqual(receiver.decrypt(packets[2]), payload_of(26, seed=2))

    def test_wrong_epoch_packet_does_not_prevent_correct_packet(self) -> None:
        key = key_for(TagProfile.BITS_128)
        wrong_epoch_sender = SenderSession(key_for(TagProfile.BITS_128, epoch=EPOCH + 9))
        correct_sender = SenderSession(key)
        receiver = ReceiverSession(key)
        with self.assertRaises(AuthenticationError):
            receiver.decrypt(wrong_epoch_sender.encrypt(payload_of(24)))
        self.assertIsNone(receiver.last_accepted_counter)
        self.assertEqual(receiver.decrypt(correct_sender.encrypt(payload_of(24))), payload_of(24))
        self.assertEqual(receiver.last_accepted_counter, 0)


class ReplayPolicyTests(unittest.TestCase):
    def test_receiver_requires_strictly_increasing_accepted_counters(self) -> None:
        key = key_for(TagProfile.BITS_128)
        sender = SenderSession(key)
        receiver = ReceiverSession(key)
        packets = [sender.encrypt(payload_of(24 + index, seed=index)) for index in range(8)]
        for index in (0, 2, 5):
            self.assertEqual(receiver.decrypt(packets[index]), payload_of(24 + index, seed=index))
            self.assertEqual(receiver.last_accepted_counter, index)
        state_after_five = receiver.export_state()
        for stale_index in (1, 3, 4, 5, 0):
            with self.subTest(stale_counter=stale_index):
                with self.assertRaises(ReplayError):
                    receiver.decrypt(packets[stale_index])
                self.assertEqual(receiver.export_state(), state_after_five)
        self.assertEqual(receiver.decrypt(packets[7]), payload_of(31, seed=7))
        self.assertEqual(receiver.last_accepted_counter, 7)
        self.assertEqual(receiver.export_state()["last_accepted_counter"], 7)
        with self.assertRaises(ReplayError):
            receiver.decrypt(packets[7])
        with self.assertRaises(ReplayError):
            receiver.decrypt(packets[6])
        self.assertEqual(receiver.last_accepted_counter, 7)

    def test_first_packet_can_arrive_with_skipped_lower_counters(self) -> None:
        key = key_for(TagProfile.BITS_64)
        sender = SenderSession(key)
        receiver = ReceiverSession(key)
        packets = [sender.encrypt(payload_of(16 + index, seed=index)) for index in range(5)]
        self.assertEqual(receiver.decrypt(packets[3]), payload_of(19, seed=3))
        for lower in (0, 1, 2, 3):
            with self.subTest(lower=lower), self.assertRaises(ReplayError):
                receiver.decrypt(packets[lower])
        self.assertEqual(receiver.decrypt(packets[4]), payload_of(20, seed=4))
        self.assertEqual(receiver.last_accepted_counter, 4)

    def test_replay_rejection_survives_receiver_restore_and_json(self) -> None:
        key = key_for(TagProfile.BITS_128)
        sender = SenderSession(key)
        packets = [sender.encrypt(payload_of(24 + index, seed=index)) for index in range(3)]
        receiver = ReceiverSession(key)
        self.assertEqual(receiver.decrypt(packets[0]), payload_of(24, seed=0))
        self.assertEqual(receiver.decrypt(packets[1]), payload_of(25, seed=1))
        exported = json.loads(json.dumps(receiver.export_state()))
        resumed = ReceiverSession.restore(key, exported)
        self.assertEqual(resumed.last_accepted_counter, 1)
        for replayed in (packets[0], packets[1]):
            with self.assertRaises(ReplayError):
                resumed.decrypt(replayed)
            self.assertEqual(resumed.last_accepted_counter, 1)
        self.assertEqual(resumed.decrypt(packets[2]), payload_of(26, seed=2))
        self.assertEqual(resumed.last_accepted_counter, 2)
        self.assertEqual(receiver.last_accepted_counter, 1)


class SenderStateAndExhaustionTests(unittest.TestCase):
    def test_export_is_json_safe_and_restore_resumes_counter(self) -> None:
        key = key_for(TagProfile.BITS_64)
        original = SenderSession(key)
        initial = original.export_state()
        self.assertEqual(
            set(initial), {"version", "key_id", "epoch", "next_counter"}
        )
        self.assertEqual(initial["version"], 1)
        self.assertEqual(initial["key_id"], key.key_id)
        self.assertEqual(initial["epoch"], EPOCH)
        self.assertEqual(initial["next_counter"], 0)
        original.encrypt(payload_of(16))
        exported = json.loads(json.dumps(original.export_state()))
        self.assertEqual(exported["next_counter"], 1)
        resumed = SenderSession.restore(key, exported)
        self.assertEqual(resumed.next_counter, 1)
        resumed_packet = resumed.encrypt(payload_of(17))
        self.assertEqual(int.from_bytes(resumed_packet[2:6], "little"), 1)
        self.assertEqual(resumed.next_counter, 2)
        recipient = ReceiverSession(key)
        self.assertEqual(recipient.decrypt(resumed_packet), payload_of(17))
        exported["next_counter"] = 999
        self.assertEqual(resumed.next_counter, 2)
        self.assertEqual(original.next_counter, 1)

    def test_restore_rejects_wrong_key_epoch_and_malformed_state(self) -> None:
        key = key_for(TagProfile.BITS_128)
        sender = SenderSession(key)
        sender.encrypt(payload_of(16))
        state = sender.export_state()
        other_key = key_for(TagProfile.BITS_128, master=MASTER_KEY[::-1])
        other_profile = key_for(TagProfile.BITS_64)
        with self.assertRaises(StateError):
            SenderSession.restore(other_key, state)
        with self.assertRaises(StateError):
            SenderSession.restore(other_profile, state)
        for bad in (None, [], "state", 3):
            with self.subTest(bad=bad), self.assertRaises(StateError):
                SenderSession.restore(key, bad)  # type: ignore[arg-type]
        mutations = {
            "missing": {k: v for k, v in state.items() if k != "next_counter"},
            "extra": {**state, "unexpected": 1},
            "version_zero": {**state, "version": 0},
            "version_two": {**state, "version": 2},
            "version_bool": {**state, "version": True},
            "key_id_wrong": {**state, "key_id": "0" * 32},
            "key_id_type": {**state, "key_id": 1},
            "epoch_wrong": {**state, "epoch": EPOCH + 1},
            "epoch_bool": {**state, "epoch": True},
            "counter_negative": {**state, "next_counter": -1},
            "counter_too_large": {**state, "next_counter": (1 << 32) + 1},
            "counter_bool": {**state, "next_counter": True},
            "counter_string": {**state, "next_counter": "1"},
            "counter_float": {**state, "next_counter": 1.0},
            "counter_none": {**state, "next_counter": None},
        }
        for label, bad_state in mutations.items():
            with self.subTest(mutation=label), self.assertRaises(StateError):
                SenderSession.restore(key, bad_state)

    def test_last_counter_is_used_once_then_exhaustion_raises_without_wrapping(self) -> None:
        key = key_for(TagProfile.BITS_128)
        restored = SenderSession.restore(
            key,
            {
                "version": 1,
                "key_id": key.key_id,
                "epoch": EPOCH,
                "next_counter": MAX_COUNTER,
            },
        )
        self.assertEqual(restored.next_counter, MAX_COUNTER)
        self.assertFalse(restored.is_exhausted)
        last_packet = restored.encrypt(payload_of(16))
        self.assertEqual(int.from_bytes(last_packet[2:6], "little"), MAX_COUNTER)
        self.assertEqual(restored.next_counter, 1 << 32)
        self.assertTrue(restored.is_exhausted)
        exhausted_state = restored.export_state()
        with self.assertRaises(CounterExhaustedError):
            restored.encrypt(payload_of(16))
        self.assertEqual(restored.export_state(), exhausted_state)
        self.assertEqual(restored.next_counter, 1 << 32)
        receiver = ReceiverSession(key)
        self.assertEqual(receiver.decrypt(last_packet), payload_of(16))
        self.assertEqual(receiver.last_accepted_counter, MAX_COUNTER)
        self.assertTrue(receiver.is_exhausted)
        with self.assertRaises(ReplayError):
            receiver.decrypt(last_packet)
        resumed_exhausted = SenderSession.restore(
            key, json.loads(json.dumps(exhausted_state))
        )
        self.assertTrue(resumed_exhausted.is_exhausted)
        with self.assertRaises(CounterExhaustedError):
            resumed_exhausted.encrypt(payload_of(16))
        self.assertEqual(resumed_exhausted.next_counter, 1 << 32)
        self.assertEqual(
            SenderSession.restore(
                key,
                {
                    "version": 1,
                    "key_id": key.key_id,
                    "epoch": EPOCH,
                    "next_counter": 1 << 32,
                },
            ).next_counter,
            1 << 32,
        )

    def test_sessions_require_an_aead_key(self) -> None:
        for bad in (None, "key", b"0" * 16, object()):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(TypeError):
                SenderSession(bad)  # type: ignore[arg-type]
            with self.subTest(bad=type(bad).__name__), self.assertRaises(TypeError):
                ReceiverSession(bad)  # type: ignore[arg-type]


class ReceiverStateTests(unittest.TestCase):
    def test_initial_export_restore_and_continuation(self) -> None:
        key = key_for(TagProfile.BITS_128)
        sender = SenderSession(key)
        receiver = ReceiverSession(key)
        initial = json.loads(json.dumps(receiver.export_state()))
        self.assertEqual(
            set(initial),
            {"version", "key_id", "epoch", "last_accepted_counter"},
        )
        self.assertIsNone(initial["last_accepted_counter"])
        fresh_copy = ReceiverSession.restore(key, initial)
        packets = [sender.encrypt(payload_of(24 + index, seed=index)) for index in range(3)]
        self.assertEqual(fresh_copy.decrypt(packets[0]), payload_of(24, seed=0))
        self.assertEqual(fresh_copy.decrypt(packets[1]), payload_of(25, seed=1))
        exported = json.loads(json.dumps(fresh_copy.export_state()))
        self.assertEqual(exported["last_accepted_counter"], 1)
        resumed = ReceiverSession.restore(key, exported)
        self.assertEqual(resumed.last_accepted_counter, 1)
        self.assertEqual(resumed.decrypt(packets[2]), payload_of(26, seed=2))
        self.assertEqual(resumed.export_state()["last_accepted_counter"], 2)
        self.assertEqual(fresh_copy.last_accepted_counter, 1)
        exported["last_accepted_counter"] = 100
        self.assertEqual(resumed.last_accepted_counter, 2)

    def test_restore_rejects_wrong_key_profile_and_malformed_state(self) -> None:
        key = key_for(TagProfile.BITS_128)
        receiver = ReceiverSession(key)
        state = receiver.export_state()
        for wrong_key in (
            key_for(TagProfile.BITS_128, master=MASTER_KEY[::-1]),
            key_for(TagProfile.BITS_128, epoch=EPOCH + 1),
            key_for(TagProfile.BITS_64),
        ):
            with self.subTest(other_key=wrong_key.tag_profile.name), self.assertRaises(StateError):
                ReceiverSession.restore(wrong_key, state)
        for bad in (None, [], "state", 3):
            with self.subTest(bad=bad), self.assertRaises(StateError):
                ReceiverSession.restore(key, bad)  # type: ignore[arg-type]
        mutations = {
            "missing": {k: v for k, v in state.items() if k != "last_accepted_counter"},
            "extra": {**state, "unexpected": 1},
            "version_zero": {**state, "version": 0},
            "version_bool": {**state, "version": True},
            "key_id_wrong": {**state, "key_id": "0" * 32},
            "key_id_type": {**state, "key_id": 1},
            "epoch_wrong": {**state, "epoch": EPOCH + 1},
            "epoch_bool": {**state, "epoch": True},
            "last_negative": {**state, "last_accepted_counter": -1},
            "last_too_large": {**state, "last_accepted_counter": 1 << 32},
            "last_bool": {**state, "last_accepted_counter": True},
            "last_string": {**state, "last_accepted_counter": "1"},
            "last_float": {**state, "last_accepted_counter": 1.0},
        }
        for label, bad_state in mutations.items():
            with self.subTest(mutation=label), self.assertRaises(StateError):
                ReceiverSession.restore(key, bad_state)

    def test_receiver_state_boundaries(self) -> None:
        key = key_for(TagProfile.BITS_128)
        for value in (0, 1, MAX_COUNTER):
            state = {
                "version": 1,
                "key_id": key.key_id,
                "epoch": EPOCH,
                "last_accepted_counter": value,
            }
            with self.subTest(last=value):
                receiver = ReceiverSession.restore(key, state)
                self.assertEqual(receiver.last_accepted_counter, value)
                self.assertEqual(receiver.is_exhausted, value == MAX_COUNTER)


if __name__ == "__main__":
    unittest.main()
