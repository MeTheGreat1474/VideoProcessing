"""Official known-answer and primitive-negative tests for Ascon-AEAD128."""

from __future__ import annotations

import unittest

from videoprocessing.crypto.ascon_aead128 import (
    AuthenticationError,
    decrypt,
    encrypt,
)

from .support import EXPECTED_KAT_COUNT, KAT_SHA256, KAT_PATH, load_kat


class AsconOfficialKatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = load_kat()

    def test_official_kat_provenance_and_count(self) -> None:
        self.assertEqual(len(self.vectors), EXPECTED_KAT_COUNT)
        self.assertEqual(len(self.vectors), 1089)
        self.assertEqual(len(KAT_SHA256), 64)
        self.assertTrue(KAT_PATH.is_file())
        self.assertEqual(self.vectors[0]["count"], 1)
        self.assertEqual(self.vectors[-1]["count"], 1089)

    def test_all_1089_official_vectors_encrypt(self) -> None:
        failures: list[str] = []
        for vector in self.vectors:
            ciphertext, tag = encrypt(
                vector["key"], vector["nonce"], vector["pt"], vector["ad"]
            )
            if ciphertext + tag != vector["ct"]:
                failures.append(f"Count={vector['count']}")
        self.assertEqual(failures, [], f"encryption mismatches: {failures[:10]}")

    def test_all_1089_official_vectors_decrypt(self) -> None:
        failures: list[str] = []
        for vector in self.vectors:
            expected_tag = vector["ct"][-16:]
            ciphertext = vector["ct"][:-16]
            try:
                plaintext = decrypt(
                    vector["key"],
                    vector["nonce"],
                    ciphertext,
                    expected_tag,
                    vector["ad"],
                )
            except Exception as error:  # record every vector, then fail once
                failures.append(f"Count={vector['count']} raised {error!r}")
                continue
            if plaintext != vector["pt"]:
                failures.append(f"Count={vector['count']} plaintext mismatch")
        self.assertEqual(failures, [], f"decryption failures: {failures[:10]}")

    def test_all_1089_official_vectors_accept_leftmost_64_bit_tag(self) -> None:
        failures: list[str] = []
        for vector in self.vectors:
            ciphertext = vector["ct"][:-16]
            try:
                plaintext = decrypt(
                    vector["key"],
                    vector["nonce"],
                    ciphertext,
                    vector["ct"][-16:-8],
                    vector["ad"],
                    tag_length=8,
                )
            except Exception as error:
                failures.append(f"Count={vector['count']} raised {error!r}")
                continue
            if plaintext != vector["pt"]:
                failures.append(f"Count={vector['count']} plaintext mismatch")
        self.assertEqual(failures, [], f"64-bit tag failures: {failures[:10]}")


class AsconNegativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        vectors = load_kat()
        cls.vector = vectors[17]
        cls.key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
        cls.nonce = bytes.fromhex("101112131415161718191A1B1C1D1E1F")

    def test_every_single_bit_flip_in_full_tag_is_rejected(self) -> None:
        for bit in range(128):
            tag = bytearray(16)
            tag[bit // 8] |= 1 << (bit % 8)
            with self.subTest(bit=bit), self.assertRaises(AuthenticationError):
                decrypt(self.key, self.nonce, b"", bytes(tag))

    def test_modified_ciphertext_is_rejected(self) -> None:
        ciphertext, tag = encrypt(self.key, self.nonce, b"A" * 64, b"header")
        for position in (0, 7, 8, 15, 31, 63):
            tampered = bytearray(ciphertext)
            tampered[position] ^= 0x80
            with self.subTest(position=position), self.assertRaises(AuthenticationError):
                decrypt(self.key, self.nonce, bytes(tampered), tag, b"header")

    def test_modified_associated_data_is_rejected(self) -> None:
        ciphertext, tag = encrypt(self.key, self.nonce, b"payload", b"header")
        for changed in (b"headeR", b"header\x00", b"", b"heade"):
            with self.subTest(changed=changed), self.assertRaises(AuthenticationError):
                decrypt(self.key, self.nonce, ciphertext, tag, changed)

    def test_wrong_key_or_nonce_is_rejected_and_matching_truncation_works(self) -> None:
        ciphertext, tag = encrypt(self.key, self.nonce, b"payload", b"header")
        cases = {
            "wrong_key": (bytes(16), self.nonce, tag),
            "wrong_nonce": (self.key, bytes(16), tag),
        }
        for label, (key, nonce, supplied_tag) in cases.items():
            with self.subTest(case=label), self.assertRaises(AuthenticationError):
                decrypt(key, nonce, ciphertext, supplied_tag, b"header")
        self.assertEqual(
            decrypt(self.key, self.nonce, ciphertext, tag[:8], b"header", tag_length=8),
            b"payload",
        )

    def test_parameter_lengths_and_types_are_validated(self) -> None:
        for bad_key in (b"", bytes(15), bytes(17)):
            with self.subTest(key_length=len(bad_key)), self.assertRaises(ValueError):
                encrypt(bad_key, self.nonce, b"")
        for bad_nonce in (b"", bytes(15), bytes(17)):
            with self.subTest(nonce_length=len(bad_nonce)), self.assertRaises(ValueError):
                encrypt(self.key, bad_nonce, b"")
        with self.assertRaises(TypeError):
            encrypt("not-bytes", self.nonce, b"")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            decrypt(self.key, self.nonce, b"", 0, tag_length=16)  # type: ignore[arg-type]
        for bad_length in (0, -1, 17, True, "8"):
            with self.subTest(tag_length=bad_length), self.assertRaises((TypeError, ValueError)):
                decrypt(self.key, self.nonce, b"", bytes(8), tag_length=bad_length)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            decrypt(self.key, self.nonce, b"", bytes(15), tag_length=16)
        with self.assertRaises(ValueError):
            decrypt(self.key, self.nonce, b"", bytes(16), tag_length=8)

    def test_empty_plaintext_and_empty_ad_round_trip(self) -> None:
        ciphertext, tag = encrypt(self.key, self.nonce, b"")
        self.assertEqual(ciphertext, b"")
        self.assertEqual(len(tag), 16)
        self.assertEqual(decrypt(self.key, self.nonce, ciphertext, tag), b"")
        self.assertEqual(self.vector["count"], 18)


if __name__ == "__main__":
    unittest.main()
