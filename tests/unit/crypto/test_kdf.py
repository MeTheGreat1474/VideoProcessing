"""RFC 5869 HKDF-SHA256 known-answer and negative tests."""

from __future__ import annotations

import unittest

from videoprocessing.crypto.kdf import hkdf_sha256


class HkdfRfc5869Tests(unittest.TestCase):
    def test_case_1_basic_sha256_vector(self) -> None:
        okm = hkdf_sha256(
            bytes.fromhex("0b" * 22),
            length=42,
            salt=bytes.fromhex("000102030405060708090a0b0c"),
            info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        )
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865",
        )
        self.assertEqual(len(okm), 42)

    def test_case_2_long_inputs_and_multi_block_output(self) -> None:
        okm = hkdf_sha256(
            bytes(range(0x00, 0x50)),
            length=82,
            salt=bytes(range(0x60, 0xB0)),
            info=bytes(range(0xB0, 0x100)),
        )
        self.assertEqual(
            okm.hex(),
            "b11e398dc80327a1c8e7f78c596a4934"
            "4f012eda2d4efad8a050cc4c19afa97c"
            "59045a99cac7827271cb41c65e590e09d"
            "a3275600c2f09b8367793a9aca3db71cc"
            "30c58179ec3e87c14c01d5c1f3434f1d87",
        )
        self.assertEqual(len(okm), 82)

    def test_case_3_zero_length_salt_and_info(self) -> None:
        okm = hkdf_sha256(
            bytes.fromhex("0b" * 22),
            length=42,
            salt=b"",
            info=b"",
        )
        self.assertEqual(
            okm.hex(),
            "8da4e775a563c18f715f802a063c5a31"
            "b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8",
        )

    def test_omitted_salt_is_zero_hashlen_salt(self) -> None:
        ikm = bytes.fromhex("0b" * 22)
        self.assertEqual(
            hkdf_sha256(ikm, length=42),
            hkdf_sha256(ikm, length=42, salt=None, info=b""),
        )
        self.assertEqual(
            hkdf_sha256(ikm, length=42, salt=None),
            hkdf_sha256(ikm, length=42, salt=b"\x00" * 32),
        )

    def test_context_and_output_length_boundaries(self) -> None:
        ikm = b"\x0b" * 22
        salt = b"SCSS-264/v1/hkdf-salt"
        basic = hkdf_sha256(ikm, length=16, salt=salt, info=b"label-A")
        self.assertEqual(len(basic), 16)
        self.assertEqual(
            hkdf_sha256(ikm, length=42, salt=salt, info=b"label-A")[:16], basic
        )
        self.assertNotEqual(
            basic, hkdf_sha256(ikm, length=16, salt=salt, info=b"label-B")
        )
        self.assertNotEqual(
            basic, hkdf_sha256(ikm, length=16, salt=b"other", info=b"label-A")
        )
        self.assertNotEqual(
            basic, hkdf_sha256(b"\x0c" * 22, length=16, salt=salt, info=b"label-A")
        )
        self.assertEqual(len(hkdf_sha256(ikm, length=255 * 32)), 255 * 32)

    def test_invalid_parameters_are_rejected(self) -> None:
        for bad_length in (0, -1, 255 * 32 + 1):
            with self.subTest(length=bad_length), self.assertRaises(ValueError):
                hkdf_sha256(b"ikm", length=bad_length)
        for bad_length in (True, "16", 16.0):
            with self.subTest(length=bad_length), self.assertRaises(TypeError):
                hkdf_sha256(b"ikm", length=bad_length)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            hkdf_sha256("not-bytes", length=16)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            hkdf_sha256(b"ikm", length=16, salt="not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            hkdf_sha256(b"ikm", length=16, info="not-bytes")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
