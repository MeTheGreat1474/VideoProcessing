"""Focused tests for the G1 CAVLC trailing-sign carrier layer."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from videoprocessing.carrier import (
    CarrierError,
    embed_bits,
    eligible_sites,
    recover_bits,
)
from videoprocessing.cavlc import CavlcParser

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "outputs" / "g1" / "corpus" / "manifest.json"


@unittest.skipUnless(MANIFEST.exists(), "G1 corpus not built")
class CarrierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        cls.entry = manifest["streams"][0]
        cls.cover = (ROOT / cls.entry["path"]).read_bytes()
        cls.parser = CavlcParser.parse(cls.cover)
        cls.eligible = eligible_sites(cls.parser)
        cls.capacity = len(cls.eligible)

    def pattern(self, count: int, seed: int = 0) -> list[int]:
        return [((i * 73 + seed * 41) ^ (i >> 2)) & 1 for i in range(count)]

    def test_eligible_sites_are_guarded_nonref_b_luma_trailing_signs(self) -> None:
        self.assertEqual(self.capacity, self.entry["eligible_sites"])
        self.assertGreaterEqual(self.capacity, 128)
        by_index = {nal.index: nal for nal in self.parser.nals}
        for site in self.eligible:
            self.assertTrue(self.parser.slices[site.slice_index].is_nonref_b)
            self.assertIn(site.category, ("luma_dc", "luma_ac"))
            self.assertLessEqual(site.mask, 0x08)
            byte = by_index[site.nal_index].payload_rbsp[site.rbsp_bit >> 3]
            self.assertNotEqual(byte & 0xF0, 0)

    def test_embed_and_recover_every_carrier(self) -> None:
        bits = self.pattern(self.capacity)
        result = embed_bits(self.cover, bits)
        self.assertEqual(len(result.stego), len(self.cover))
        self.assertEqual(result.eligible_count, self.capacity)
        self.assertEqual(len(result.sites), self.capacity)
        self.assertEqual(recover_bits(result.stego, self.capacity), bits)
        reparsed = CavlcParser.parse(result.stego)
        after = eligible_sites(reparsed)
        before_key = [(s.file_offset, s.rbsp_bit, s.mask, s.category) for s in self.eligible]
        after_key = [(s.file_offset, s.rbsp_bit, s.mask, s.category) for s in after]
        self.assertEqual(before_key, after_key)
        changed = {i for i, (a, b) in enumerate(zip(self.cover, result.stego)) if a != b}
        allowed = {s.file_offset for s in self.eligible}
        self.assertLessEqual(changed, allowed)
        self.assertEqual(changed, {d.site.file_offset for d in result.sites if d.flipped})

    def test_all_zero_and_all_one_payloads_keep_eligibility(self) -> None:
        for bit in (0, 1):
            result = embed_bits(self.cover, [bit] * self.capacity)
            self.assertEqual(len(result.stego), len(self.cover))
            self.assertEqual(len(eligible_sites(CavlcParser.parse(result.stego))), self.capacity)
            self.assertEqual(recover_bits(result.stego, self.capacity), [bit] * self.capacity)

    def test_partial_payload_leaves_remaining_sites_at_cover_signs(self) -> None:
        bits = self.pattern(57, seed=3)
        result = embed_bits(self.cover, bits)
        self.assertEqual(len(result.sites), len(bits))
        self.assertEqual(recover_bits(result.stego, len(bits)), bits)
        changed = {i for i, (a, b) in enumerate(zip(self.cover, result.stego)) if a != b}
        self.assertLessEqual(changed, {s.site.file_offset for s in result.sites})

    def test_empty_payload_returns_identical_bytes(self) -> None:
        result = embed_bits(self.cover, [])
        self.assertEqual(result.stego, self.cover)
        self.assertEqual(result.sites, ())
        self.assertEqual(recover_bits(self.cover, 0), [])

    def test_invalid_requests_raise_carrier_error(self) -> None:
        with self.assertRaises(CarrierError):
            embed_bits(self.cover, [0] * (self.capacity + 1))
        with self.assertRaises(CarrierError):
            embed_bits(self.cover, [0, 2])
        with self.assertRaises(CarrierError):
            recover_bits(self.cover, self.capacity + 1)
        with self.assertRaises(CarrierError):
            recover_bits(self.cover, -1)


if __name__ == "__main__":
    unittest.main()
