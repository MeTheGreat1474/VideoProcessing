"""Focused checks for the experimental I2 syndrome-coding layer."""

from __future__ import annotations

import random
import unittest

from videoprocessing.syndrome import (
    BLOCK_COUNT,
    D_BITS,
    PAYLOAD_BITS,
    SELECTOR_MODE_HMAC,
    SELECTOR_MODE_SLICE_STRATIFIED,
    SyndromeError,
    bits_from_bytes,
    bytes_from_bits,
    parity_columns,
    select_candidate_indices,
    sites_per_block_for,
    solve_min_weight,
)


class SyndromeTests(unittest.TestCase):
    def test_payload_constants_are_fixed(self) -> None:
        self.assertEqual(D_BITS, 12)
        self.assertEqual(BLOCK_COUNT, 20)
        self.assertEqual(PAYLOAD_BITS, 240)
        self.assertEqual(sites_per_block_for(298), 14)
        self.assertEqual(sites_per_block_for(5222), 256)
        self.assertEqual(sites_per_block_for(210334), 256)

    def test_parity_columns_are_systematic_and_reproducible(self) -> None:
        first = parity_columns(3, 256)
        second = parity_columns(3, 256)
        self.assertEqual(first, second)
        self.assertEqual(first[:12], tuple(1 << row for row in range(12)))
        self.assertTrue(all(0 <= column < (1 << 12) for column in first))
        self.assertNotEqual(parity_columns(3, 256)[12:], parity_columns(4, 256)[12:])

    def test_bits_round_trip(self) -> None:
        for size in (0, 1, 16, 30):
            packet = bytes((index * 37 + 11) & 0xFF for index in range(size))
            self.assertEqual(bytes_from_bits(bits_from_bytes(packet)), packet)

    def test_dp_matches_brute_force_on_small_random_matrices(self) -> None:
        rng = random.Random(20261225)
        reachable = 0
        for _ in range(300):
            d_bits = rng.randrange(1, 6)
            columns = [rng.randrange(1 << d_bits) for _ in range(rng.randrange(0, 10))]
            weights = [rng.randrange(1, 14) for _ in columns]
            target = rng.randrange(1 << d_bits)
            best = None
            for mask in range(1 << len(columns)):
                syndrome = 0
                cost = 0
                for position, (column, weight) in enumerate(zip(columns, weights)):
                    if (mask >> position) & 1:
                        syndrome ^= column
                        cost += weight
                if syndrome == target and (best is None or cost < best):
                    best = cost
            if best is None:
                with self.assertRaises(SyndromeError):
                    solve_min_weight(columns, weights, target, d_bits)
                continue
            chosen, total = solve_min_weight(columns, weights, target, d_bits)
            syndrome = 0
            for position in chosen:
                syndrome ^= columns[position]
            self.assertEqual(syndrome, target)
            self.assertEqual(sum(weights[position] for position in chosen), total)
            self.assertEqual(total, best)
            reachable += 1
        self.assertGreater(reachable, 50)

    def test_dp_rejects_nonpositive_cost(self) -> None:
        with self.assertRaises(SyndromeError):
            solve_min_weight([1], [0], 1, 1)

    def test_slice_stratified_selector_is_balanced_and_deterministic(self) -> None:
        count = 3000
        slice_indices = tuple(index // 500 for index in range(count))
        sites_per_block = 14
        first = select_candidate_indices(
            bytes(range(16)), 0, count, sites_per_block,
            selector_mode=SELECTOR_MODE_SLICE_STRATIFIED,
            slice_indices=slice_indices,
        )
        second = select_candidate_indices(
            bytes(range(16)), 0, count, sites_per_block,
            selector_mode=SELECTOR_MODE_SLICE_STRATIFIED,
            slice_indices=slice_indices,
        )
        self.assertEqual(first, second)
        self.assertEqual(len(first), BLOCK_COUNT * sites_per_block)
        self.assertEqual(len(set(first)), len(first))
        per_slice = {slice_index: 0 for slice_index in range(6)}
        for index in first:
            per_slice[slice_indices[index]] += 1
        self.assertLessEqual(max(per_slice.values()) - min(per_slice.values()), 1)

    def test_slice_stratified_selector_requires_slice_metadata(self) -> None:
        with self.assertRaises(SyndromeError):
            select_candidate_indices(
                bytes(range(16)), 0, 3000, 14,
                selector_mode=SELECTOR_MODE_SLICE_STRATIFIED,
            )
        self.assertEqual(SELECTOR_MODE_HMAC, "hmac-global")

    def test_slice_stratified_selector_honours_short_slices(self) -> None:
        # Regression: FourPeople has many slices shorter than the nominal
        # per-slice quota.  Capped slices must drop out instead of returning
        # too few unique sites.
        slice_indices = (0,) + (1,) * 3 + (2,) * 236
        selected = select_candidate_indices(
            bytes(range(16)), 0, 240, 12,
            selector_mode=SELECTOR_MODE_SLICE_STRATIFIED,
            slice_indices=slice_indices,
        )
        self.assertEqual(len(selected), 240)
        self.assertEqual(len(set(selected)), 240)
        counts = {0: 0, 1: 0, 2: 0}
        for index in selected:
            counts[slice_indices[index]] += 1
        self.assertEqual(counts, {0: 1, 1: 3, 2: 236})


if __name__ == "__main__":
    unittest.main()
