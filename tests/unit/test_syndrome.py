"""Focused checks for the experimental I2 syndrome-coding layer."""

from __future__ import annotations

import random
import unittest

from videoprocessing.syndrome import (
    BLOCK_COUNT,
    D_BITS,
    PAYLOAD_BITS,
    SyndromeError,
    bits_from_bytes,
    bytes_from_bits,
    parity_columns,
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


if __name__ == "__main__":
    unittest.main()
