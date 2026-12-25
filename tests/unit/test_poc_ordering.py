"""Regression tests for POC type 0 display ordering beyond one LSB cycle."""

import unittest
from types import SimpleNamespace

from videoprocessing.cavlc import CavlcParser, UnsupportedFeature


def record(index: int, poc_lsb: int, ref_idc: int, *, idr: bool = False):
    return SimpleNamespace(
        index=index, poc_lsb=poc_lsb, nal_ref_idc=ref_idc, is_idr=idr,
        slice_type_name="I" if idr else ("P" if ref_idc else "B"),
    )


class PocOrderingTests(unittest.TestCase):
    def test_type0_unwraps_lsb_and_orders_display_frames(self) -> None:
        sps = SimpleNamespace(
            pic_order_cnt_type=0, log2_max_pic_order_cnt_lsb=6,
        )
        # Decode order for a stream whose POC crosses 63. The reference
        # pictures are P slices with POC 0, 24, 48, 72, 96; B slices (ref 0)
        # sit between them. Raw LSBs alone would interleave the two cycles.
        group = [
            record(0, 0, 3, idr=True),
            record(1, 24, 2),
            record(2, 8, 0),
            record(3, 16, 0),
            record(4, 48, 2),
            record(5, 32, 0),
            record(6, 40, 0),
            record(7, 8, 2),
            record(8, 56, 0),
            record(9, 0, 0),
            record(10, 32, 2),
        ]
        ordered = CavlcParser._order_display_group(group, sps)
        self.assertEqual([r.index for r in ordered], [0, 2, 3, 1, 5, 6, 4, 8, 9, 7, 10])

    def test_type2_keeps_decode_order(self) -> None:
        sps = SimpleNamespace(
            pic_order_cnt_type=2, log2_max_pic_order_cnt_lsb=4,
        )
        group = [record(0, 15, 3, idr=True), record(1, 0, 2), record(2, 1, 0)]
        self.assertEqual(
            [r.index for r in CavlcParser._order_display_group(group, sps)],
            [0, 1, 2],
        )

    def test_duplicate_full_poc_is_rejected(self) -> None:
        sps = SimpleNamespace(
            pic_order_cnt_type=0, log2_max_pic_order_cnt_lsb=6,
        )
        group = [record(0, 0, 3, idr=True), record(1, 0, 0)]
        with self.assertRaises(UnsupportedFeature):
            CavlcParser._order_display_group(group, sps)


if __name__ == "__main__":
    unittest.main()
