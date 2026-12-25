"""Annex B parsing and a strict CAVLC carrier map for progressive 4:2:0 H.264.

This is the G1 parser. It consumes the whole slice syntax so that trailing
sign bits of residual coefficients can be located reliably. It deliberately
fails with a descriptive error on unsupported coding tools instead of
silently skipping them. A successful parse is a complete slice parse, and
the slice must end exactly at its rbsp_trailing_bits stop bit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Iterable

from . import cavlc_tables as T


class CavlcError(ValueError):
    """Invalid or unsupported H.264/CAVLC input."""


class UnsupportedFeature(CavlcError):
    """Valid H.264 using a tool this G1 parser does not implement."""


def _escape_rbsp(rbsp: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in rbsp:
        if zeros == 2 and b <= 3:
            out.append(3)
            zeros = 0
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def _unescape_ebsp(ebsp: bytes, file_offset: int) -> tuple[bytes, tuple[int, ...]]:
    out = bytearray()
    offsets: list[int] = []
    zeros = 0
    for i, b in enumerate(ebsp):
        if zeros == 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        offsets.append(file_offset + i)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out), tuple(offsets)


_START_CODE = re.compile(rb"\x00\x00\x01")


@dataclass(frozen=True)
class NalUnit:
    index: int
    start_code_offset: int
    header_offset: int
    end_offset: int
    header: int
    payload_ebsp: bytes
    payload_rbsp: bytes
    rbsp_offsets: tuple[int, ...]

    @property
    def nal_ref_idc(self) -> int:
        return (self.header >> 5) & 3

    @property
    def nal_type(self) -> int:
        return self.header & 0x1F

    def with_flipped_rbsp_bits(self, bit_positions: Iterable[int]) -> bytes:
        buf = bytearray(self.payload_rbsp)
        for pos in bit_positions:
            if pos < 0 or pos >= len(buf) * 8:
                raise CavlcError(f"RBSP bit {pos} out of range")
            buf[pos >> 3] ^= 0x80 >> (pos & 7)
        return _escape_rbsp(bytes(buf))


def split_annexb(data: bytes) -> list[NalUnit]:
    """Split an Annex B byte stream and validate EBSP round-trip per NAL."""
    matches = list(_START_CODE.finditer(data))
    if not matches:
        raise CavlcError("no Annex B start code (00 00 01) found")
    nals: list[NalUnit] = []
    for i, m in enumerate(matches):
        prefix = m.start()
        if prefix > 0 and data[prefix - 1] == 0:
            prefix -= 1
        header = m.end()
        next_prefix = None
        if i + 1 < len(matches):
            nxt = matches[i + 1].start()
            next_prefix = nxt - 1 if nxt > 0 and data[nxt - 1] == 0 else nxt
        end = len(data) if next_prefix is None else next_prefix
        if header >= end:
            raise CavlcError(f"empty NAL at byte {prefix}")
        header_byte = data[header]
        ebsp = data[header + 1 : end]
        # trailing_zero_8bits are outside the EBSP; x264 NAL payloads end
        # with a nonzero rbsp stop byte in normal streams.
        trimmed = ebsp.rstrip(b"\x00")
        if _escape_rbsp(_unescape_ebsp(trimmed, header + 1)[0]) != trimmed:
            # Try the untrimmed bytes before declaring the stream unsupported.
            if _escape_rbsp(_unescape_ebsp(ebsp, header + 1)[0]) != ebsp:
                raise UnsupportedFeature(
                    f"NAL {i} type {header_byte & 31} EBSP does not round-trip"
                )
            trimmed = ebsp
        rbsp, offsets = _unescape_ebsp(trimmed, header + 1)
        real_end = header + 1 + len(trimmed)
        nals.append(
            NalUnit(i, prefix, header, real_end, header_byte, trimmed, rbsp, offsets)
        )
    return nals


class BitReader:
    def __init__(self, data: bytes):
        self.data = data
        self.bit_length = len(data) * 8
        self.pos = 0
        self.last_one_bit = self._find_last_one()

    def _find_last_one(self) -> int:
        for i in range(len(self.data) - 1, -1, -1):
            b = self.data[i]
            if b:
                # The last 1 in RBSP order is the least-significant set bit
                # of the final non-zero byte (e.g. 0xa0 = 1010_0000 ends at
                # bit 2, not at its first set bit).
                lsb = (b & -b).bit_length() - 1
                return i * 8 + (7 - lsb)
        return -1

    def read_bit(self) -> int:
        if self.pos >= self.bit_length:
            raise CavlcError("read past end of RBSP")
        b = (self.data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return b

    def read_bits(self, n: int) -> int:
        if n < 0:
            raise CavlcError("negative bit count")
        if self.pos + n > self.bit_length:
            raise CavlcError("read past end of RBSP")
        v = 0
        for _ in range(n):
            v = (v << 1) | self.read_bit()
        return v

    def skip_bits(self, n: int) -> None:
        if n < 0 or self.pos + n > self.bit_length:
            raise CavlcError("read past end of RBSP")
        self.pos += n

    def peek_bits(self, n: int) -> int:
        v = 0
        pos = self.pos
        for _ in range(n):
            if pos < self.bit_length:
                v = (v << 1) | (
                    (self.data[pos >> 3] >> (7 - (pos & 7))) & 1
                )
            else:
                v <<= 1
            pos += 1
        return v

    def ue(self) -> int:
        zeros = 0
        while self.read_bit() == 0:
            zeros += 1
            if zeros > 31:
                raise CavlcError("Exp-Golomb code too long")
        if zeros == 0:
            return 0
        return (1 << zeros) - 1 + self.read_bits(zeros)

    def se(self) -> int:
        k = self.ue()
        if k == 0:
            return 0
        return (k + 1) >> 1 if k & 1 else -(k >> 1)

    def more_rbsp_data(self) -> bool:
        return self.pos < self.last_one_bit

    def finish_rbsp_trailing_bits(self) -> None:
        stop = self.last_one_bit
        if self.pos != stop:
            raise CavlcError(
                f"slice syntax ended at bit {self.pos}, stop bit at {stop} "
                f"(remaining={self.bit_length - self.pos})"
            )
        # The stop bit itself is 1 and every following bit must be 0.
        if self.pos >= self.bit_length:
            raise CavlcError("missing rbsp_stop_one_bit")
        # last_one_bit already proves the zeros after it; consume it for clarity.
        if self.read_bit() != 1:
            raise CavlcError("invalid rbsp_stop_one_bit")

    def read_level_prefix(self) -> int:
        zeros = 0
        while self.read_bit() == 0:
            zeros += 1
            if zeros > 25:
                raise CavlcError("invalid level_prefix (>25 zeros)")
        return zeros


def _vlcs(lens: list[int], bits: list[int]) -> dict[int, dict[int, int]]:
    out: dict[int, dict[int, int]] = {}
    for idx, length in enumerate(lens):
        if length:
            code = bits[idx]
            if code in out.setdefault(length, {}):
                raise AssertionError("duplicate VLC code in table")
            out[length][code] = idx
    return out


_COEFF_TOKEN = [_vlcs(T.COEFF_TOKEN_LEN[i], T.COEFF_TOKEN_BITS[i]) for i in range(4)]
_CHROMA_DC_COEFF_TOKEN = _vlcs(T.CHROMA_DC_COEFF_TOKEN_LEN, T.CHROMA_DC_COEFF_TOKEN_BITS)
_TOTAL_ZEROS = [
    _vlcs(T.TOTAL_ZEROS_LEN[i], T.TOTAL_ZEROS_BITS[i]) for i in range(15)
]
_CHROMA_DC_TOTAL_ZEROS = [
    _vlcs(T.CHROMA_DC_TOTAL_ZEROS_LEN[i], T.CHROMA_DC_TOTAL_ZEROS_BITS[i])
    for i in range(3)
]
_RUN = [_vlcs(T.RUN_LEN[i], T.RUN_BITS[i]) for i in range(7)]


def _read_vlc(reader: BitReader, table: dict[int, dict[int, int]]) -> int:
    code = 0
    for length in range(1, 17):
        code = (code << 1) | reader.read_bit()
        if length in table and code in table[length]:
            return table[length][code]
    raise CavlcError("no matching VLC code")


_LEVEL_TAB_BITS = 8


def _make_level_tab() -> list[list[tuple[int, int]]]:
    # Port of FFmpeg init_cavlc_level_tab(): direct entries already hold the
    # signed, mapped level. Extended entries (>=100) carry the prefix.
    tab: list[list[tuple[int, int]]] = []
    for suffix_length in range(7):
        row: list[tuple[int, int]] = []
        for i in range(1 << _LEVEL_TAB_BITS):
            x = 2 * i
            log_x = x.bit_length() - 1 if x else 0
            prefix = _LEVEL_TAB_BITS - log_x
            if prefix + 1 + suffix_length <= _LEVEL_TAB_BITS:
                log_i = i.bit_length() - 1
                raw = (
                    (prefix << suffix_length)
                    + (i >> (log_i - suffix_length))
                    - (1 << suffix_length)
                )
                mask = -(raw & 1)
                level_code = (((2 + raw) >> 1) ^ mask) - mask
                row.append((level_code, prefix + 1 + suffix_length))
            elif prefix + 1 <= _LEVEL_TAB_BITS:
                row.append((prefix + 100, prefix + 1))
            else:
                row.append((_LEVEL_TAB_BITS + 100, _LEVEL_TAB_BITS))
        tab.append(row)
    return tab


_LEVEL_TAB = _make_level_tab()
_SUFFIX_LIMIT = [0, 3, 6, 12, 24, 48, 0x7FFFFFFF]


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


@dataclass
class Site:
    nal_index: int
    rbsp_bit: int
    file_offset: int
    mask: int
    slice_index: int
    mb_index: int
    block: str
    category: str

    def as_dict(self) -> dict:
        return {
            "nal_index": self.nal_index,
            "rbsp_bit": self.rbsp_bit,
            "file_offset": self.file_offset,
            "mask": self.mask,
            "slice_index": self.slice_index,
            "mb_index": self.mb_index,
            "block": self.block,
            "category": self.category,
        }


@dataclass
class SPS:
    profile_idc: int
    level_idc: int
    sps_id: int
    chroma_format_idc: int
    log2_max_frame_num: int
    pic_order_cnt_type: int
    log2_max_pic_order_cnt_lsb: int
    max_num_ref_frames: int
    width_mbs: int
    height_mbs: int
    frame_mbs_only: bool
    direct_8x8_inference: bool
    width: int
    height: int


@dataclass
class PPS:
    pps_id: int
    sps_id: int
    entropy_coding_mode: int
    bottom_field_pic_order_in_frame_present: int
    num_slice_groups_minus1: int
    num_ref_idx_l0_default_active_minus1: int
    num_ref_idx_l1_default_active_minus1: int
    weighted_pred_flag: int
    weighted_bipred_idc: int
    deblocking_filter_control_present: int
    transform_8x8_mode: int


@dataclass
class SliceRecord:
    index: int
    nal_index: int
    slice_type: int
    slice_type_raw: int
    slice_type_name: str
    nal_ref_idc: int
    nal_type: int
    pps_id: int
    frame_num: int
    poc_lsb: int
    is_idr: bool
    mb_count: int
    sites: int = 0
    display_index: int | None = None

    @property
    def is_nonref_b(self) -> bool:
        return self.slice_type == 1 and self.nal_ref_idc == 0


_INTRA_CBP_NONE = [0] * 4
_INTRA16_CBP = (
    [0] * 4 + [16] * 4 + [32] * 4 + [15] * 4 + [31] * 4 + [47] * 4
)
_INTER_CBP_MAP = [
    0, 16, 1, 2, 4, 8, 32, 3, 5, 10, 12, 15, 47, 7, 11, 13,
    14, 6, 9, 31, 35, 37, 42, 44, 33, 34, 36, 40, 39, 43, 45, 46,
    17, 18, 20, 24, 19, 21, 26, 28, 23, 27, 29, 30, 22, 25, 38, 41,
]
_INTRA4X4_CBP_MAP = [
    47, 31, 15, 0, 23, 27, 29, 30, 7, 11, 13, 14, 39, 43, 45, 46,
    16, 3, 5, 10, 12, 19, 21, 26, 28, 35, 37, 42, 44, 1, 2, 4,
    8, 17, 18, 20, 24, 6, 9, 22, 25, 32, 33, 34, 36, 40, 38, 41,
]

# CAVLC decodes luma residual blocks in four 2x2 groups (top-left,
# top-right, bottom-left, bottom-right 8x8). Map each decode index to its
# position on the 4x4 grid of 4x4 blocks, matching FFmpeg's scan8 layout.
_LUMA_BLOCK_XY = (
    (0, 0), (1, 0), (0, 1), (1, 1),
    (2, 0), (3, 0), (2, 1), (3, 1),
    (0, 2), (1, 2), (0, 3), (1, 3),
    (2, 2), (3, 2), (2, 3), (3, 3),
)
_LUMA_BLOCK_INDEX = {
    position: index for index, position in enumerate(_LUMA_BLOCK_XY)
}

# Partition list usages: (uses L0, uses L1) for each partition.
_B_16X16 = {1: [(True, False)], 2: [(False, True)], 3: [(True, True)]}
_B_TWO = {
    4: [(True, False), (True, False)],
    5: [(True, False), (True, False)],
    6: [(False, True), (False, True)],
    7: [(False, True), (False, True)],
    8: [(True, False), (False, True)],
    9: [(True, False), (False, True)],
    10: [(False, True), (True, False)],
    11: [(False, True), (True, False)],
    12: [(True, False), (True, True)],
    13: [(True, False), (True, True)],
    14: [(False, True), (True, True)],
    15: [(False, True), (True, True)],
    16: [(True, True), (True, False)],
    17: [(True, True), (True, False)],
    18: [(True, True), (False, True)],
    19: [(True, True), (False, True)],
    20: [(True, True), (True, True)],
    21: [(True, True), (True, True)],
}
_B_SUB = {
    0: [],
    1: [(True, False)],
    2: [(False, True)],
    3: [(True, True)],
    4: [(True, False), (True, False)],
    5: [(True, False), (True, False)],
    6: [(False, True), (False, True)],
    7: [(False, True), (False, True)],
    8: [(True, True), (True, True)],
    9: [(True, True), (True, True)],
    10: [(True, False)] * 4,
    11: [(False, True)] * 4,
    12: [(True, True)] * 4,
}
_P_SUB = {0: 1, 1: 2, 2: 2, 3: 4}


class CavlcParser:
    """Parse one Annex B H.264 stream and collect candidate sign sites.

    By default this preserves the frozen carrier scope: EBSP-safe trailing
    signs from luma blocks in non-reference B slices.  The opt-in
    ``collect_all_trailing_signs`` mode is only for the separate read-only
    expanded-site feasibility assessment.  It also records trailing signs in
    chroma blocks and in other slice types; it does not change the default
    used by embedding, recovery, or the registered experiments.
    """

    def __init__(
        self, data: bytes, *, collect_all_trailing_signs: bool = False
    ):
        self.data = data
        self.collect_all_trailing_signs = collect_all_trailing_signs
        self.nals = split_annexb(data)
        self.sps_by_id: dict[int, SPS] = {}
        self.pps_by_id: dict[int, PPS] = {}
        self.slices: list[SliceRecord] = []
        self.sites: list[Site] = []
        self._active_sites: list[Site] | None = None
        self._reader: BitReader | None = None
        self._nal: NalUnit | None = None
        self._slice_index = -1

    @classmethod
    def parse(
        cls, data: bytes, *, collect_all_trailing_signs: bool = False
    ) -> "CavlcParser":
        p = cls(data, collect_all_trailing_signs=collect_all_trailing_signs)
        p._run()
        return p

    def _run(self) -> None:
        for nal in self.nals:
            t = nal.nal_type
            if t == 7:
                self._parse_sps(nal)
            elif t == 8:
                self._parse_pps(nal)
            elif t in (1, 5):
                self._parse_slice(nal)
            elif t in (20, 21):
                raise UnsupportedFeature(f"NAL type {t} (MVC/SVC extension) unsupported")
        if not self.slices:
            raise CavlcError("stream contains no slice NAL units")
        self._assign_display_order()

    # ---------- parameter sets ----------
    def _parse_sps(self, nal: NalUnit) -> None:
        r = BitReader(nal.payload_rbsp)
        profile_idc = r.read_bits(8)
        r.skip_bits(8)  # constraint_set flags + reserved_zero_2bits
        level_idc = r.read_bits(8)
        sps_id = r.ue()
        chroma_format_idc = 1
        if profile_idc in (
            100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135,
        ):
            chroma_format_idc = r.ue()
            if chroma_format_idc == 3:
                separate_colour_plane_flag = r.read_bit()
                if separate_colour_plane_flag:
                    raise UnsupportedFeature("separate colour planes unsupported")
            bit_depth_luma_minus8 = r.ue()
            bit_depth_chroma_minus8 = r.ue()
            if bit_depth_luma_minus8 or bit_depth_chroma_minus8:
                raise UnsupportedFeature(">8-bit H.264 unsupported")
            r.read_bit()  # qpprime_y_zero_transform_bypass_flag
            if r.read_bit():  # seq_scaling_matrix_present_flag
                raise UnsupportedFeature("custom SPS scaling matrices unsupported")
        if chroma_format_idc != 1:
            raise UnsupportedFeature(
                f"chroma_format_idc={chroma_format_idc}; G1 parser supports 4:2:0"
            )
        log2_max_frame_num = r.ue() + 4
        poc_type = r.ue()
        log2_max_poc_lsb = 0
        if poc_type == 0:
            log2_max_poc_lsb = r.ue() + 4
        elif poc_type == 1:
            raise UnsupportedFeature("pic_order_cnt_type=1 unsupported")
        elif poc_type > 2:
            raise CavlcError(f"invalid pic_order_cnt_type {poc_type}")
        max_num_ref_frames = r.ue()
        r.read_bit()  # gaps_in_frame_num_value_allowed_flag
        width_mbs = r.ue() + 1
        height_map_units = r.ue() + 1
        frame_mbs_only = bool(r.read_bit())
        if not frame_mbs_only:
            raise UnsupportedFeature("interlaced/MBAFF H.264 unsupported")
        # mb_adaptive_frame_field_flag is absent when frame_mbs_only_flag=1.
        direct_8x8_inference = bool(r.read_bit())
        crop_left = crop_right = crop_top = crop_bottom = 0
        if r.read_bit():  # frame_cropping_flag
            crop_left = r.ue()
            crop_right = r.ue()
            crop_top = r.ue()
            crop_bottom = r.ue()
        if r.read_bit():  # vui_parameters_present_flag
            pass  # VUI does not affect CAVLC syntax
        width = width_mbs * 16 - 2 * (crop_left + crop_right)
        height = height_map_units * 16 - 2 * (crop_top + crop_bottom)
        self.sps_by_id[sps_id] = SPS(
            profile_idc, level_idc, sps_id, chroma_format_idc,
            log2_max_frame_num, poc_type, log2_max_poc_lsb,
            max_num_ref_frames, width_mbs, height_map_units,
            frame_mbs_only, direct_8x8_inference, width, height,
        )

    def _parse_pps(self, nal: NalUnit) -> None:
        r = BitReader(nal.payload_rbsp)
        pps_id = r.ue()
        sps_id = r.ue()
        entropy = r.read_bit()
        if entropy:
            raise UnsupportedFeature("CABAC entropy coding unsupported (CAVLC only)")
        bottom_field = r.read_bit()
        num_slice_groups = r.ue()
        if num_slice_groups:
            raise UnsupportedFeature("FMO slice groups unsupported")
        l0 = r.ue()
        l1 = r.ue()
        weighted_pred = r.read_bit()
        weighted_bipred = r.read_bits(2)
        r.se()  # pic_init_qp_minus26
        r.se()  # pic_init_qs_minus26
        r.se()  # chroma_qp_index_offset
        deblock = r.read_bit()
        r.read_bit()  # constrained_intra_pred_flag
        r.read_bit()  # redundant_pic_cnt_present_flag
        transform_8x8 = 0
        if r.more_rbsp_data():
            transform_8x8 = r.read_bit()
            if r.read_bit():  # pic_scaling_matrix_present_flag
                raise UnsupportedFeature("custom PPS scaling matrices unsupported")
            r.se()  # second_chroma_qp_index_offset
        self.pps_by_id[pps_id] = PPS(
            pps_id, sps_id, entropy, bottom_field, num_slice_groups,
            l0, l1, weighted_pred, weighted_bipred, deblock, transform_8x8,
        )

    # ---------- slice header + data ----------
    def _parse_slice(self, nal: NalUnit) -> None:
        r = BitReader(nal.payload_rbsp)
        self._reader = r
        self._nal = nal
        first_mb = r.ue()
        if first_mb != 0:
            raise UnsupportedFeature(
                f"multiple slices per picture unsupported (first_mb_in_slice={first_mb})"
            )
        slice_type_raw = r.ue()
        st = slice_type_raw % 5
        if st in (3, 4):
            raise UnsupportedFeature("SP/SI slices unsupported")
        slice_type_name = "PBI??"[st] if st != 1 else "B"
        slice_type_name = ["P", "B", "I", "SP", "SI"][st]
        pps_id = r.ue()
        if pps_id not in self.pps_by_id:
            raise CavlcError(f"slice references unknown PPS {pps_id}")
        pps = self.pps_by_id[pps_id]
        if pps.transform_8x8_mode:
            raise UnsupportedFeature("transform_8x8_mode (High 8x8 DCT) unsupported")
        if pps.sps_id not in self.sps_by_id:
            raise CavlcError(f"PPS {pps_id} references unknown SPS {pps.sps_id}")
        sps = self.sps_by_id[pps.sps_id]
        if slice_type_name == "I" and len(self.slices) > 0 and False:
            pass
        is_idr = nal.nal_type == 5
        frame_num = r.read_bits(sps.log2_max_frame_num)
        if not sps.frame_mbs_only:
            raise UnsupportedFeature("field pictures unsupported")
        if is_idr:
            r.ue()  # idr_pic_id
        poc_lsb = 0
        if sps.pic_order_cnt_type == 0:
            poc_lsb = r.read_bits(sps.log2_max_pic_order_cnt_lsb)
            if pps.bottom_field_pic_order_in_frame_present:
                r.se()  # delta_pic_order_cnt_bottom
        l0_active = pps.num_ref_idx_l0_default_active_minus1 + 1
        l1_active = pps.num_ref_idx_l1_default_active_minus1 + 1
        if st == 1:
            r.read_bit()  # direct_spatial_mv_pred_flag
        if st in (0, 1):
            if r.read_bit():  # num_ref_idx_active_override_flag
                l0_active = r.ue() + 1
                if st == 1:
                    l1_active = r.ue() + 1
            # reference picture list modification
            if r.read_bit():  # ref_pic_list_modification_flag_l0
                while True:
                    op = r.ue()
                    if op == 3:
                        break
                    if op in (0, 1, 2):
                        r.ue()
                    else:
                        raise CavlcError(f"invalid list0 modification op {op}")
            if st == 1:
                if r.read_bit():  # ref_pic_list_modification_flag_l1
                    while True:
                        op = r.ue()
                        if op == 3:
                            break
                        if op in (0, 1, 2):
                            r.ue()
                        else:
                            raise CavlcError(f"invalid list1 modification op {op}")
            # pred_weight_table
            has_weights = (
                (st == 0 and pps.weighted_pred_flag)
                or (st == 1 and pps.weighted_bipred_idc == 1)
            )
            if has_weights:
                r.ue()  # luma_log2_weight_denom
                r.ue()  # chroma_log2_weight_denom
                for list_count in ((l0_active,) if st == 0 else (l0_active, l1_active)):
                    for _ in range(list_count):
                        if r.read_bit():
                            r.se()
                            r.se()
                        if r.read_bit():
                            r.se()
                            r.se()
                            r.se()
                            r.se()
        # dec_ref_pic_marking
        if nal.nal_ref_idc != 0:
            if is_idr:
                r.read_bit()  # no_output_of_prior_pics_flag
                r.read_bit()  # long_term_reference_flag
            else:
                if r.read_bit():  # adaptive_ref_pic_marking_mode_flag
                    while True:
                        mmco = r.ue()
                        if mmco == 0:
                            break
                        if mmco in (1, 3):
                            r.ue()
                        if mmco == 2:
                            r.ue()
                        if mmco in (3, 6):
                            r.ue()
                        if mmco == 4:
                            r.ue()
                        if mmco not in (1, 2, 3, 4, 5, 6):
                            raise CavlcError(f"invalid memory management op {mmco}")
        r.se()  # slice_qp_delta
        if pps.deblocking_filter_control_present:
            disable = r.ue()
            if disable != 1:
                r.se()  # slice_alpha_c0_offset_div2
                r.se()  # slice_beta_offset_div2
        mb_count = sps.width_mbs * sps.height_mbs
        self._slice_index = len(self.slices)
        is_candidate_picture = st == 1 and nal.nal_ref_idc == 0
        self._active_sites = (
            [] if (is_candidate_picture or self.collect_all_trailing_signs) else None
        )
        self._current_ref_counts = {0: l0_active, 1: l1_active}
        before_sites = len(self.sites)
        self._parse_slice_data(
            r, sps, pps, slice_type=st, mb_count=mb_count
        )
        r.finish_rbsp_trailing_bits()
        added = len(self.sites) - before_sites
        if self._active_sites is not None:
            self.sites.extend(self._active_sites)
            added = len(self._active_sites)
        self.slices.append(
            SliceRecord(
                len(self.slices), nal.index, st, slice_type_raw,
                slice_type_name, nal.nal_ref_idc, nal.nal_type, pps_id,
                frame_num, poc_lsb, is_idr, mb_count, added,
            )
        )
        self._active_sites = None

    def _parse_slice_data(
        self, r: BitReader, sps: SPS, pps: PPS, *, slice_type: int, mb_count: int
    ) -> None:
        w = sps.width_mbs
        # Per-MB neighbour totals used for nC prediction.
        luma_dc = [0] * mb_count
        luma_ac = [[0] * 16 for _ in range(mb_count)]
        chroma_ac = [[0] * 8 for _ in range(mb_count)]
        mb_index = 0
        while mb_index < mb_count:
            if slice_type in (0, 1):
                skip_run = r.ue()
                if skip_run > mb_count - mb_index:
                    raise CavlcError(
                        f"mb_skip_run {skip_run} overruns picture at MB {mb_index}"
                    )
                mb_index += skip_run
                if mb_index >= mb_count:
                    break
                if not r.more_rbsp_data():
                    raise CavlcError("skipped run reaches end without final MB")
            self._parse_mb(
                r, sps, pps, slice_type, mb_index, w,
                luma_dc, luma_ac, chroma_ac,
            )
            mb_index += 1
        if mb_index != mb_count:
            raise CavlcError(f"parsed {mb_index} of {mb_count} macroblocks")

    # ---------- macroblock syntax ----------
    def _parse_mb(
        self, r: BitReader, sps: SPS, pps: PPS, slice_type: int,
        mb: int, w: int, luma_dc: list[int],
        luma_ac: list[list[int]], chroma_ac: list[list[int]],
    ) -> None:
        mb_type = r.ue()
        is_intra16 = False
        is_intra4x4 = False
        cbp = 0
        if slice_type == 1:
            if mb_type < 23:
                kind = "B_INTER"
            else:
                mb_type -= 23
                kind = "INTRA"
        elif slice_type == 0:
            if mb_type < 5:
                kind = "P_INTER"
            else:
                mb_type -= 5
                kind = "INTRA"
        else:
            kind = "INTRA"
        if kind == "INTRA":
            if mb_type == 25:
                raise UnsupportedFeature(
                    f"I_PCM macroblock at MB {mb} unsupported"
                )
            if mb_type > 25:
                raise CavlcError(f"invalid intra mb_type {mb_type} at MB {mb}")
            if mb_type == 0:
                is_intra4x4 = True
                # prev_intra4x4_pred_mode_flag + optional rem mode
                for _ in range(16):
                    if not r.read_bit():
                        r.skip_bits(3)
                r.ue()  # intra_chroma_pred_mode
                cbp_code = r.ue()
                if cbp_code > 47:
                    raise CavlcError(f"coded_block_pattern {cbp_code} > 47")
                cbp = _INTRA4X4_CBP_MAP[cbp_code]
            else:
                is_intra16 = True
                cbp = _INTRA16_CBP[mb_type - 1]
                chroma_pred_mode = r.ue()  # intra_chroma_pred_mode
                if chroma_pred_mode > 3:
                    raise CavlcError(
                        f"intra_chroma_pred_mode {chroma_pred_mode} > 3 at MB {mb}"
                    )
        elif kind == "P_INTER":
            if mb_type == 0:
                self._p_inter_partitions(r, pps, parts=1)
            elif mb_type in (1, 2):
                self._p_inter_partitions(r, pps, parts=2)
            elif mb_type in (3, 4):
                self._p_8x8(r, pps, ref0=(mb_type == 4))
            else:
                raise CavlcError(f"invalid P mb_type {mb_type}")
            cbp = self._read_inter_cbp(r)
        else:  # B inter
            if mb_type == 0:
                pass  # direct: no syntax in CAVLC
            elif mb_type in _B_16X16:
                self._b_partitions(r, pps, _B_16X16[mb_type], slice_type=1)
            elif mb_type in _B_TWO:
                self._b_partitions(r, pps, _B_TWO[mb_type], slice_type=1)
            elif mb_type == 22:
                self._b_8x8(r, pps)
            else:
                raise CavlcError(f"invalid B mb_type {mb_type}")
            cbp = self._read_inter_cbp(r)
        # For intra16x16 and any inter, this block handles residual ordering.
        self._parse_residual(
            r, sps, pps, mb, w, luma_dc, luma_ac, chroma_ac,
            is_intra16=is_intra16, cbp=cbp,
        )

    def _read_inter_cbp(self, r: BitReader) -> int:
        code = r.ue()
        if code > 47:
            raise CavlcError(f"coded_block_pattern {code} > 47")
        return _INTER_CBP_MAP[code]

    def _p_inter_partitions(self, r: BitReader, pps: PPS, parts: int) -> None:
        rc = self._current_ref_counts[0]
        for _ in range(parts):
            if rc > 1:
                if rc == 2:
                    r.read_bit()
                else:
                    r.ue()
        for _ in range(parts):
            r.se()
            r.se()

    def _p_8x8(self, r: BitReader, pps: PPS, *, ref0: bool) -> None:
        subtypes = [r.ue() for _ in range(4)]
        for s in subtypes:
            if s not in _P_SUB:
                raise CavlcError(f"invalid P sub_mb_type {s}")
        rc = 1 if ref0 else self._current_ref_counts[0]
        if rc > 1:
            for _ in range(4):
                if rc == 2:
                    r.read_bit()
                else:
                    r.ue()
        for s in subtypes:
            for _ in range(_P_SUB[s]):
                r.se()
                r.se()

    def _b_partitions(
        self, r: BitReader, pps: PPS, parts: list[tuple[bool, bool]], *, slice_type: int
    ) -> None:
        counts = self._current_ref_counts
        for list_id, use_idx in ((0, 0), (1, 1)):
            rc = counts[list_id]
            for part in parts:
                if part[use_idx] and rc > 1:
                    if rc == 2:
                        r.read_bit()
                    else:
                        r.ue()
        for list_id, use_idx in ((0, 0), (1, 1)):
            for part in parts:
                if part[use_idx]:
                    r.se()
                    r.se()

    def _b_8x8(self, r: BitReader, pps: PPS) -> None:
        subtypes = [r.ue() for _ in range(4)]
        for s in subtypes:
            if s not in _B_SUB:
                raise CavlcError(f"invalid B sub_mb_type {s}")
        counts = self._current_ref_counts
        for list_id, use_idx in ((0, 0), (1, 1)):
            rc = counts[list_id]
            if rc <= 1:
                continue
            for s in subtypes:
                uses = any(part[use_idx] for part in _B_SUB[s])
                if uses:
                    if rc == 2:
                        r.read_bit()
                    else:
                        r.ue()
        for list_id, use_idx in ((0, 0), (1, 1)):
            for s in subtypes:
                for part in _B_SUB[s]:
                    if part[use_idx]:
                        r.se()
                        r.se()

    # ---------- residual ----------
    def _parse_residual(
        self, r: BitReader, sps: SPS, pps: PPS, mb: int, w: int,
        luma_dc: list[int], luma_ac: list[list[int]],
        chroma_ac: list[list[int]], *, is_intra16: bool, cbp: int,
    ) -> None:
        # mb_qp_delta is present whenever residual data is coded (always for I16).
        if cbp or is_intra16:
            r.se()  # mb_qp_delta
        left = mb - 1 if mb % w else None
        top = mb - w if mb >= w else None

        def luma_neighbors(b: int) -> tuple[int | None, int | None]:
            x, y = _LUMA_BLOCK_XY[b]
            if x:
                n_l = luma_ac[mb][_LUMA_BLOCK_INDEX[(x - 1, y)]]
            elif left is not None:
                n_l = luma_ac[left][_LUMA_BLOCK_INDEX[(3, y)]]
            else:
                n_l = None
            if y:
                n_t = luma_ac[mb][_LUMA_BLOCK_INDEX[(x, y - 1)]]
            elif top is not None:
                n_t = luma_ac[top][_LUMA_BLOCK_INDEX[(x, 3)]]
            else:
                n_t = None
            return n_l, n_t

        def chroma_neighbors(comp: int, b: int) -> tuple[int | None, int | None]:
            # 4:2:0 chroma has a 2x2 grid of 4x4 blocks per component.
            x, y = b & 1, b >> 1
            base = comp * 4
            if x:
                n_l = chroma_ac[mb][base + b - 1]
            elif left is not None:
                n_l = chroma_ac[left][base + y * 2 + 1]
            else:
                n_l = None
            if y:
                n_t = chroma_ac[mb][base + b - 2]
            elif top is not None:
                n_t = chroma_ac[top][base + 2 + x]
            else:
                n_t = None
            return n_l, n_t

        def nc(n_l: int | None, n_t: int | None) -> int:
            # H.264 7.4.1.2: average only when both neighbours are available.
            if n_l is None:
                return 0 if n_t is None else n_t
            if n_t is None:
                return n_l
            return (n_l + n_t + 1) >> 1

        if is_intra16:
            # FFmpeg's Luma DC path predicts nC at block 0's position; its
            # neighbours are the neighbours' AC block totals, not DC totals.
            n_l, n_t = luma_neighbors(0)
            tc = self._decode_block(
                r, max_coeff=16, nC=nc(n_l, n_t),
                category="luma_dc", mb=mb, block="luma_DC", sites_enabled=True,
            )
            luma_dc[mb] = tc
            for b in range(16):
                if cbp & 15:
                    n_l, n_t = luma_neighbors(b)
                    tc = self._decode_block(
                        r, max_coeff=15, nC=nc(n_l, n_t),
                        category="luma_ac", mb=mb, block=f"luma_AC{b}", sites_enabled=True,
                    )
                    luma_ac[mb][b] = tc
                else:
                    luma_ac[mb][b] = 0
        else:
            luma_dc[mb] = 0
            for i8 in range(4):
                if cbp & (1 << i8):
                    for i4 in range(4):
                        b = i8 * 4 + i4
                        n_l, n_t = luma_neighbors(b)
                        tc = self._decode_block(
                            r, max_coeff=16, nC=nc(n_l, n_t),
                            category="luma_ac", mb=mb, block=f"luma_AC{b}", sites_enabled=True,
                        )
                        luma_ac[mb][b] = tc
                else:
                    for i4 in range(4):
                        luma_ac[mb][i8 * 4 + i4] = 0
        if cbp & 0x30:
            for comp in range(2):
                self._decode_block(
                    r, max_coeff=4, nC=-1, chroma=True,
                    category="chroma_dc", mb=mb, block=f"{'UV'[comp]}_DC",
                    sites_enabled=self.collect_all_trailing_signs,
                )
        if cbp & 0x20:
            comps = (0, 1)
        else:
            comps = ()
        for comp in comps:
            for b in range(4):
                n_l, n_t = chroma_neighbors(comp, b)
                tc = self._decode_block(
                    r, max_coeff=15, nC=nc(n_l, n_t),
                    category="chroma_ac", mb=mb, block=f"{'UV'[comp]}_AC{b}",
                    sites_enabled=self.collect_all_trailing_signs,
                )
                chroma_ac[mb][comp * 4 + b] = tc
        if not (cbp & 0x20):
            for i in range(8):
                chroma_ac[mb][i] = 0

    def _decode_block(
        self, r: BitReader, *, max_coeff: int, nC: int,
        category: str, mb: int, block: str, sites_enabled: bool,
        chroma: bool = False,
    ) -> int:
        if chroma:
            token = _read_vlc(r, _CHROMA_DC_COEFF_TOKEN)
            total = token >> 2
            trailing = token & 3
            if total > 4:
                raise CavlcError("chroma DC total_coeff > 4")
            table_max = 4
        else:
            if not 0 <= nC <= 16:
                raise CavlcError(f"nC {nC} out of range")
            table_idx = 0 if nC <= 1 else 1 if nC <= 3 else 2 if nC <= 7 else 3
            token = _read_vlc(r, _COEFF_TOKEN[table_idx])
            total = token >> 2
            trailing = token & 3
            if total > max_coeff:
                raise CavlcError(
                    f"corrupted block MB {mb} {block}: total_coeff={total} > {max_coeff}"
                )
            table_max = max_coeff
        if total == 0:
            return 0
        # trailing_ones signs are raw bypass bits immediately after coeff_token.
        for _ in range(trailing):
            bitpos = r.pos
            r.read_bit()
            if sites_enabled and self._active_sites is not None:
                byte_idx, in_byte = divmod(bitpos, 8)
                offset = self._nal.rbsp_offsets[byte_idx]  # type: ignore[index]
                self._active_sites.append(
                    Site(
                        self._nal.index, bitpos, offset, 0x80 >> in_byte,  # type: ignore[union-attr]
                        self._slice_index, mb, block, category,
                    )
                )
        if trailing < total:
            suffix_length = 1 if (total > 10 and trailing < 3) else 0
            bitsi = r.peek_bits(_LEVEL_TAB_BITS)
            level_code, nbits = _LEVEL_TAB[suffix_length][bitsi]
            r.skip_bits(nbits)
            if level_code >= 100:
                prefix = level_code - 100
                if prefix == _LEVEL_TAB_BITS:
                    prefix += r.read_level_prefix()
                if prefix < 14:
                    level_code = (
                        (prefix << 1) + r.read_bit() if suffix_length else prefix
                    )
                elif prefix == 14:
                    level_code = (
                        (prefix << 1) + r.read_bit()
                        if suffix_length
                        else prefix + r.read_bits(4)
                    )
                else:
                    level_code = 30
                    if prefix >= 16:
                        level_code += (1 << (prefix - 3)) - 4096
                    level_code += r.read_bits(prefix - 3)
                if trailing < 3:
                    level_code += 2
                mask = -(level_code & 1)
                level = (((2 + level_code) >> 1) ^ mask) - mask
                suffix_length = 2
            else:
                level_code += (
                    ((level_code >> 31) | 1) & -(int(trailing < 3))
                )
                level = level_code
                suffix_length = 1 + (
                    1 if _u32(level_code + 3) > 6 else 0
                )
            for _ in range(trailing + 1, total):
                bitsi = r.peek_bits(_LEVEL_TAB_BITS)
                level_code, nbits = _LEVEL_TAB[suffix_length][bitsi]
                r.skip_bits(nbits)
                if level_code >= 100:
                    prefix = level_code - 100
                    if prefix == _LEVEL_TAB_BITS:
                        prefix += r.read_level_prefix()
                    if prefix < 15:
                        level_code = (prefix << suffix_length) + r.read_bits(suffix_length)
                    else:
                        level_code = 15 << suffix_length
                        if prefix >= 16:
                            level_code += (1 << (prefix - 3)) - 4096
                        level_code += r.read_bits(prefix - 3)
                    mask = -(level_code & 1)
                    level_code = (((2 + level_code) >> 1) ^ mask) - mask
                limit = _SUFFIX_LIMIT[suffix_length]
                if _u32(limit + _u32(level_code)) > _u32(2 * limit):
                    suffix_length = min(suffix_length + 1, 6)
        zeros_left = 0
        if total != table_max:
            if chroma:
                zeros_left = _read_vlc(r, _CHROMA_DC_TOTAL_ZEROS[total - 1])
            else:
                zeros_left = _read_vlc(r, _TOTAL_ZEROS[total - 1])
            if zeros_left > table_max - total:
                raise CavlcError(
                    f"total_zeros {zeros_left} exceeds remaining space in MB {mb} "
                    f"{block} (total_coeff={total}, trailing={trailing}, "
                    f"bit={r.pos})"
                )
        for _ in range(total - 1):
            if zeros_left <= 0:
                break
            row = 6 if zeros_left >= 7 else zeros_left - 1
            run_before = _read_vlc(r, _RUN[row])
            if run_before > zeros_left:
                raise CavlcError(f"run_before {run_before} > zeros_left {zeros_left}")
            zeros_left -= run_before
        return total

    # ---------- ordering ----------
    @staticmethod
    def _order_display_group(group: list[SliceRecord], sps: SPS) -> list[SliceRecord]:
        """Order one IDR period for POC type 0, including LSB wraparound.

        H.264 POC type 0 sends only ``log2_max_pic_order_cnt_lsb`` bits. A
        long IDR period can wrap that counter before the next IDR, so sorting
        the raw LSBs is not enough. Reconstruct the MSB from the previous
        reference picture in decode order (ITU-T H.264 8.2.1.1), then sort by
        the full POC. MMCO5 and field pictures are outside this parser's scope.
        """
        if sps.pic_order_cnt_type != 0:
            return list(group)
        max_lsb = 1 << sps.log2_max_pic_order_cnt_lsb
        prev_msb = 0
        prev_lsb: int | None = None
        keyed: list[tuple[int, int, SliceRecord]] = []
        for rec in group:
            if rec.is_idr or prev_lsb is None:
                msb = 0
            elif rec.poc_lsb < prev_lsb and prev_lsb - rec.poc_lsb >= max_lsb // 2:
                msb = prev_msb + max_lsb
            elif rec.poc_lsb > prev_lsb and rec.poc_lsb - prev_lsb > max_lsb // 2:
                msb = prev_msb - max_lsb
            else:
                msb = prev_msb
            keyed.append((msb + rec.poc_lsb, rec.index, rec))
            if rec.nal_ref_idc != 0:
                prev_msb = msb
                prev_lsb = rec.poc_lsb
        keyed.sort(key=lambda item: (item[0], item[1]))
        values = [item[0] for item in keyed]
        if len(set(values)) != len(values):
            raise UnsupportedFeature(
                "duplicate full POC within one IDR period; cannot map display frames"
            )
        return [item[2] for item in keyed]

    def _assign_display_order(self) -> None:
        group: list[SliceRecord] = []

        def flush() -> None:
            if not group:
                return
            # POC type 0: reconstruct the full POC, including LSB wraparound,
            # within each IDR period. Type 2: output order equals decode order.
            sps_poc_type = self._slice_poc_types.get(group[0].nal_index, 0)
            if sps_poc_type == 0:
                pps = self.pps_by_id[group[0].pps_id]
                ordered = self._order_display_group(group, self.sps_by_id[pps.sps_id])
            else:
                ordered = list(group)
            for s in ordered:
                s.display_index = len(self._displayed)
                self._displayed.append(s)
            group.clear()

        self._slice_poc_types: dict[int, int] = {}
        self._displayed: list[SliceRecord] = []
        for nal in self.nals:
            if nal.nal_type not in (1, 5):
                continue
            rec = self.slices[0]
            # Find the record with this NAL index (slices are in decode order).
            for candidate in self.slices:
                if candidate.nal_index == nal.index:
                    rec = candidate
                    break
            pps = self.pps_by_id[rec.pps_id]
            sps = self.sps_by_id[pps.sps_id]
            self._slice_poc_types[rec.nal_index] = sps.pic_order_cnt_type
            if rec.is_idr and group:
                flush()
            group.append(rec)
        flush()
