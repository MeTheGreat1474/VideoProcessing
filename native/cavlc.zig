//! CAVLC H.264 slice parser (Baseline, 8-bit 4:2:0, one slice per picture)
//! that locates the trailing-ones sign bits eligible for SCSS-264 I2 adaptive
//! embedding. Port of src/videoprocessing/cavlc.py; no Python in this path.

const std = @import("std");
const tables = @import("cavlc_tables.zig");

/// One trailing-ones sign bit eligible for flipping (low nibble of a non-zero
/// RBSP byte whose high nibble is non-zero, so escaping is unaffected).
pub const Site = struct {
    /// Absolute byte offset in the Annex-B input of the EBSP byte carrying it.
    file_offset: u32,
    /// Index of the slice (in parse order) that owns this site.
    slice_index: u32,
    /// 0x80 >> (rbsp_bit & 7); always <= 0x08 here.
    mask: u8,
};

// ---------------------------------------------------------------------------
// VLC lookup tables (built at compile time from cavlc_tables.zig)
// ---------------------------------------------------------------------------

pub fn Vlc(comptime max_len: usize) type {
    return struct {
        pub const max_bits = max_len;
        entries: [1 << max_len]u32,

        pub inline fn decode(self: *const @This(), r: *BitReader) !u16 {
            const raw: usize = r.peekBits(max_len);
            const e = self.entries[raw];
            if (e == 0) return error.InvalidVlc;
            const len: usize = e >> 16;
            if (len == 0 or len > max_len or r.pos + len > r.bit_length) return error.InvalidVlc;
            r.pos += len;
            return @intCast(e & 0xFFFF);
        }
    };
}

fn buildVlc(comptime max_len: usize, comptime lens: []const u8, comptime bits: []const u8) Vlc(max_len) {
    @setEvalBranchQuota(4_000_000);
    var entries = [_]u32{0} ** (1 << max_len);
    for (lens, 0..) |l8, sym| {
        const l: usize = l8;
        if (l == 0) continue;
        const code: usize = bits[sym];
        if (code >= (@as(usize, 1) << @intCast(l))) {
            @compileError("VLC code does not fit its declared length");
        }
        const shift = max_len - l;
        const base = code << shift;
        const n = @as(usize, 1) << shift;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            entries[base + i] = (@as(u32, @intCast(l)) << 16) | @as(u32, @intCast(sym));
        }
    }
    return .{ .entries = entries };
}

const coeff_token_0 = buildVlc(16, &tables.coeff_token_len[0], &tables.coeff_token_bits[0]);
const coeff_token_1 = buildVlc(14, &tables.coeff_token_len[1], &tables.coeff_token_bits[1]);
const coeff_token_2 = buildVlc(10, &tables.coeff_token_len[2], &tables.coeff_token_bits[2]);
const coeff_token_3 = buildVlc(6, &tables.coeff_token_len[3], &tables.coeff_token_bits[3]);
const chroma_dc_coeff_token = buildVlc(8, &tables.chroma_dc_coeff_token_len, &tables.chroma_dc_coeff_token_bits);

const total_zeros_tables: [15]Vlc(9) = blk: {
    var arr: [15]Vlc(9) = undefined;
    for (0..15) |i| {
        arr[i] = buildVlc(9, &tables.total_zeros_len[i], &tables.total_zeros_bits[i]);
    }
    break :blk arr;
};

const chroma_dc_total_zeros_tables: [3]Vlc(3) = blk: {
    var arr: [3]Vlc(3) = undefined;
    for (0..3) |i| {
        arr[i] = buildVlc(3, &tables.chroma_dc_total_zeros_len[i], &tables.chroma_dc_total_zeros_bits[i]);
    }
    break :blk arr;
};

const run_tables: [7]Vlc(11) = blk: {
    var arr: [7]Vlc(11) = undefined;
    for (0..7) |i| {
        arr[i] = buildVlc(11, &tables.run_len[i], &tables.run_bits[i]);
    }
    break :blk arr;
};

const LevelEntry = struct { code: i32, nbits: u8 };

const level_tab: [7][256]LevelEntry = blk: {
    @setEvalBranchQuota(500_000);
    var tab: [7][256]LevelEntry = undefined;
    for (0..7) |suffix_length| {
        const sl: u32 = @intCast(suffix_length);
        for (0..256) |i| {
            const x: u32 = @intCast(2 * i);
            const log_x: u32 = if (x != 0) 31 - @as(u32, @clz(x)) else 0;
            const prefix: u32 = 8 - log_x;
            if (prefix + 1 + sl <= 8) {
                const iu: u32 = @intCast(i);
                const log_i: u32 = 31 - @as(u32, @clz(iu));
                const raw: u32 = (prefix << @intCast(sl)) + (iu >> @intCast(log_i - sl)) - (@as(u32, 1) << @intCast(sl));
                const mask: u32 = 0 -% (raw & 1);
                const lc: u32 = (((2 +% raw) >> 1) ^ mask) -% mask;
                tab[suffix_length][i] = .{ .code = @bitCast(lc), .nbits = @intCast(prefix + 1 + sl) };
            } else if (prefix + 1 <= 8) {
                tab[suffix_length][i] = .{ .code = @intCast(prefix + 100), .nbits = @intCast(prefix + 1) };
            } else {
                tab[suffix_length][i] = .{ .code = 108, .nbits = 8 };
            }
        }
    }
    break :blk tab;
};

const SUFFIX_LIMIT = [7]u32{ 0, 3, 6, 12, 24, 48, 0x7FFF_FFFF };

// ---------------------------------------------------------------------------
// Bit reader
// ---------------------------------------------------------------------------

pub const BitReader = struct {
    data: []const u8,
    bit_length: usize,
    pos: usize = 0,
    last_one_bit: i64,

    pub fn init(data: []const u8) BitReader {
        var last_one: i64 = -1;
        var i: usize = data.len;
        while (i > 0) {
            i -= 1;
            const b = data[i];
            if (b != 0) {
                const lsb: usize = @ctz(b);
                last_one = @intCast(i * 8 + (7 - lsb));
                break;
            }
        }
        return .{ .data = data, .bit_length = data.len * 8, .pos = 0, .last_one_bit = last_one };
    }

    pub inline fn readBit(self: *BitReader) !u1 {
        if (self.pos >= self.bit_length) return error.ReadPastEnd;
        const byte = self.data[self.pos >> 3];
        const shift: u3 = @intCast(7 - (self.pos & 7));
        self.pos += 1;
        return @intCast((byte >> shift) & 1);
    }

    pub inline fn peekBits(self: *const BitReader, n: u6) u32 {
        if (n == 0) return 0;
        const byte_pos = self.pos >> 3;
        const shift: u6 = @intCast(self.pos & 7);
        const need: usize = (@as(usize, shift) + n + 7) >> 3;
        var acc: u64 = 0;
        var i: usize = 0;
        while (i < need) : (i += 1) {
            acc = (acc << 8) | @as(u64, if (byte_pos + i < self.data.len) self.data[byte_pos + i] else 0);
        }
        const total_bits: u6 = @intCast(need * 8);
        acc >>= @intCast(total_bits - shift - n);
        return @intCast(acc & ((@as(u64, 1) << n) - 1));
    }

    pub inline fn readBits(self: *BitReader, n: u6) !u32 {
        if (n == 0) return 0;
        if (self.pos + n > self.bit_length) return error.ReadPastEnd;
        const v = self.peekBits(n);
        self.pos += n;
        return v;
    }

    pub inline fn skipBits(self: *BitReader, n: usize) !void {
        if (self.pos + n > self.bit_length) return error.ReadPastEnd;
        self.pos += n;
    }

    pub fn readUe(self: *BitReader) !u32 {
        var zeros: u32 = 0;
        while (try self.readBit() == 0) {
            zeros += 1;
            if (zeros > 31) return error.ExpGolombTooLong;
        }
        if (zeros == 0) return 0;
        const suffix = try self.readBits(@intCast(zeros));
        return ((@as(u32, 1) << @intCast(zeros)) - 1) +% suffix;
    }

    pub fn readSe(self: *BitReader) !i32 {
        const k = try self.readUe();
        if (k == 0) return 0;
        if ((k & 1) != 0) return @intCast((@as(u64, k) + 1) >> 1);
        return -@as(i32, @intCast(k >> 1));
    }

    fn readLevelPrefix(self: *BitReader) !u32 {
        var zeros: u32 = 0;
        while (try self.readBit() == 0) {
            zeros += 1;
            if (zeros > 25) return error.InvalidLevelPrefix;
        }
        return zeros;
    }

    pub fn moreRbspData(self: *const BitReader) bool {
        return self.last_one_bit >= 0 and self.pos < @as(usize, @intCast(self.last_one_bit));
    }

    pub fn finishRbspTrailingBits(self: *BitReader) !void {
        if (self.last_one_bit < 0 or self.pos != @as(usize, @intCast(self.last_one_bit))) return error.InvalidRbspTrailingBits;
        if (try self.readBit() != 1) return error.InvalidRbspTrailingBits;
    }
};

// ---------------------------------------------------------------------------
// Parameter sets
// ---------------------------------------------------------------------------

pub const Sps = struct {
    profile_idc: u8 = 0,
    level_idc: u8 = 0,
    sps_id: u32 = 0,
    chroma_format_idc: u32 = 1,
    log2_max_frame_num: u32 = 4,
    pic_order_cnt_type: u32 = 0,
    log2_max_poc_lsb: u32 = 0,
    max_num_ref_frames: u32 = 0,
    width_mbs: u32 = 0,
    height_mbs: u32 = 0,
    frame_mbs_only: bool = true,
    direct_8x8_inference: bool = true,
    width: u32 = 0,
    height: u32 = 0,
};

pub const Pps = struct {
    pps_id: u32 = 0,
    sps_id: u32 = 0,
    entropy_coding_mode: u8 = 0,
    bottom_field_pic_order_in_frame_present: u8 = 0,
    num_slice_groups_minus1: u32 = 0,
    num_ref_idx_l0_default_active_minus1: u32 = 0,
    num_ref_idx_l1_default_active_minus1: u32 = 0,
    weighted_pred_flag: u8 = 0,
    weighted_bipred_idc: u8 = 0,
    deblocking_filter_control_present: u8 = 0,
    transform_8x8_mode: u8 = 0,
};

// ---------------------------------------------------------------------------
// Macroblock syntax tables
// ---------------------------------------------------------------------------

const inter_cbp_map = [48]u8{
    0,  16, 1,  2,  4,  8,  32, 3,  5,  10, 12, 15, 47, 7,  11, 13,
    14, 6,  9,  31, 35, 37, 42, 44, 33, 34, 36, 40, 39, 43, 45, 46,
    17, 18, 20, 24, 19, 21, 26, 28, 23, 27, 29, 30, 22, 25, 38, 41,
};
const intra4x4_cbp_map = [48]u8{
    47, 31, 15, 0,  23, 27, 29, 30, 7,  11, 13, 14, 39, 43, 45, 46,
    16, 3,  5,  10, 12, 19, 21, 26, 28, 35, 37, 42, 44, 1,  2,  4,
    8,  17, 18, 20, 24, 6,  9,  22, 25, 32, 33, 34, 36, 40, 38, 41,
};
const intra16_cbp = [24]u8{
    0, 0, 0, 0,      16, 16, 16, 16,  32, 32, 32, 32,
    15, 15, 15, 15,  31, 31, 31, 31,  47, 47, 47, 47,
};

// B_16x16 (mb_type 1..3) / B_L0_L1 etc. (mb_type 4..21): (parts using L0, using L1).
const b_16x16_l0 = [3]usize{ 1, 0, 1 };
const b_16x16_l1 = [3]usize{ 0, 1, 1 };
const b_two_l0 = [18]usize{ 2, 2, 0, 0, 1, 1, 1, 1, 2, 2, 1, 1, 2, 2, 1, 1, 2, 2 };
const b_two_l1 = [18]usize{ 0, 0, 2, 2, 1, 1, 1, 1, 1, 1, 2, 2, 1, 1, 2, 2, 2, 2 };
// B_8x8 sub_mb_type 0..12: (parts using L0, parts using L1).
const b_sub_l0 = [13]usize{ 0, 1, 0, 1, 2, 2, 0, 0, 2, 2, 4, 0, 4 };
const b_sub_l1 = [13]usize{ 0, 0, 1, 1, 0, 0, 2, 2, 2, 2, 0, 4, 4 };
const p_sub_parts = [4]usize{ 1, 2, 2, 4 };

const luma_xy = [16][2]u8{
    .{ 0, 0 }, .{ 1, 0 }, .{ 0, 1 }, .{ 1, 1 },
    .{ 2, 0 }, .{ 3, 0 }, .{ 2, 1 }, .{ 3, 1 },
    .{ 0, 2 }, .{ 1, 2 }, .{ 0, 3 }, .{ 1, 3 },
    .{ 2, 2 }, .{ 3, 2 }, .{ 2, 3 }, .{ 3, 3 },
};

inline fn lumaIndex(x: u8, y: u8) usize {
    return (@as(usize, y >> 1) << 3) | (@as(usize, x >> 1) << 2) | (@as(usize, y & 1) << 1) | @as(usize, x & 1);
}

inline fn nC(nl: i32, nt: i32) i32 {
    if (nl < 0) return if (nt < 0) 0 else nt;
    if (nt < 0) return nl;
    return (nl + nt + 1) >> 1;
}

// ---------------------------------------------------------------------------
// Annex B helpers
// ---------------------------------------------------------------------------

fn unescape(data: []const u8, payload_start: usize, out: *std.ArrayList(u8), offsets: *std.ArrayList(u32)) !void {
    out.clearRetainingCapacity();
    offsets.clearRetainingCapacity();
    try out.ensureTotalCapacity(data.len);
    try offsets.ensureTotalCapacity(data.len);
    var zeros: u32 = 0;
    for (data, 0..) |b, i| {
        if (zeros == 2 and b == 3) {
            zeros = 0;
            continue;
        }
        out.appendAssumeCapacity(b);
        offsets.appendAssumeCapacity(@intCast(payload_start + i));
        zeros = if (b == 0) zeros + 1 else 0;
    }
}

fn escape(data: []const u8, out: *std.ArrayList(u8)) !void {
    out.clearRetainingCapacity();
    try out.ensureTotalCapacity(data.len + data.len / 16 + 4);
    var zeros: u32 = 0;
    for (data) |b| {
        if (zeros == 2 and b <= 3) {
            out.appendAssumeCapacity(3);
            zeros = 0;
        }
        out.appendAssumeCapacity(b);
        zeros = if (b == 0) zeros + 1 else 0;
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

pub const Parser = struct {
    allocator: std.mem.Allocator,
    sites: std.ArrayList(Site),
    slice_count: u32 = 0,
    candidate_slice_count: u32 = 0,
    sps: [32]?Sps,
    pps: [256]?Pps,
    luma_ac: []u8 = &.{},
    chroma_ac: []u8 = &.{},
    mb_capacity: usize = 0,
    dbg_nal_index: usize = 0,
    dbg_nal_header: usize = 0,
    dbg_slice_index: u32 = 0,
    dbg_bit: usize = 0,
    dbg_header_end: usize = 0,
    dbg_mb: usize = 0,
    dbg_st: u32 = 0,
    debug: bool = false,

    pub fn init(allocator: std.mem.Allocator) Parser {
        return .{
            .allocator = allocator,
            .sites = std.ArrayList(Site).init(allocator),
            .sps = [_]?Sps{null} ** 32,
            .pps = [_]?Pps{null} ** 256,
        };
    }

    /// Parses an Annex-B byte stream. Eligible trailing-ones sign sites from
    /// non-reference B slices are appended to `sites` in decode order.
    pub fn parse(self: *Parser, stream: []const u8) !void {
        var matches = std.ArrayList(usize).init(self.allocator);
        defer matches.deinit();
        var i: usize = 0;
        while (i + 2 < stream.len) {
            if (stream[i] == 0 and stream[i + 1] == 0 and stream[i + 2] == 1) {
                try matches.append(i);
                i += 3;
            } else {
                i += 1;
            }
        }
        if (matches.items.len == 0) return error.NoStartCode;

        var rbsp = std.ArrayList(u8).init(self.allocator);
        defer rbsp.deinit();
        var offsets = std.ArrayList(u32).init(self.allocator);
        defer offsets.deinit();
        var check = std.ArrayList(u8).init(self.allocator);
        defer check.deinit();

        for (matches.items, 0..) |m, nal_index| {
            const header = m + 3;
            self.dbg_nal_index = nal_index;
            self.dbg_nal_header = header;
            var end: usize = stream.len;
            if (nal_index + 1 < matches.items.len) {
                const nxt = matches.items[nal_index + 1];
                end = if (nxt > 0 and stream[nxt - 1] == 0) nxt - 1 else nxt;
            }
            if (header >= end) return error.EmptyNal;
            const header_byte = stream[header];
            var trimmed_end = end;
            while (trimmed_end > header + 1 and stream[trimmed_end - 1] == 0) trimmed_end -= 1;
            var payload: []const u8 = stream[header + 1 .. trimmed_end];
            try unescape(payload, header + 1, &rbsp, &offsets);
            try escape(rbsp.items, &check);
            if (!std.mem.eql(u8, check.items, payload)) {
                payload = stream[header + 1 .. end];
                try unescape(payload, header + 1, &rbsp, &offsets);
                try escape(rbsp.items, &check);
                if (!std.mem.eql(u8, check.items, payload)) return error.UnsupportedFeature;
            }
            const nal_type: u5 = @intCast(header_byte & 0x1F);
            const nal_ref_idc: u3 = @intCast((header_byte >> 5) & 3);
            switch (nal_type) {
                7 => try self.parseSps(rbsp.items),
                8 => try self.parsePps(rbsp.items),
                1, 5 => try self.parseSlice(nal_ref_idc, nal_type, rbsp.items, offsets.items),
                20, 21 => return error.UnsupportedFeature,
                else => {},
            }
        }
        if (self.slice_count == 0) return error.NoSlices;
    }

    fn parseSps(self: *Parser, rbsp: []const u8) !void {
        var r = BitReader.init(rbsp);
        const profile_idc: u8 = @intCast(try r.readBits(8));
        _ = try r.readBits(8);
        const level_idc: u8 = @intCast(try r.readBits(8));
        const sps_id = try r.readUe();
        if (sps_id >= 32) return error.InvalidSps;
        var chroma_format_idc: u32 = 1;
        switch (profile_idc) {
            100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135 => {
                chroma_format_idc = try r.readUe();
                if (chroma_format_idc == 3) {
                    if (try r.readBit() != 0) return error.UnsupportedFeature;
                }
                const bd_luma = try r.readUe();
                const bd_chroma = try r.readUe();
                if (bd_luma != 0 or bd_chroma != 0) return error.UnsupportedFeature;
                _ = try r.readBit();
                if (try r.readBit() != 0) return error.UnsupportedFeature;
            },
            else => {},
        }
        if (chroma_format_idc != 1) return error.UnsupportedFeature;
        const log2_max_frame_num = (try r.readUe()) + 4;
        const poc_type = try r.readUe();
        var log2_max_poc_lsb: u32 = 0;
        if (poc_type == 0) {
            log2_max_poc_lsb = (try r.readUe()) + 4;
        } else if (poc_type == 1) {
            return error.UnsupportedFeature;
        } else if (poc_type > 2) {
            return error.InvalidSps;
        }
        const max_num_ref_frames = try r.readUe();
        _ = try r.readBit();
        const width_mbs = (try r.readUe()) + 1;
        const height_map_units = (try r.readUe()) + 1;
        if (try r.readBit() == 0) return error.UnsupportedFeature;
        const direct_8x8 = (try r.readBit()) != 0;
        var crop_left: u32 = 0;
        var crop_right: u32 = 0;
        var crop_top: u32 = 0;
        var crop_bottom: u32 = 0;
        if (try r.readBit() != 0) {
            crop_left = try r.readUe();
            crop_right = try r.readUe();
            crop_top = try r.readUe();
            crop_bottom = try r.readUe();
        }
        _ = try r.readBit();
        const width = width_mbs * 16 - 2 * (crop_left + crop_right);
        const height = height_map_units * 16 - 2 * (crop_top + crop_bottom);
        if (width_mbs == 0 or height_map_units == 0 or width == 0 or height == 0) return error.InvalidSps;
        self.sps[sps_id] = .{
            .profile_idc = profile_idc,
            .level_idc = level_idc,
            .sps_id = sps_id,
            .chroma_format_idc = chroma_format_idc,
            .log2_max_frame_num = log2_max_frame_num,
            .pic_order_cnt_type = poc_type,
            .log2_max_poc_lsb = log2_max_poc_lsb,
            .max_num_ref_frames = max_num_ref_frames,
            .width_mbs = width_mbs,
            .height_mbs = height_map_units,
            .frame_mbs_only = true,
            .direct_8x8_inference = direct_8x8,
            .width = width,
            .height = height,
        };
    }

    fn parsePps(self: *Parser, rbsp: []const u8) !void {
        var r = BitReader.init(rbsp);
        var p = Pps{};
        p.pps_id = try r.readUe();
        if (p.pps_id >= 256) return error.InvalidPps;
        p.sps_id = try r.readUe();
        if (p.sps_id >= 32) return error.InvalidPps;
        p.entropy_coding_mode = try r.readBit();
        if (p.entropy_coding_mode != 0) return error.UnsupportedFeature;
        p.bottom_field_pic_order_in_frame_present = try r.readBit();
        p.num_slice_groups_minus1 = try r.readUe();
        if (p.num_slice_groups_minus1 != 0) return error.UnsupportedFeature;
        p.num_ref_idx_l0_default_active_minus1 = try r.readUe();
        p.num_ref_idx_l1_default_active_minus1 = try r.readUe();
        p.weighted_pred_flag = try r.readBit();
        p.weighted_bipred_idc = @intCast(try r.readBits(2));
        _ = try r.readSe();
        _ = try r.readSe();
        _ = try r.readSe();
        p.deblocking_filter_control_present = try r.readBit();
        _ = try r.readBit();
        _ = try r.readBit();
        p.transform_8x8_mode = 0;
        if (r.moreRbspData()) {
            p.transform_8x8_mode = try r.readBit();
            if (try r.readBit() != 0) return error.UnsupportedFeature;
            _ = try r.readSe();
        }
        self.pps[p.pps_id] = p;
    }

    fn parseSlice(self: *Parser, nal_ref_idc: u3, nal_type: u5, rbsp: []const u8, offsets: []const u32) !void {
        var r = BitReader.init(rbsp);
        self.dbg_slice_index = self.slice_count;
        errdefer self.dbg_bit = r.pos;
        const first_mb = try r.readUe();
        if (first_mb != 0) return error.UnsupportedFeature;
        const slice_type_raw = try r.readUe();
        const st = slice_type_raw % 5;
        if (st == 3 or st == 4) return error.UnsupportedFeature;
        const pps_id = try r.readUe();
        if (pps_id >= 256) return error.MissingPps;
        const pps = self.pps[pps_id] orelse return error.MissingPps;
        const sps = self.sps[pps.sps_id] orelse return error.MissingSps;
        if (pps.transform_8x8_mode != 0) return error.UnsupportedFeature;
        const is_idr = nal_type == 5;

        _ = try r.readBits(@intCast(sps.log2_max_frame_num));
        if (is_idr) _ = try r.readUe();
        if (sps.pic_order_cnt_type == 0) {
            _ = try r.readBits(@intCast(sps.log2_max_poc_lsb));
            if (pps.bottom_field_pic_order_in_frame_present != 0) _ = try r.readSe();
        }
        var l0_active: u32 = pps.num_ref_idx_l0_default_active_minus1 + 1;
        var l1_active: u32 = pps.num_ref_idx_l1_default_active_minus1 + 1;
        if (st == 1) _ = try r.readBit();
        if (st == 0 or st == 1) {
            if (try r.readBit() != 0) {
                l0_active = (try r.readUe()) + 1;
                if (st == 1) l1_active = (try r.readUe()) + 1;
            }
            if (try r.readBit() != 0) {
                while (true) {
                    const op = try r.readUe();
                    if (op == 3) break;
                    if (op <= 2) {
                        _ = try r.readUe();
                    } else return error.InvalidListModification;
                }
            }
            if (st == 1 and try r.readBit() != 0) {
                while (true) {
                    const op = try r.readUe();
                    if (op == 3) break;
                    if (op <= 2) {
                        _ = try r.readUe();
                    } else return error.InvalidListModification;
                }
            }
            const has_weights = (st == 0 and pps.weighted_pred_flag != 0) or (st == 1 and pps.weighted_bipred_idc == 1);
            if (has_weights) {
                _ = try r.readUe();
                _ = try r.readUe();
                const lists: u32 = if (st == 0) 1 else 2;
                var li: u32 = 0;
                while (li < lists) : (li += 1) {
                    const count: u32 = if (li == 0) l0_active else l1_active;
                    var k: u32 = 0;
                    while (k < count) : (k += 1) {
                        if (try r.readBit() != 0) {
                            _ = try r.readSe();
                            _ = try r.readSe();
                        }
                        if (try r.readBit() != 0) {
                            _ = try r.readSe();
                            _ = try r.readSe();
                            _ = try r.readSe();
                            _ = try r.readSe();
                        }
                    }
                }
            }
        }
        if (nal_ref_idc != 0) {
            if (is_idr) {
                _ = try r.readBit();
                _ = try r.readBit();
            } else if (try r.readBit() != 0) {
                while (true) {
                    const mmco = try r.readUe();
                    if (mmco == 0) break;
                    if (mmco > 6) return error.InvalidMmco;
                    if (mmco == 1 or mmco == 2 or mmco == 3 or mmco == 4 or mmco == 6) _ = try r.readUe();
                }
            }
        }
        _ = try r.readSe();
        if (pps.deblocking_filter_control_present != 0) {
            const disable = try r.readUe();
            if (disable != 1) {
                _ = try r.readSe();
                _ = try r.readSe();
            }
        }

        self.dbg_header_end = r.pos;
        self.dbg_st = st;
        const mb_count: usize = @intCast(sps.width_mbs * sps.height_mbs);
        if (mb_count > self.mb_capacity) {
            self.luma_ac = try self.allocator.alloc(u8, mb_count * 16);
            self.chroma_ac = try self.allocator.alloc(u8, mb_count * 8);
            self.mb_capacity = mb_count;
        }
        @memset(self.luma_ac[0 .. mb_count * 16], 0);
        @memset(self.chroma_ac[0 .. mb_count * 8], 0);

        const slice_index = self.slice_count;
        self.slice_count += 1;
        const candidate = (st == 1 and nal_ref_idc == 0);
        if (candidate) self.candidate_slice_count += 1;
        const before = self.sites.items.len;
        errdefer self.sites.shrinkRetainingCapacity(before);

        try self.parseSliceData(&r, &sps, &pps, st, mb_count, candidate, slice_index, offsets, l0_active, l1_active, sps.width_mbs);
        try r.finishRbspTrailingBits();
    }

    fn parseSliceData(
        self: *Parser,
        r: *BitReader,
        sps: *const Sps,
        pps: *const Pps,
        st: u32,
        mb_count: usize,
        active: bool,
        slice_index: u32,
        offsets: []const u32,
        l0_active: u32,
        l1_active: u32,
        w: u32,
    ) !void {
        var mb: usize = 0;
        while (mb < mb_count) {
            if (st == 0 or st == 1) {
                const skip_run: usize = @intCast(try r.readUe());
                if (skip_run > mb_count - mb) return error.SkipRunOverrun;
                mb += skip_run;
                if (mb >= mb_count) break;
                if (!r.moreRbspData()) return error.SkippedRunReachesEnd;
            }
            self.dbg_mb = mb;
            if (self.debug and slice_index == 0) std.debug.print("DBG mb-start {d} pos={d}\n", .{ mb, r.pos });
            try self.parseMb(r, sps, pps, st, mb, w, active, slice_index, offsets, l0_active, l1_active);
            mb += 1;
        }
        if (mb != mb_count) return error.IncompletePicture;
    }

    fn parseMb(
        self: *Parser,
        r: *BitReader,
        sps: *const Sps,
        pps: *const Pps,
        st: u32,
        mb: usize,
        w: u32,
        active: bool,
        slice_index: u32,
        offsets: []const u32,
        l0_active: u32,
        l1_active: u32,
    ) !void {
        _ = sps;
        _ = pps;
        const mb_type = try r.readUe();
        var is_intra16 = false;
        var cbp: u32 = 0;
        var inter_kind: u8 = 0; // 0 intra, 1 P-inter, 2 B-inter
        var intra_mt: u32 = 0;
        if (st == 1) {
            if (mb_type < 23) {
                inter_kind = 2;
            } else {
                intra_mt = mb_type - 23;
            }
        } else if (st == 0) {
            if (mb_type < 5) {
                inter_kind = 1;
            } else {
                intra_mt = mb_type - 5;
            }
        } else {
            intra_mt = mb_type;
        }

        if (inter_kind == 2) {
            if (mb_type == 0) {
                // B_Direct_16x16: no further MB-layer syntax
            } else if (mb_type <= 3) {
                const idx: usize = @intCast(mb_type - 1);
                try parseBPartitions(r, l0_active, l1_active, b_16x16_l0[idx], b_16x16_l1[idx]);
            } else if (mb_type <= 21) {
                const idx: usize = @intCast(mb_type - 4);
                try parseBPartitions(r, l0_active, l1_active, b_two_l0[idx], b_two_l1[idx]);
            } else if (mb_type == 22) {
                try parseB8x8(r, l0_active, l1_active);
            } else return error.InvalidMbType;
            const cbp_code = try r.readUe();
            if (cbp_code > 47) return error.InvalidCbp;
            cbp = inter_cbp_map[cbp_code];
        } else if (inter_kind == 1) {
            switch (mb_type) {
                0 => try parsePInter(r, l0_active, 1),
                1, 2 => try parsePInter(r, l0_active, 2),
                3, 4 => try parseP8x8(r, l0_active, mb_type == 4),
                else => unreachable,
            }
            const cbp_code = try r.readUe();
            if (cbp_code > 47) return error.InvalidCbp;
            cbp = inter_cbp_map[cbp_code];
        } else {
            if (intra_mt > 25) return error.InvalidMbType;
            if (intra_mt == 25) return error.IPCMUnsupported;
            if (intra_mt == 0) {
                var i: usize = 0;
                while (i < 16) : (i += 1) {
                    if (try r.readBit() == 0) try r.skipBits(3);
                }
                _ = try r.readUe();
                const cbp_code = try r.readUe();
                if (cbp_code > 47) return error.InvalidCbp;
                cbp = intra4x4_cbp_map[cbp_code];
            } else {
                is_intra16 = true;
                cbp = intra16_cbp[intra_mt - 1];
                const cpm = try r.readUe();
                if (cpm > 3) return error.InvalidChromaPredMode;
            }
        }
        try self.parseResidual(r, is_intra16, cbp, mb, w, active, slice_index, offsets);
    }

    fn parseResidual(
        self: *Parser,
        r: *BitReader,
        is_intra16: bool,
        cbp: u32,
        mb: usize,
        w: u32,
        active: bool,
        slice_index: u32,
        offsets: []const u32,
    ) !void {
        if (cbp != 0 or is_intra16) _ = try r.readSe();
        if (is_intra16) {
            const dc_nc = lumaNc(self.luma_ac, mb, w, 0);
            _ = try self.decodeBlock(r, 16, dc_nc, false, active, slice_index, offsets);
            var b: usize = 0;
            while (b < 16) : (b += 1) {
                if ((cbp & 15) != 0) {
                    const nc = lumaNc(self.luma_ac, mb, w, b);
                    const tc = try self.decodeBlock(r, 15, nc, false, active, slice_index, offsets);
                    self.luma_ac[mb * 16 + b] = @intCast(tc);
                } else {
                    self.luma_ac[mb * 16 + b] = 0;
                }
            }
        } else {
            var i8blk: usize = 0;
            while (i8blk < 4) : (i8blk += 1) {
                if ((cbp & (@as(u32, 1) << @intCast(i8blk))) != 0) {
                    var i4blk: usize = 0;
                    while (i4blk < 4) : (i4blk += 1) {
                        const b = i8blk * 4 + i4blk;
                        const nc = lumaNc(self.luma_ac, mb, w, b);
                        const tc = try self.decodeBlock(r, 16, nc, false, active, slice_index, offsets);
                        self.luma_ac[mb * 16 + b] = @intCast(tc);
                    }
                } else {
                    @memset(self.luma_ac[mb * 16 + i8blk * 4 .. mb * 16 + i8blk * 4 + 4], 0);
                }
            }
        }
        if ((cbp & 0x30) != 0) {
            var comp: usize = 0;
            while (comp < 2) : (comp += 1) {
                _ = try self.decodeBlock(r, 4, -1, true, false, slice_index, offsets);
            }
        }
        if ((cbp & 0x20) != 0) {
            var comp: usize = 0;
            while (comp < 2) : (comp += 1) {
                var b: usize = 0;
                while (b < 4) : (b += 1) {
                    const nc = chromaNc(self.chroma_ac, mb, w, comp, b);
                    const tc = try self.decodeBlock(r, 15, nc, false, false, slice_index, offsets);
                    self.chroma_ac[mb * 8 + comp * 4 + b] = @intCast(tc);
                }
            }
        } else {
            @memset(self.chroma_ac[mb * 8 .. mb * 8 + 8], 0);
        }
    }

    fn decodeBlock(
        self: *Parser,
        r: *BitReader,
        max_coeff: u32,
        nc_value: i32,
        chroma: bool,
        active: bool,
        slice_index: u32,
        offsets: []const u32,
    ) !u32 {
        var token: u16 = undefined;
        var total: u32 = undefined;
        var trailing: u32 = undefined;
        var table_max: u32 = undefined;
        if (chroma) {
            token = try chroma_dc_coeff_token.decode(r);
            total = token >> 2;
            trailing = token & 3;
            if (total > 4) return error.CoeffOverflow;
            table_max = 4;
        } else {
            if (nc_value < 0 or nc_value > 16) return error.InvalidNc;
            if (nc_value <= 1) {
                token = try coeff_token_0.decode(r);
            } else if (nc_value <= 3) {
                token = try coeff_token_1.decode(r);
            } else if (nc_value <= 7) {
                token = try coeff_token_2.decode(r);
            } else {
                token = try coeff_token_3.decode(r);
            }
            total = token >> 2;
            trailing = token & 3;
            if (total > max_coeff) return error.CoeffOverflow;
            table_max = max_coeff;
        }
        if (total == 0) {
            return 0;
        }

        // Trailing-ones signs: the only bits that carry the syndrome payload.
        var t: u32 = 0;
        while (t < trailing) : (t += 1) {
            const bitpos = r.pos;
            _ = try r.readBit();
            if (active) {
                const byte_idx = bitpos >> 3;
                const mask: u8 = @as(u8, 0x80) >> @intCast(bitpos & 7);
                if (mask <= 0x08 and (r.data[byte_idx] & 0xF0) != 0) {
                    try self.sites.append(.{
                        .file_offset = offsets[byte_idx],
                        .slice_index = slice_index,
                        .mask = mask,
                    });
                }
            }
        }

        if (trailing < total) {
            var suffix_length: u32 = if (total > 10 and trailing < 3) 1 else 0;

            // First level: signalled by the level_prefix VLC tables.
            const bits0: usize = r.peekBits(8);
            const e0 = level_tab[suffix_length][bits0];
            try r.skipBits(e0.nbits);
            var level_code: i32 = e0.code;
            if (e0.code >= 100) {
                var prefix: u32 = @intCast(e0.code - 100);
                if (prefix == 8) prefix += try r.readLevelPrefix();
                var lc: u32 = undefined;
                if (prefix < 14) {
                    lc = (prefix << 1) + (if (suffix_length != 0) try r.readBits(1) else 0);
                } else if (prefix == 14) {
                    if (suffix_length != 0) {
                        lc = (prefix << 1) + try r.readBits(1);
                    } else {
                        lc = prefix + try r.readBits(4);
                    }
                } else {
                    lc = 30;
                    if (prefix >= 16) lc +%= (@as(u32, 1) << @intCast(prefix - 3)) -% 4096;
                    lc +%= try r.readBits(@intCast(prefix - 3));
                }
                level_code = @intCast(lc);
                if (trailing < 3) level_code += 2;
                const lcu: u32 = @bitCast(level_code);
                const mask: u32 = 0 -% (lcu & 1);
                const level: u32 = (((2 +% lcu) >> 1) ^ mask) -% mask;
                _ = level;
                suffix_length = 2;
            } else {
                const lcu: u32 = @bitCast(level_code);
                const sign_ext: i32 = level_code >> 31;
                const add: u32 = (@as(u32, @bitCast(sign_ext)) | 1) & (0 -% @as(u32, @intFromBool(trailing < 3)));
                level_code = @bitCast(lcu +% add);
                const lu: u32 = @bitCast(level_code);
                suffix_length = 1 + @as(u32, @intFromBool((lu +% 3) > 6));
            }

            var i: u32 = trailing + 1;
            while (i < total) : (i += 1) {
                const bitsi: usize = r.peekBits(8);
                const e = level_tab[suffix_length][bitsi];
                try r.skipBits(e.nbits);
                var lc: u32 = @bitCast(e.code);
                if (e.code >= 100) {
                    var prefix: u32 = @intCast(e.code - 100);
                    if (prefix == 8) prefix += try r.readLevelPrefix();
                    if (prefix < 15) {
                        lc = (prefix << @intCast(suffix_length)) + try r.readBits(@intCast(suffix_length));
                    } else {
                        lc = @as(u32, 15) << @intCast(suffix_length);
                        if (prefix >= 16) lc +%= (@as(u32, 1) << @intCast(prefix - 3)) -% 4096;
                        lc +%= try r.readBits(@intCast(prefix - 3));
                    }
                    const mask: u32 = 0 -% (lc & 1);
                    lc = (((2 +% lc) >> 1) ^ mask) -% mask;
                }
                const limit: u32 = SUFFIX_LIMIT[suffix_length];
                if (limit +% lc > 2 *% limit) suffix_length = @min(suffix_length + 1, 6);
            }
        }

        var zeros_left: u32 = 0;
        if (total != table_max) {
            if (chroma) {
                zeros_left = try chroma_dc_total_zeros_tables[total - 1].decode(r);
            } else {
                zeros_left = try total_zeros_tables[total - 1].decode(r);
            }
            if (zeros_left > table_max - total) return error.TotalZerosOverflow;
        }
        var k: u32 = 0;
        while (k < total - 1) : (k += 1) {
            if (zeros_left == 0) break;
            const row: usize = if (zeros_left >= 7) 6 else @intCast(zeros_left - 1);
            const run: u32 = try run_tables[row].decode(r);
            if (run > zeros_left) return error.InvalidRunBefore;
            zeros_left -= run;
        }
        return total;
    }
};

fn lumaNc(luma_ac: []const u8, mb: usize, w: u32, b: usize) i32 {
    const x: u8 = luma_xy[b][0];
    const y: u8 = luma_xy[b][1];
    var nl: i32 = -1;
    var nt: i32 = -1;
    if (x > 0) {
        nl = luma_ac[mb * 16 + lumaIndex(x - 1, y)];
    } else if (mb % w != 0) {
        nl = luma_ac[(mb - 1) * 16 + lumaIndex(3, y)];
    }
    if (y > 0) {
        nt = luma_ac[mb * 16 + lumaIndex(x, y - 1)];
    } else if (mb >= w) {
        nt = luma_ac[(mb - w) * 16 + lumaIndex(x, 3)];
    }
    return nC(nl, nt);
}

fn chromaNc(chroma_ac: []const u8, mb: usize, w: u32, comp: usize, b: usize) i32 {
    const x: usize = b & 1;
    const y: usize = b >> 1;
    const base = comp * 4;
    var nl: i32 = -1;
    var nt: i32 = -1;
    if (x > 0) {
        nl = chroma_ac[mb * 8 + base + b - 1];
    } else if (mb % w != 0) {
        nl = chroma_ac[(mb - 1) * 8 + base + y * 2 + 1];
    }
    if (y > 0) {
        nt = chroma_ac[mb * 8 + base + b - 2];
    } else if (mb >= w) {
        nt = chroma_ac[(mb - w) * 8 + base + 2 + x];
    }
    return nC(nl, nt);
}

fn readRefIdxes(r: *BitReader, rc: u32, parts: usize) !void {
    if (rc > 1) {
        var i: usize = 0;
        while (i < parts) : (i += 1) {
            if (rc == 2) {
                _ = try r.readBit();
            } else {
                _ = try r.readUe();
            }
        }
    }
}

fn readMvds(r: *BitReader, parts: usize) !void {
    var i: usize = 0;
    while (i < parts) : (i += 1) {
        _ = try r.readSe();
        _ = try r.readSe();
    }
}

fn parsePInter(r: *BitReader, l0_active: u32, parts: usize) !void {
    try readRefIdxes(r, l0_active, parts);
    try readMvds(r, parts);
}

fn parseP8x8(r: *BitReader, l0_active: u32, ref0: bool) !void {
    var subtypes: [4]u32 = undefined;
    for (&subtypes) |*s| {
        s.* = try r.readUe();
        if (s.* > 3) return error.InvalidSubMbType;
    }
    const rc: u32 = if (ref0) 1 else l0_active;
    try readRefIdxes(r, rc, 4);
    for (subtypes) |s| try readMvds(r, p_sub_parts[s]);
}

fn parseBPartitions(r: *BitReader, l0_active: u32, l1_active: u32, l0_parts: usize, l1_parts: usize) !void {
    try readRefIdxes(r, l0_active, l0_parts);
    try readRefIdxes(r, l1_active, l1_parts);
    try readMvds(r, l0_parts);
    try readMvds(r, l1_parts);
}

fn parseB8x8(r: *BitReader, l0_active: u32, l1_active: u32) !void {
    var subtypes: [4]u32 = undefined;
    for (&subtypes) |*s| {
        s.* = try r.readUe();
        if (s.* > 12) return error.InvalidSubMbType;
    }
    // ref_idx_l0 loop, then ref_idx_l1 loop.
    if (l0_active > 1) {
        for (subtypes) |s| {
            if (b_sub_l0[s] > 0) {
                if (l0_active == 2) {
                    _ = try r.readBit();
                } else {
                    _ = try r.readUe();
                }
            }
        }
    }
    if (l1_active > 1) {
        for (subtypes) |s| {
            if (b_sub_l1[s] > 0) {
                if (l1_active == 2) {
                    _ = try r.readBit();
                } else {
                    _ = try r.readUe();
                }
            }
        }
    }
    for (subtypes) |s| try readMvds(r, b_sub_l0[s]);
    for (subtypes) |s| try readMvds(r, b_sub_l1[s]);
}

test "vlc direct decode for coeff_token at 0x052a" {
    var r = BitReader.init(&[_]u8{ 0x05, 0x2a, 0x00 });
    try std.testing.expectEqual(@as(u32, 0x052a), r.peekBits(16));
    const tok = try coeff_token_0.decode(&r);
    try std.testing.expectEqual(@as(u16, 18), tok);
    try std.testing.expectEqual(@as(usize, 8), r.pos);
}
