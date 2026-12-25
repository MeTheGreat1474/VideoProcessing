//! Adaptive local-consistency syndrome coding (I2 design A).
//!
//! Mirrors `src/videoprocessing/syndrome.py`: HMAC-SHA-256 site ranking,
//! SHA-256 parity columns, local visual-consistency weights, and the
//! 4096-state XOR syndrome dynamic program.

const std = @import("std");
const cavlc = @import("cavlc.zig");
const crypto = @import("crypto.zig");

pub const D_BITS: u5 = 12;
pub const D_STATES: usize = 1 << D_BITS;
pub const BLOCK_COUNT: usize = 20;
pub const PAYLOAD_BITS: usize = 240;
pub const PACKET_BYTES: usize = PAYLOAD_BITS / 8;
pub const MAX_SITES_PER_BLOCK: usize = 256;
pub const MIN_SITES_PER_BLOCK: usize = 12;
pub const ROW_BITS: usize = 12;

pub const SITE_ORDER_LABEL = "SCSS-264/I2-adaptive/v1/site-order";
pub const PARITY_DOMAIN = "SCSS-264/I2-adaptive/v1/block-parity";

pub const CostMode = enum { local, uniform, penalized };

pub const DecideError = error{
    InsufficientSites,
    InvalidPayload,
    InvalidMode,
    EmptySchedulingKey,
    SyndromeNotReached,
    DuplicateFlip,
};

pub fn sitesPerBlock(n: usize) DecideError!usize {
    const nb = @min(MAX_SITES_PER_BLOCK, n / BLOCK_COUNT);
    if (nb < MIN_SITES_PER_BLOCK) return error.InsufficientSites;
    return nb;
}

/// Site sign bit: 1 iff the stream byte at the site's file offset carries
/// `mask`. Eligible sites live in the low nibble of a non-zero high-nibble
/// byte, so the file byte is the RBSP byte and flipping it is escape-safe.
pub fn signOf(stream: []const u8, site: cavlc.Site) u8 {
    return if ((stream[site.file_offset] & site.mask) != 0) 1 else 0;
}

/// Rank candidate indices by HMAC-SHA-256(key, label || interval || index)
/// lexicographically, breaking ties by index, then take the first
/// `block_count * sites_per_block`.
pub fn selectCandidates(
    allocator: std.mem.Allocator,
    scheduling_key: *const [16]u8,
    interval_index: u32,
    eligible_count: usize,
    block_count: usize,
    sites_per_block: usize,
    out: []u32,
) !void {
    std.debug.assert(out.len == block_count * sites_per_block);
    const Rank = struct {
        digest: [32]u8,
        index: u32,
    };
    const ranks = try allocator.alloc(Rank, eligible_count);
    defer allocator.free(ranks);

    var interval_be: [4]u8 = undefined;
    std.mem.writeInt(u32, &interval_be, interval_index, .big);
    for (0..eligible_count) |i| {
        var index_be: [4]u8 = undefined;
        std.mem.writeInt(u32, &index_be, @intCast(i), .big);
        crypto.hmacParts(&ranks[i].digest, scheduling_key, &.{ SITE_ORDER_LABEL, &interval_be, &index_be });
        ranks[i].index = @intCast(i);
    }

    const lessThan = struct {
        fn lt(_: void, a: Rank, b: Rank) bool {
            const order = std.mem.order(u8, &a.digest, &b.digest);
            if (order != .eq) return order == .lt;
            return a.index < b.index;
        }
    }.lt;
    std.mem.sort(Rank, ranks, {}, lessThan);

    for (0..out.len) |k| out[k] = ranks[k].index;
}

/// Parity columns of block `block_index`: column j<12 is the unit vector
/// 1<<j; column j>=12 is SHA-256(domain || b BE2 || j BE2) first 2 bytes
/// big-endian masked to 12 bits.
pub fn parityColumns(block_index: usize, sites_per_block: usize, out: []u16) void {
    var b_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &b_be, @intCast(block_index), .big);
    for (0..sites_per_block) |j| {
        if (j < ROW_BITS) {
            out[j] = @as(u16, 1) << @intCast(j);
        } else {
            var j_be: [2]u8 = undefined;
            std.mem.writeInt(u16, &j_be, @intCast(j), .big);
            var digest: [32]u8 = undefined;
            crypto.sha256Parts(&digest, &.{ PARITY_DOMAIN, &b_be, &j_be });
            out[j] = std.mem.readInt(u16, digest[0..2], .big) & 0x0FFF;
        }
    }
}

/// Visual-consistency weights in quarter units: 6 + 2*agree - available,
/// where agree/available count up to two same-slice neighbours on each side
/// in the eligible-site order whose sign equals this site's sign.
pub fn adaptiveWeights(sites: []const cavlc.Site, signs: []const u8, out: []u8) void {
    std.debug.assert(out.len == sites.len);
    for (sites, 0..) |site, i| {
        var agree: u32 = 0;
        var available: u32 = 0;
        var d: usize = 1;
        while (d <= 2) : (d += 1) {
            if (i >= d and sites[i - d].slice_index == site.slice_index) {
                available += 1;
                if (signs[i - d] == signs[i]) agree += 1;
            }
            if (i + d < sites.len and sites[i + d].slice_index == site.slice_index) {
                available += 1;
                if (signs[i + d] == signs[i]) agree += 1;
            }
        }
        out[i] = @intCast(6 + 2 * agree - available);
    }
}

pub const SolveResult = struct {
    chosen: [MAX_SITES_PER_BLOCK]u16 = undefined,
    chosen_len: usize = 0,
    total_weight: u32 = 0,
    reached: bool = false,
};

pub const Solver = struct {
    costs: [D_STATES]u32 = undefined,
    next_costs: [D_STATES]u32 = undefined,
    take: [MAX_SITES_PER_BLOCK][D_STATES / 64]u64 = undefined,

    /// Minimum-weight subset of columns whose XOR equals `target`.
    /// Ties keep the earlier (lower-position) candidate via strict `<`.
    /// Chosen positions are returned in ascending order.
    pub fn solve(self: *Solver, columns: []const u16, weights: []const u8, target: u16) SolveResult {
        const INF: u32 = 1 << 30;
        @memset(&self.costs, INF);
        self.costs[0] = 0;
        @memset(std.mem.asBytes(&self.take), 0);

        const nb = columns.len;
        for (0..nb) |j| {
            @memcpy(&self.next_costs, &self.costs);
            const col = columns[j];
            const w: u32 = weights[j];
            const row = &self.take[j];
            for (0..D_STATES) |s| {
                const base = self.costs[s];
                if (base == INF) continue;
                const dest = s ^ @as(usize, col);
                const cand = base + w;
                if (cand < self.next_costs[dest]) {
                    self.next_costs[dest] = cand;
                    row[dest >> 6] |= @as(u64, 1) << @intCast(dest & 63);
                }
            }
            @memcpy(&self.costs, &self.next_costs);
        }

        var result = SolveResult{};
        const target_usize: usize = target;
        result.reached = self.costs[target_usize] < INF;
        if (result.reached) {
            result.total_weight = self.costs[target_usize];
            var syndrome: usize = target_usize;
            var j: usize = nb;
            while (j > 0) {
                j -= 1;
                if ((self.take[j][syndrome >> 6] >> @intCast(syndrome & 63)) & 1 != 0) {
                    result.chosen[result.chosen_len] = @intCast(j);
                    result.chosen_len += 1;
                    syndrome ^= @as(usize, columns[j]);
                }
            }
            std.mem.reverse(u16, result.chosen[0..result.chosen_len]);
        }
        return result;
    }
};

pub fn xorColumns(columns: []const u16, bits: []const u8) u16 {
    var syndrome: u16 = 0;
    for (columns, bits) |col, bit| {
        if (bit != 0) syndrome ^= col;
    }
    return syndrome;
}

/// Target syndrome of block `block_index` from the packet bytes (MSB-first
/// bit order: bit index 8*byte + (7 - k) maps to row (index % 12) of block
/// index / 12).
pub fn packetBit(packet: []const u8, index: usize) u8 {
    return (packet[index >> 3] >> @intCast(7 - (index & 7))) & 1;
}

pub fn targetSyndrome(packet: []const u8, block_index: usize) u16 {
    var target: u16 = 0;
    for (0..ROW_BITS) |row| {
        const bit_index = block_index * ROW_BITS + row;
        if (packetBit(packet, bit_index) != 0) target |= @as(u16, 1) << @intCast(row);
    }
    return target;
}

/// Recover the 240-bit packet (30 bytes, MSB-first) from per-block syndromes.
pub fn syndromesToPacket(syndromes: []const u16, out: []u8) void {
    @memset(out, 0);
    for (0..BLOCK_COUNT) |b| {
        const syndrome = syndromes[b];
        for (0..ROW_BITS) |row| {
            const bit_index = b * ROW_BITS + row;
            if ((syndrome >> @intCast(row)) & 1 != 0) {
                out[bit_index >> 3] |= @as(u8, 1) << @intCast(7 - (bit_index & 7));
            }
        }
    }
}

pub const BlockTraceOut = struct {
    target: u16 = 0,
    cover: u16 = 0,
    delta: u16 = 0,
    total_weight: u32 = 0,
    chosen_positions: [MAX_SITES_PER_BLOCK]u16 = undefined,
    chosen_len: usize = 0,
};

pub const EmbedPlan = struct {
    sites_per_block: usize = 0,
    eligible_count: usize = 0,
    selected: []u32 = &.{},
    weights: []u8 = &.{},
    blocks: [BLOCK_COUNT]BlockTraceOut = [_]BlockTraceOut{.{}} ** BLOCK_COUNT,
    flip_indices: std.ArrayList(u32),
};

/// Decide the embedding for `packet` over the already-parsed eligible sites.
/// `rbsp_bytes_at` supplies the RBSP byte for every eligible site's bit
/// position (owner: caller, via the parser). Flips are recorded in
/// `plan.flip_indices` (block order, chosen positions ascending).
pub fn planEmbedding(
    allocator: std.mem.Allocator,
    parser: *const cavlc.Parser,
    stream: []const u8,
    packet: []const u8,
    scheduling_key: *const [16]u8,
    cost_mode: CostMode,
    interval_index: u32,
) !EmbedPlan {
    if (packet.len != PACKET_BYTES) return error.InvalidPayload;
    const sites = parser.sites.items;
    const eligible_count = sites.len;
    const nb = try sitesPerBlock(eligible_count);

    var plan = EmbedPlan{
        .sites_per_block = nb,
        .eligible_count = eligible_count,
        .flip_indices = std.ArrayList(u32).init(allocator),
    };
    errdefer plan.flip_indices.deinit();

    plan.selected = try allocator.alloc(u32, BLOCK_COUNT * nb);
    errdefer allocator.free(plan.selected);
    try selectCandidates(allocator, scheduling_key, interval_index, eligible_count, BLOCK_COUNT, nb, plan.selected);

    const signs = try allocator.alloc(u8, eligible_count);
    defer allocator.free(signs);
    for (sites, 0..) |site, i| signs[i] = signOf(stream, site);

    plan.weights = try allocator.alloc(u8, eligible_count);
    errdefer allocator.free(plan.weights);
    switch (cost_mode) {
        .local => adaptiveWeights(sites, signs, plan.weights),
        .uniform => @memset(plan.weights, 4),
        .penalized => {
            adaptiveWeights(sites, signs, plan.weights);
            for (plan.weights) |*weight| weight.* += 16;
        },
    }

    const columns_buf = try allocator.alloc(u16, nb);
    defer allocator.free(columns_buf);
    const block_weights = try allocator.alloc(u8, nb);
    defer allocator.free(block_weights);
    const block_signs = try allocator.alloc(u8, nb);
    defer allocator.free(block_signs);

    const solver = try allocator.create(Solver);
    defer allocator.destroy(solver);

    for (0..BLOCK_COUNT) |b| {
        const begin = b * nb;
        const indices = plan.selected[begin .. begin + nb];
        parityColumns(b, nb, columns_buf);
        for (indices, 0..) |idx, j| {
            block_signs[j] = signs[idx];
            block_weights[j] = plan.weights[idx];
        }
        const cover = xorColumns(columns_buf, block_signs);
        const target = targetSyndrome(packet, b);
        const delta = cover ^ target;
        const solved = solver.solve(columns_buf, block_weights, delta);
        if (!solved.reached) return error.SyndromeNotReached;
        var trace = BlockTraceOut{
            .target = target,
            .cover = cover,
            .delta = delta,
            .total_weight = solved.total_weight,
            .chosen_len = solved.chosen_len,
        };
        for (0..solved.chosen_len) |k| {
            const position = solved.chosen[k];
            trace.chosen_positions[k] = position;
            try plan.flip_indices.append(indices[position]);
        }
        plan.blocks[b] = trace;
    }
    return plan;
}

/// Recover up to `out.len` block syndromes from the stego parser (needs at
/// most 240 bits; extra entries are filled with zero).
pub fn recoverSyndromes(
    allocator: std.mem.Allocator,
    parser: *const cavlc.Parser,
    stream: []const u8,
    scheduling_key: *const [16]u8,
    interval_index: u32,
    out_syndromes: *[BLOCK_COUNT]u16,
) !struct { nb: usize, eligible_count: usize } {
    const sites = parser.sites.items;
    const eligible_count = sites.len;
    const nb = try sitesPerBlock(eligible_count);
    const selected = try allocator.alloc(u32, BLOCK_COUNT * nb);
    defer allocator.free(selected);
    try selectCandidates(allocator, scheduling_key, interval_index, eligible_count, BLOCK_COUNT, nb, selected);
    const columns_buf = try allocator.alloc(u16, nb);
    defer allocator.free(columns_buf);
    for (0..BLOCK_COUNT) |b| {
        const indices = selected[b * nb .. (b + 1) * nb];
        parityColumns(b, nb, columns_buf);
        var syndrome: u16 = 0;
        for (indices, 0..) |idx, j| {
            if (signOf(stream, sites[idx]) != 0) syndrome ^= columns_buf[j];
        }
        out_syndromes[b] = syndrome;
    }
    return .{ .nb = nb, .eligible_count = eligible_count };
}
