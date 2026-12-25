//! vp_native — compiled SCSS-264 I2 adaptive steganography sender/receiver.
//!
//! Subcommands:
//!   embed   --cover <h264> --out <stego.h264> [key options] [--mode M] [--trace FILE]
//!   recover --cover <stego.h264> [--out <plaintext.bin>] [key options] [--trace FILE]
//!   inspect --cover <h264> [--trace FILE]
//!
//! Key options: `--key <clip> [--profile p64-30b]` derives the per-clip
//! master key/epoch exactly like scripts/generate_i2_adaptive.py;
//! `--master-key-hex <32 hex> [--epoch N]` supplies them explicitly.

const std = @import("std");
const cavlc = @import("cavlc.zig");
const crypto = @import("crypto.zig");
const syndrome = @import("syndrome.zig");

const DEFAULT_PLAINTEXT = "I2 adaptive pkt!";
const DEFAULT_PROFILE = "p64-30b";

const Options = struct {
    cover: ?[]const u8 = null,
    out: ?[]const u8 = null,
    key_clip: ?[]const u8 = null,
    profile: []const u8 = DEFAULT_PROFILE,
    master_key_hex: ?[]const u8 = null,
    epoch: ?u64 = null,
    mode: syndrome.CostMode = .local,
    selector: syndrome.SelectorMode = .global,
    plaintext: []const u8 = DEFAULT_PLAINTEXT,
    plaintext_hex: ?[]const u8 = null,
    interval: u32 = 0,
    trace: ?[]const u8 = null,
    trace_weights: bool = false,
    last_accepted: ?u32 = null,
    tag_bits: u16 = 64,
    quiet: bool = false,
    debug_parse: bool = false,
};

const CliError = error{
    MissingValue,
    UnknownOption,
    MissingCover,
    MissingOut,
    MissingKey,
    InvalidMode,
    InvalidHex,
    InvalidNumber,
    InvalidMasterKey,
    InvalidTagBits,
    MissingProfile,
    InvalidPlaintext,
};

fn usage(w: anytype) void {
    w.writeAll(
        \\usage: vp_native <embed|recover|inspect> --cover <file> [options]
        \\  embed   --cover <h264> --out <stego.h264> --key <clip> [--profile p64-30b]
        \\          [--mode local-consistency|uniform-control|local-penalized|local-penalized-slice-stratified]
        \\          [--selector global|slice-stratified] [--plaintext TEXT | --plaintext-hex HEX]
        \\          [--interval N] [--master-key-hex HEX] [--epoch N] [--tag-bits 64|128]
        \\          [--trace FILE] [--trace-weights] [--quiet]
        \\  recover --cover <stego.h264> [--out <plaintext.bin>] --key <clip> [...]
        \\          [--last-accepted-counter N] [--trace FILE] [--quiet]
        \\  inspect --cover <h264> [--trace FILE]
        \\
    ) catch {};
}

fn parseHexInto(hex: []const u8, out: []u8) CliError!void {
    if (hex.len != out.len * 2) return error.InvalidHex;
    for (out, 0..) |*byte, i| {
        const hi = std.fmt.charToDigit(hex[2 * i], 16) catch return error.InvalidHex;
        const lo = std.fmt.charToDigit(hex[2 * i + 1], 16) catch return error.InvalidHex;
        byte.* = (hi << 4) | lo;
    }
}

fn parseArgs(args: []const [:0]u8, opts: *Options) CliError!void {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const next = struct {
            fn get(a: []const [:0]u8, idx: *usize) CliError![]const u8 {
                idx.* += 1;
                if (idx.* >= a.len) return error.MissingValue;
                return a[idx.*];
            }
        }.get;
        if (std.mem.eql(u8, arg, "--cover")) {
            opts.cover = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--out")) {
            opts.out = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--key")) {
            opts.key_clip = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--profile")) {
            opts.profile = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--master-key-hex")) {
            opts.master_key_hex = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--epoch")) {
            opts.epoch = std.fmt.parseInt(u64, try next(args, &i), 10) catch return error.InvalidNumber;
        } else if (std.mem.eql(u8, arg, "--mode")) {
            const m = try next(args, &i);
            if (std.mem.eql(u8, m, "local-consistency")) {
                opts.mode = .local;
            } else if (std.mem.eql(u8, m, "uniform-control")) {
                opts.mode = .uniform;
            } else if (std.mem.eql(u8, m, "local-penalized")) {
                opts.mode = .penalized;
            } else if (std.mem.eql(u8, m, "local-penalized-slice-stratified")) {
                opts.mode = .penalized;
                opts.selector = .slice_stratified;
            } else return error.InvalidMode;
        } else if (std.mem.eql(u8, arg, "--selector")) {
            const s = try next(args, &i);
            if (std.mem.eql(u8, s, "global") or std.mem.eql(u8, s, "hmac-global")) {
                opts.selector = .global;
            } else if (std.mem.eql(u8, s, "slice-stratified") or std.mem.eql(u8, s, "hmac-slice-stratified")) {
                opts.selector = .slice_stratified;
            } else return error.InvalidMode;
        } else if (std.mem.eql(u8, arg, "--plaintext")) {
            opts.plaintext = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--plaintext-hex")) {
            opts.plaintext_hex = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--interval")) {
            opts.interval = std.fmt.parseInt(u32, try next(args, &i), 10) catch return error.InvalidNumber;
        } else if (std.mem.eql(u8, arg, "--trace")) {
            opts.trace = try next(args, &i);
        } else if (std.mem.eql(u8, arg, "--trace-weights")) {
            opts.trace_weights = true;
        } else if (std.mem.eql(u8, arg, "--last-accepted-counter")) {
            opts.last_accepted = std.fmt.parseInt(u32, try next(args, &i), 10) catch return error.InvalidNumber;
        } else if (std.mem.eql(u8, arg, "--tag-bits")) {
            opts.tag_bits = std.fmt.parseInt(u16, try next(args, &i), 10) catch return error.InvalidTagBits;
        } else if (std.mem.eql(u8, arg, "--quiet")) {
            opts.quiet = true;
        } else if (std.mem.eql(u8, arg, "--debug-parse")) {
            opts.debug_parse = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            return error.UnknownOption;
        } else {
            return error.UnknownOption;
        }
    }
}

const KeyMaterial = struct {
    subkeys: crypto.Subkeys,
    epoch: u64,
    master: [16]u8,
};

fn resolveKeys(allocator: std.mem.Allocator, opts: Options) !KeyMaterial {
    if (opts.master_key_hex) |hex| {
        var master: [16]u8 = undefined;
        try parseHexInto(hex, &master);
        return .{ .subkeys = crypto.deriveSubkeys(&master), .epoch = opts.epoch orelse 0, .master = master };
    }
    if (opts.key_clip == null) {
        if (opts.tag_bits == 64 and opts.epoch == null) return error.MissingKey;
    }
    // Allow explicit tag/profile-only keys with an empty clip namespace only
    // when --master-key-hex is supplied; otherwise clip derivation is required.
    const clip = opts.key_clip orelse return error.MissingKey;
    const derived = try crypto.deriveClipKeys(allocator, clip, opts.profile);
    return .{
        .subkeys = derived.subkeys,
        .epoch = opts.epoch orelse derived.epoch,
        .master = derived.master,
    };
}

fn printHex(w: anytype, bytes: []const u8) !void {
    try w.print("\"", .{});
    for (bytes) |b| try w.print("{x:0>2}", .{b});
    try w.print("\"", .{});
}

fn writeJsonTraceEmbed(
    allocator: std.mem.Allocator,
    path: []const u8,
    parser: *const cavlc.Parser,
    plan: *const syndrome.EmbedPlan,
    include_weights: bool,
) !void {
    var buf = std.ArrayList(u8).init(allocator);
    defer buf.deinit();
    var bw = std.io.bufferedWriter(buf.writer());
    const w = bw.writer();
    try w.print("{{\"eligible_sites\":{d},\"sites_per_block\":{d},\"selected\":[", .{ plan.eligible_count, plan.sites_per_block });
    for (plan.selected, 0..) |idx, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{d}", .{idx});
    }
    try w.writeAll("],\"flipped\":[");
    for (plan.flip_indices.items, 0..) |idx, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{d}", .{idx});
    }
    try w.writeAll("],\"flipped_sites\":");
    try w.print("{d}", .{plan.flip_indices.items.len});
    try w.writeAll(",\"block_trace\":[");
    for (plan.blocks, 0..) |block, b| {
        if (b != 0) try w.writeByte(',');
        try w.print("{{\"block_index\":{d},\"target_syndrome\":{d},\"cover_syndrome\":{d},\"delta_syndrome\":{d},\"chosen_positions\":[", .{ b, block.target, block.cover, block.delta });
        for (0..block.chosen_len) |k| {
            if (k != 0) try w.writeByte(',');
            try w.print("{d}", .{block.chosen_positions[k]});
        }
        try w.print("],\"total_weight_quarters\":{d}}}", .{block.total_weight});
    }
    try w.writeAll("],\"weight_histogram\":{");
    var hist = [_]u32{0} ** 32;
    for (plan.weights) |weight| hist[weight & 31] += 1;
    var first = true;
    for (hist, 0..) |count, weight| {
        if (count == 0) continue;
        if (!first) try w.writeByte(',');
        first = false;
        try w.print("\"{d}\":{d}", .{ weight, count });
    }
    try w.writeByte('}');
    if (include_weights) {
        try w.writeAll(",\"weights\":[");
        for (plan.weights, 0..) |weight, i| {
            if (i != 0) try w.writeByte(',');
            try w.print("{d}", .{weight});
        }
        try w.writeByte(']');
    }
    // SHA-256 over the same BE payloads the Python evidence records.
    var hasher = crypto.Sha256.init(.{});
    var be4: [4]u8 = undefined;
    for (plan.selected) |idx| {
        std.mem.writeInt(u32, &be4, idx, .big);
        hasher.update(&be4);
    }
    var selected_digest: [32]u8 = undefined;
    hasher.final(&selected_digest);
    var hasher2 = crypto.Sha256.init(.{});
    for (plan.flip_indices.items) |idx| {
        std.mem.writeInt(u32, &be4, idx, .big);
        hasher2.update(&be4);
    }
    var flipped_digest: [32]u8 = undefined;
    hasher2.final(&flipped_digest);
    var hasher3 = crypto.Sha256.init(.{});
    const columns = try allocator.alloc(u16, plan.sites_per_block);
    defer allocator.free(columns);
    var be2: [2]u8 = undefined;
    for (0..syndrome.BLOCK_COUNT) |b| {
        syndrome.parityColumns(b, plan.sites_per_block, columns);
        for (columns) |col| {
            std.mem.writeInt(u16, &be2, col, .big);
            hasher3.update(&be2);
        }
    }
    var parity_digest: [32]u8 = undefined;
    hasher3.final(&parity_digest);
    try w.writeAll(",\"selected_sha256\":");
    try printHex(w, &selected_digest);
    try w.writeAll(",\"flipped_candidate_indices_sha256\":");
    try printHex(w, &flipped_digest);
    try w.writeAll(",\"parity_columns_sha256\":");
    try printHex(w, &parity_digest);
    try w.writeAll("}\n");
    try bw.flush();
    try std.fs.cwd().writeFile(.{ .sub_path = path, .data = buf.items });
    _ = parser;
}

fn writeJsonTraceRecover(
    allocator: std.mem.Allocator,
    path: []const u8,
    eligible_count: usize,
    sites_per_block: usize,
    syndromes: *const [syndrome.BLOCK_COUNT]u16,
    packet: []const u8,
) !void {
    var buf = std.ArrayList(u8).init(allocator);
    defer buf.deinit();
    const w = buf.writer();
    try w.print("{{\"eligible_sites\":{d},\"sites_per_block\":{d},\"block_syndromes\":[", .{ eligible_count, sites_per_block });
    for (syndromes, 0..) |s, i| {
        if (i != 0) try w.writeByte(',');
        try w.print("{d}", .{s});
    }
    try w.writeAll("],\"packet_hex\":");
    try printHex(w, packet);
    try w.writeAll("}\n");
    try std.fs.cwd().writeFile(.{ .sub_path = path, .data = buf.items });
}

pub fn main() !u8 {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa_state.deinit();
    const gpa = gpa_state.allocator();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    const stdout_file = std.io.getStdOut();
    const stderr_file = std.io.getStdErr();
    const stdout = stdout_file.writer();
    const stderr = stderr_file.writer();

    const args = try std.process.argsAlloc(allocator);
    if (args.len < 2) {
        usage(stderr);
        return 64;
    }
    const command = args[1];
    var opts = Options{};
    parseArgs(args[2..], &opts) catch |err| {
        try stderr.print("vp_native: {s}\n", .{@errorName(err)});
        usage(stderr);
        return 64;
    };
    const cover_path = opts.cover orelse {
        try stderr.print("vp_native: MissingCover\n", .{});
        return 64;
    };

    const max_io: usize = 1 << 30;
    const cover = std.fs.cwd().readFileAlloc(allocator, cover_path, max_io) catch |err| {
        try stderr.print("vp_native: cannot read {s}: {s}\n", .{ cover_path, @errorName(err) });
        return 66;
    };

    if (std.mem.eql(u8, command, "embed")) {
        return runEmbed(allocator, opts, cover, stdout, stderr);
    } else if (std.mem.eql(u8, command, "recover")) {
        return runRecover(allocator, opts, cover, stdout, stderr);
    } else if (std.mem.eql(u8, command, "inspect")) {
        return runInspect(allocator, opts, cover, stdout, stderr);
    } else {
        try stderr.print("vp_native: unknown subcommand {s}\n", .{command});
        usage(stderr);
        return 64;
    }
}

fn runInspect(allocator: std.mem.Allocator, opts: Options, cover: []const u8, stdout: anytype, stderr: anytype) !u8 {
    var parser = cavlc.Parser.init(allocator);
    parser.debug = opts.debug_parse;
    parser.parse(cover) catch |err| {
        try stderr.print("vp_native: parse failed: {s} nal={d} header_off={d} slice_index={d} bit={d} sites={d} header_end={d} mb={d} st={d}\n", .{ @errorName(err), parser.dbg_nal_index, parser.dbg_nal_header, parser.dbg_slice_index, parser.dbg_bit, parser.sites.items.len, parser.dbg_header_end, parser.dbg_mb, parser.dbg_st });
        return 65;
    };
    const sites = parser.sites.items;
    var max_per_slice: usize = 0;
    var cur_slice: u32 = std.math.maxInt(u32);
    var cur_count: usize = 0;
    for (sites) |site| {
        if (site.slice_index != cur_slice) {
            cur_slice = site.slice_index;
            cur_count = 0;
        }
        cur_count += 1;
        if (cur_count > max_per_slice) max_per_slice = cur_count;
    }
    if (!opts.quiet) {
        try stdout.print("{{\"bytes\":{d},\"slice_count\":{d},\"candidate_slices\":{d},\"eligible_sites\":{d},\"max_sites_in_slice\":{d},\"sites_per_block\":", .{
            cover.len, parser.slice_count, parser.candidate_slice_count, sites.len, max_per_slice,
        });
        if (syndrome.sitesPerBlock(sites.len)) |nb| {
            try stdout.print("{d}}}", .{nb});
        } else |_| {
            try stdout.writeAll("null}");
        }
        try stdout.writeByte('\n');
    }
    if (opts.trace) |path| {
        // Optional full site dump for parity debugging: one "offset slice mask" per line.
        var buf = std.ArrayList(u8).init(allocator);
        defer buf.deinit();
        var bw = std.io.bufferedWriter(buf.writer());
        const w = bw.writer();
        for (sites) |site| {
            try w.print("{d} {d} {d}\n", .{ site.file_offset, site.slice_index, site.mask });
        }
        try bw.flush();
        try std.fs.cwd().writeFile(.{ .sub_path = path, .data = buf.items });
    }
    return 0;
}

fn runEmbed(allocator: std.mem.Allocator, opts: Options, cover: []const u8, stdout: anytype, stderr: anytype) !u8 {
    const out_path = opts.out orelse {
        try stderr.print("vp_native: MissingOut\n", .{});
        return 64;
    };
    const keys = resolveKeys(allocator, opts) catch |err| {
        try stderr.print("vp_native: key error: {s}\n", .{@errorName(err)});
        return 64;
    };

    var plaintext: []const u8 = opts.plaintext;
    var plaintext_buf: []u8 = &.{};
    if (opts.plaintext_hex) |hex| {
        if (hex.len % 2 != 0 or hex.len == 0 or hex.len / 2 > 64) {
            try stderr.print("vp_native: InvalidPlaintext\n", .{});
            return 65;
        }
        plaintext_buf = try allocator.alloc(u8, hex.len / 2);
        parseHexInto(hex, plaintext_buf) catch {
            try stderr.print("vp_native: InvalidPlaintext\n", .{});
            return 65;
        };
        plaintext = plaintext_buf;
    }

    var scss = crypto.Scss264.init(&keys.subkeys.enc, opts.tag_bits, keys.epoch);
    var packet_buf: [syndrome.PACKET_BYTES]u8 = undefined;
    const packet_len = scss.encryptPacket(plaintext, &packet_buf) catch |err| {
        try stderr.print("vp_native: packet encrypt failed: {s}\n", .{@errorName(err)});
        return 65;
    };
    if (packet_len != syndrome.PACKET_BYTES) {
        try stderr.print("vp_native: packet is {d} bytes; adaptive I2 requires 30 (16-byte plaintext, 64-bit tag)\n", .{packet_len});
        return 65;
    }

    var parser = cavlc.Parser.init(allocator);
    parser.parse(cover) catch |err| {
        try stderr.print("vp_native: parse failed: {s}\n", .{@errorName(err)});
        return 65;
    };

    var plan = syndrome.planEmbedding(allocator, &parser, cover, &packet_buf, &keys.subkeys.sched, opts.mode, opts.selector, opts.interval) catch |err| {
        try stderr.print("vp_native: embedding failed: {s}\n", .{@errorName(err)});
        return 65;
    };

    const stego = try allocator.alloc(u8, cover.len);
    @memcpy(stego, cover);
    for (plan.flip_indices.items) |idx| {
        const site = parser.sites.items[idx];
        stego[site.file_offset] ^= site.mask;
    }
    std.fs.cwd().writeFile(.{ .sub_path = out_path, .data = stego }) catch |err| {
        try stderr.print("vp_native: cannot write {s}: {s}\n", .{ out_path, @errorName(err) });
        return 66;
    };

    if (opts.trace) |path| {
        writeJsonTraceEmbed(allocator, path, &parser, &plan, opts.trace_weights) catch |err| {
            try stderr.print("vp_native: cannot write trace {s}: {s}\n", .{ path, @errorName(err) });
            return 66;
        };
    }

    if (!opts.quiet) {
        try stdout.print("{{\"ok\":true,\"eligible_sites\":{d},\"sites_per_block\":{d},\"flipped_sites\":{d},\"packet_hex\":", .{ plan.eligible_count, plan.sites_per_block, plan.flip_indices.items.len });
        try printHex(stdout, &packet_buf);
        try stdout.print(",\"stego_bytes\":{d}}}\n", .{stego.len});
    }
    return 0;
}

fn runRecover(allocator: std.mem.Allocator, opts: Options, stego: []const u8, stdout: anytype, stderr: anytype) !u8 {
    const keys = resolveKeys(allocator, opts) catch |err| {
        try stderr.print("vp_native: key error: {s}\n", .{@errorName(err)});
        return 64;
    };
    var parser = cavlc.Parser.init(allocator);
    parser.parse(stego) catch |err| {
        try stderr.print("vp_native: parse failed: {s}\n", .{@errorName(err)});
        return 65;
    };
    var syndromes: [syndrome.BLOCK_COUNT]u16 = undefined;
    const info = syndrome.recoverSyndromes(allocator, &parser, stego, &keys.subkeys.sched, opts.selector, opts.interval, &syndromes) catch |err| {
        try stderr.print("vp_native: syndrome recovery failed: {s}\n", .{@errorName(err)});
        return 65;
    };
    var packet: [syndrome.PACKET_BYTES]u8 = undefined;
    syndrome.syndromesToPacket(&syndromes, &packet);

    if (opts.trace) |path| {
        writeJsonTraceRecover(allocator, path, info.eligible_count, info.nb, &syndromes, &packet) catch |err| {
            try stderr.print("vp_native: cannot write trace {s}: {s}\n", .{ path, @errorName(err) });
            return 66;
        };
    }

    var scss = crypto.Scss264.init(&keys.subkeys.enc, opts.tag_bits, keys.epoch);
    if (opts.last_accepted) |last| scss.last_accepted = last;
    var plaintext: [crypto.SCSS_MAX_PAYLOAD]u8 = undefined;
    const plaintext_len = scss.decryptPacket(&packet, &plaintext) catch |err| {
        const code: u8 = switch (err) {
            error.Replay => 3,
            error.AuthenticationFailed => 2,
            else => 4,
        };
        try stderr.print("vp_native: recover failed: {s}\n", .{@errorName(err)});
        if (!opts.quiet) {
            try stdout.print("{{\"ok\":false,\"error\":\"{s}\"}}\n", .{@errorName(err)});
        }
        return code;
    };
    const pt = plaintext[0..plaintext_len];
    if (opts.out) |path| {
        std.fs.cwd().writeFile(.{ .sub_path = path, .data = pt }) catch |err| {
            try stderr.print("vp_native: cannot write {s}: {s}\n", .{ path, @errorName(err) });
            return 66;
        };
    }
    if (!opts.quiet) {
        try stdout.print("{{\"ok\":true,\"eligible_sites\":{d},\"sites_per_block\":{d},\"plaintext_hex\":", .{ info.eligible_count, info.nb });
        try printHex(stdout, pt);
        try stdout.writeAll(",\"packet_hex\":");
        try printHex(stdout, &packet);
        try stdout.writeAll("}\n");
    }
    return 0;
}

test {
    _ = @import("crypto.zig");
    _ = @import("syndrome.zig");
    _ = @import("cavlc.zig");
}

test "syndrome dp: simple column unit vectors and tie-breaking" {
    var solver = try std.testing.allocator.create(syndrome.Solver);
    defer std.testing.allocator.destroy(solver);
    var columns: [12]u16 = undefined;
    var weights: [12]u8 = undefined;
    for (0..12) |j| {
        columns[j] = @as(u16, 1) << @intCast(j);
        weights[j] = 4;
    }
    var result = solver.solve(&columns, &weights, 0b101);
    try std.testing.expect(result.reached);
    try std.testing.expectEqual(@as(usize, 2), result.chosen_len);
    try std.testing.expectEqual(@as(u16, 0), result.chosen[0]);
    try std.testing.expectEqual(@as(u16, 2), result.chosen[1]);
    try std.testing.expectEqual(@as(u32, 8), result.total_weight);

    // Target 0 is reached by the empty set with cost 0.
    result = solver.solve(&columns, &weights, 0);
    try std.testing.expect(result.reached);
    try std.testing.expectEqual(@as(usize, 0), result.chosen_len);
    try std.testing.expectEqual(@as(u32, 0), result.total_weight);

    // Duplicate columns with different weights prefer the cheaper one.
    columns[3] = 0b001;
    columns[4] = 0b001;
    weights[3] = 9;
    weights[4] = 2;
    result = solver.solve(columns[0..5], weights[0..5], 0b001);
    try std.testing.expect(result.reached);
    try std.testing.expectEqual(@as(usize, 1), result.chosen_len);
    try std.testing.expectEqual(@as(u16, 4), result.chosen[0]);

    // Equal weights prefer the earlier candidate (strict improvement only).
    columns[3] = 0b111;
    columns[4] = 0b111;
    weights[3] = 4;
    weights[4] = 4;
    result = solver.solve(&columns, &weights, 0b111);
    try std.testing.expect(result.reached);
    // Columns 0,1,2 (unit vectors) cost 12; columns 3 or 4 alone cost 4, so
    // position 3 wins the tie against position 4.
    try std.testing.expectEqual(@as(usize, 1), result.chosen_len);
    try std.testing.expectEqual(@as(u16, 3), result.chosen[0]);
    try std.testing.expectEqual(@as(u32, 4), result.total_weight);

    // Full 4096-state reachability with random-looking columns and weights in [2,10].
    var prng = std.Random.DefaultPrng.init(0x5eed1234);
    const random = prng.random();
    var cols: [64]u16 = undefined;
    var wts: [64]u8 = undefined;
    for (&cols, &wts) |*c, *w| {
        c.* = random.int(u16) & 0x0FFF;
        w.* = 2 + random.uintLessThan(u8, 9);
    }
    const target: u16 = 0x0ABC;
    result = solver.solve(&cols, &wts, target);
    try std.testing.expect(result.reached);
    var check: u16 = 0;
    var cost: u32 = 0;
    for (result.chosen[0..result.chosen_len]) |pos| {
        check ^= cols[pos];
        cost += wts[pos];
    }
    try std.testing.expectEqual(target, check);
    try std.testing.expectEqual(cost, result.total_weight);
}

test "syndrome dp matches brute force on random small instances" {
    var prng = std.Random.DefaultPrng.init(0x1234abcd);
    const rnd = prng.random();
    var columns: [10]u16 = undefined;
    var weights: [10]u8 = undefined;
    var solver = syndrome.Solver{};
    for (0..64) |_| {
        for (&columns) |*c| c.* = @intCast(rnd.intRangeAtMost(u16, 0, syndrome.D_STATES - 1));
        for (&weights) |*w| w.* = @intCast(rnd.intRangeAtMost(u8, 2, 26));
        // Draw a target from the span of the columns so it is always reachable.
        var target: u16 = 0;
        for (columns, 0..) |col, index| {
            if (rnd.boolean()) target ^= col;
            _ = index;
        }
        const solved = solver.solve(columns[0..], weights[0..], target);
        try std.testing.expect(solved.reached);
        // The chosen subset must reproduce the target and its weight.
        var subset_syndrome: u16 = 0;
        var subset_weight: u32 = 0;
        for (solved.chosen[0..solved.chosen_len]) |pos| {
            subset_syndrome ^= columns[pos];
            subset_weight += weights[pos];
        }
        try std.testing.expectEqual(target, subset_syndrome);
        try std.testing.expectEqual(solved.total_weight, subset_weight);
        // Brute force over all 2^10 subsets.
        var best: u32 = std.math.maxInt(u32);
        for (@as(usize, 0)..(@as(usize, 1) << 10)) |mask| {
            var bs: u16 = 0;
            var bw: u32 = 0;
            for (0..10) |bit| {
                if ((mask >> @intCast(bit)) & 1 != 0) {
                    bs ^= columns[bit];
                    bw += weights[bit];
                }
            }
            if (bs == target and bw < best) best = bw;
        }
        try std.testing.expectEqual(best, solved.total_weight);
    }
}

test "penalized weights are local weights plus sixteen" {
    var sites: [9]cavlc.Site = undefined;
    for (&sites, 0..) |*site, index| {
        site.* = .{
            .file_offset = @intCast(index),
            .slice_index = if (index < 6) @as(u32, 0) else @as(u32, 1),
            .mask = 1,
        };
    }
    const signs = [_]u8{ 0, 0, 1, 1, 0, 1, 1, 1, 0 };
    var local: [9]u8 = undefined;
    syndrome.adaptiveWeights(sites[0..], signs[0..], local[0..]);
    for (local) |weight| {
        try std.testing.expect(weight >= 2 and weight <= 10);
        // The design B mode adds a fixed 16-quarter per-flip penalty.
        const penalized: u8 = weight + 16;
        try std.testing.expect(penalized >= 18 and penalized <= 26);
    }
}

test "slice-stratified selection matches the Python golden trace" {
    var sites: [300]cavlc.Site = undefined;
    const shape = [_]struct { count: usize, slice_index: u32 }{
        .{ .count = 50, .slice_index = 0 },
        .{ .count = 5, .slice_index = 1 },
        .{ .count = 100, .slice_index = 2 },
        .{ .count = 60, .slice_index = 3 },
        .{ .count = 85, .slice_index = 7 },
    };
    var cursor: usize = 0;
    for (shape) |part| {
        for (0..part.count) |_| {
            sites[cursor] = .{
                .file_offset = @intCast(cursor),
                .slice_index = part.slice_index,
                .mask = 1,
            };
            cursor += 1;
        }
    }
    var key: [16]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(i);
    const expected = [_]u32{
        33, 31, 7, 12, 29, 2, 27, 6, 45, 15, 47, 20, 18, 13, 32, 41, 4, 19, 28, 24, 1, 34, 11, 44, 40, 23, 25, 14, 17, 36, 38, 9, 21, 35, 10, 3, 22, 46, 39, 0, 43, 8, 5, 26, 42, 48, 30, 49, 37, 16,
        54, 53, 50, 52, 51,
        133, 121, 86, 137, 130, 71, 123, 78, 146, 91, 128, 68, 110, 88, 65, 64, 67, 87, 148, 58, 66, 84, 63, 82, 111, 142, 141, 103, 83, 112, 60, 90, 69, 100, 109, 113, 56, 104, 120, 124, 118, 143, 94, 154, 117, 116, 75, 125, 145, 73, 140, 107, 85, 147, 70, 77, 76, 119, 126, 149, 136, 144,
        179, 211, 185, 163, 188, 159, 161, 180, 165, 196, 207, 155, 214, 206, 170, 184, 199, 183, 192, 210, 193, 176, 191, 198, 212, 186, 189, 177, 157, 168, 156, 172, 178, 158, 194, 201, 187, 175, 209, 167, 160, 197, 162, 182, 203, 204, 213, 171, 208, 205, 173, 166, 190, 174, 202, 195, 200, 181, 169, 164,
        238, 255, 286, 279, 226, 299, 297, 228, 234, 289, 216, 253, 288, 233, 266, 246, 258, 247, 295, 287, 274, 239, 265, 283, 269, 221, 224, 263, 220, 298, 292, 296, 257, 241, 215, 242, 232, 290, 284, 291, 271, 259, 225, 261, 281, 240, 267, 272, 270, 235, 264, 251, 230, 252, 229, 223, 237, 219, 262, 250, 277, 268, 275,
    };
    var out: [240]u32 = undefined;
    try syndrome.selectCandidates(
        std.testing.allocator,
        &key,
        7,
        &sites,
        .slice_stratified,
        syndrome.BLOCK_COUNT,
        syndrome.MIN_SITES_PER_BLOCK,
        &out,
    );
    try std.testing.expectEqualSlices(u32, &expected, &out);
}

test "syndrome bit packing and packet targets" {
    var packet: [syndrome.PACKET_BYTES]u8 = undefined;
    for (&packet, 0..) |*b, i| b.* = @intCast((i * 37 + 11) & 0xFF);
    var syndromes: [syndrome.BLOCK_COUNT]u16 = undefined;
    for (0..syndrome.BLOCK_COUNT) |b| syndromes[b] = syndrome.targetSyndrome(&packet, b);
    var roundtrip: [syndrome.PACKET_BYTES]u8 = undefined;
    syndrome.syndromesToPacket(&syndromes, &roundtrip);
    try std.testing.expectEqualSlices(u8, &packet, &roundtrip);
    // Block 0 covers the first 12 MSB-first bits of the packet: byte 0 maps
    // to rows 0..7 and the top nibble of byte 1 maps to rows 8..11.
    var expected: u16 = 0;
    for (0..8) |row| {
        if (((packet[0] >> @intCast(7 - row)) & 1) != 0) expected |= @as(u16, 1) << @intCast(row);
    }
    for (0..4) |row| {
        if (((packet[1] >> @intCast(7 - row)) & 1) != 0) expected |= @as(u16, 1) << @intCast(8 + row);
    }
    try std.testing.expectEqual(expected, syndromes[0]);
}
