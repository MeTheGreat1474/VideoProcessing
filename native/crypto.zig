//! SCSS-264 cryptography for the native I2 core.
//!
//! - SHA-256 / HMAC-SHA-256 / HKDF-SHA-256 (via Zig std.crypto; no Python)
//! - Ascon-AEAD128 per NIST SP 800-232 (August 2025), matching
//!   src/videoprocessing/crypto/ascon_aead128.py bit for bit
//! - SCSS-264 packet framing, nonce construction, tag profile and replay rules
//!   matching src/videoprocessing/crypto/scss264.py

const std = @import("std");

pub const Sha256 = std.crypto.hash.sha2.Sha256;
pub const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const KEY_BYTES = 16;

pub fn hmacParts(out: *[32]u8, key: []const u8, parts: []const []const u8) void {
    var h = HmacSha256.init(key);
    for (parts) |p| h.update(p);
    h.final(out);
}

pub fn sha256Parts(out: *[32]u8, parts: []const []const u8) void {
    var h = Sha256.init(.{});
    for (parts) |p| h.update(p);
    h.final(out);
}

pub fn sha256OneShot(data: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(data, &out, .{});
    return out;
}

fn loadLe64(bytes: []const u8) u64 {
    var v: u64 = 0;
    var i: usize = bytes.len;
    while (i > 0) {
        i -= 1;
        v = (v << 8) | @as(u64, bytes[i]);
    }
    return v;
}

fn storeLe64(out: []u8, value: u64) void {
    std.mem.writeInt(u64, out[0..8], value, .little);
}

// ---------------------------------------------------------------------------
// HKDF-SHA-256 (RFC 5869) and project key schedule
// ---------------------------------------------------------------------------

pub fn hkdfSha256(salt: []const u8, ikm: []const u8, info: []const u8, out: []u8) void {
    var prk: [32]u8 = undefined;
    hmacParts(&prk, salt, &.{ikm});
    var t: [32]u8 = undefined;
    var t_len: usize = 0;
    var produced: usize = 0;
    var counter: u8 = 1;
    while (produced < out.len) {
        var h = HmacSha256.init(&prk);
        if (t_len > 0) h.update(t[0..t_len]);
        h.update(info);
        h.update(&.{counter});
        h.final(&t);
        t_len = t.len;
        const take = @min(t.len, out.len - produced);
        @memcpy(out[produced .. produced + take], t[0..take]);
        produced += take;
        counter +%= 1;
    }
}

pub const Subkeys = struct { enc: [16]u8, sched: [16]u8 };

pub fn deriveSubkeys(master: *const [16]u8) Subkeys {
    var out: Subkeys = undefined;
    hkdfSha256("SCSS-264/v1/hkdf-salt", master, "SCSS-264/v1/K_enc", &out.enc);
    hkdfSha256("SCSS-264/v1/hkdf-salt", master, "SCSS-264/v1/K_sched", &out.sched);
    return out;
}

pub const ClipKeys = struct { master: [16]u8, epoch: u64, subkeys: Subkeys };

/// Reproduces generate_i2_adaptive.py's deterministic US-ASCII clip keys:
///   domain = "SCSS-264/I2-adaptive/v1/{clip}/{profile}"
///   master = SHA256(domain || "|master-key")[:16]
///   epoch  = LE64(SHA256(domain || "|epoch")[:8])
pub fn deriveClipKeys(allocator: std.mem.Allocator, clip: []const u8, profile: []const u8) !ClipKeys {
    const domain = try std.fmt.allocPrint(allocator, "SCSS-264/I2-adaptive/v1/{s}/{s}", .{ clip, profile });
    defer allocator.free(domain);
    var master_digest: [32]u8 = undefined;
    sha256Parts(&master_digest, &.{ domain, "|master-key" });
    var epoch_digest: [32]u8 = undefined;
    sha256Parts(&epoch_digest, &.{ domain, "|epoch" });
    var keys: ClipKeys = undefined;
    @memcpy(&keys.master, master_digest[0..16]);
    keys.epoch = std.mem.readInt(u64, epoch_digest[0..8], .little);
    keys.subkeys = deriveSubkeys(&keys.master);
    return keys;
}

// ---------------------------------------------------------------------------
// Ascon-AEAD128 (NIST SP 800-232)
// ---------------------------------------------------------------------------

const ASCON_IV: u64 = 0x00001000808C0001;
const ASCON_RC = [12]u64{
    0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B,
};
const RATE_BYTES: usize = 16;
const P8_START: usize = 4;

inline fn ror64(v: u64, comptime n: u6) u64 {
    return std.math.rotr(u64, v, n);
}

fn asconPermute(state: *[5]u64, round_start: usize) void {
    var x0 = state[0];
    var x1 = state[1];
    var x2 = state[2];
    var x3 = state[3];
    var x4 = state[4];
    var r: usize = round_start;
    while (r < 12) : (r += 1) {
        x2 ^= ASCON_RC[r];
        x0 ^= x4;
        x4 ^= x3;
        x2 ^= x1;

        const t0 = x0 ^ (~x1 & x2);
        const t1 = x1 ^ (~x2 & x3);
        const t2 = x2 ^ (~x3 & x4);
        const t3 = x3 ^ (~x4 & x0);
        const t4 = x4 ^ (~x0 & x1);

        const v1 = t1 ^ t0;
        const v0 = t0 ^ t4;
        const v3 = t3 ^ t2;
        const v2 = ~t2;

        x0 = v0 ^ ror64(v0, 19) ^ ror64(v0, 28);
        x1 = v1 ^ ror64(v1, 61) ^ ror64(v1, 39);
        x2 = v2 ^ ror64(v2, 1) ^ ror64(v2, 6);
        x3 = v3 ^ ror64(v3, 10) ^ ror64(v3, 17);
        x4 = t4 ^ ror64(t4, 7) ^ ror64(t4, 41);
    }
    state[0] = x0;
    state[1] = x1;
    state[2] = x2;
    state[3] = x3;
    state[4] = x4;
}

fn asconInitialise(key: *const [16]u8, nonce: *const [16]u8) [5]u64 {
    const k0 = loadLe64(key[0..8]);
    const k1 = loadLe64(key[8..16]);
    var state = [5]u64{
        ASCON_IV,
        k0,
        k1,
        loadLe64(nonce[0..8]),
        loadLe64(nonce[8..16]),
    };
    asconPermute(&state, 0);
    state[3] ^= k0;
    state[4] ^= k1;
    return state;
}

fn xorPaddedRate(state: *[5]u64, remainder: []const u8) void {
    state[0] ^= loadLe64(remainder[0..@min(8, remainder.len)]);
    if (remainder.len >= 8) {
        const high = remainder[8..];
        state[1] ^= loadLe64(high) ^ (@as(u64, 1) << @intCast(8 * high.len));
    } else {
        state[0] ^= @as(u64, 1) << @intCast(8 * remainder.len);
    }
}

fn absorbAssociatedData(state: *[5]u64, ad: []const u8) void {
    if (ad.len == 0) return;
    var pos: usize = 0;
    while (ad.len - pos >= RATE_BYTES) {
        state[0] ^= loadLe64(ad[pos .. pos + 8]);
        state[1] ^= loadLe64(ad[pos + 8 .. pos + 16]);
        asconPermute(state, P8_START);
        pos += RATE_BYTES;
    }
    xorPaddedRate(state, ad[pos..]);
    asconPermute(state, P8_START);
}

fn asconFinalise(state: *[5]u64, key: *const [16]u8) [16]u8 {
    const k0 = loadLe64(key[0..8]);
    const k1 = loadLe64(key[8..16]);
    state[2] ^= k0;
    state[3] ^= k1;
    asconPermute(state, 0);
    state[3] ^= k0;
    state[4] ^= k1;
    var tag: [16]u8 = undefined;
    storeLe64(tag[0..8], state[3]);
    storeLe64(tag[8..16], state[4]);
    return tag;
}

/// Encrypts `plaintext` into `ciphertext` (same length) and returns the full
/// 128-bit tag. `ciphertext` must not alias `plaintext`.
pub fn asconEncrypt(
    key: *const [16]u8,
    nonce: *const [16]u8,
    plaintext: []const u8,
    associated_data: []const u8,
    ciphertext: []u8,
) [16]u8 {
    std.debug.assert(ciphertext.len == plaintext.len);
    var state = asconInitialise(key, nonce);
    absorbAssociatedData(&state, associated_data);
    state[4] ^= @as(u64, 1) << 63;

    var pos: usize = 0;
    while (plaintext.len - pos >= RATE_BYTES) : (pos += RATE_BYTES) {
        state[0] ^= loadLe64(plaintext[pos .. pos + 8]);
        state[1] ^= loadLe64(plaintext[pos + 8 .. pos + 16]);
        storeLe64(ciphertext[pos .. pos + 8], state[0]);
        storeLe64(ciphertext[pos + 8 .. pos + 16], state[1]);
        asconPermute(&state, P8_START);
    }
    const remainder = plaintext[pos..];
    xorPaddedRate(&state, remainder);
    const low_len = @min(8, remainder.len);
    var s0: [8]u8 = undefined;
    storeLe64(&s0, state[0]);
    @memcpy(ciphertext[pos .. pos + low_len], s0[0..low_len]);
    if (remainder.len > 8) {
        const high_len = remainder.len - 8;
        var s1: [8]u8 = undefined;
        storeLe64(&s1, state[1]);
        @memcpy(ciphertext[pos + 8 .. pos + 8 + high_len], s1[0..high_len]);
    }
    return asconFinalise(&state, key);
}

/// Authenticates and decrypts. Returns true only when the (possibly truncated)
/// tag matches; `plaintext` is written before verification just like the
/// Python reference, which returns plaintext only after verification.
pub fn asconDecrypt(
    key: *const [16]u8,
    nonce: *const [16]u8,
    ciphertext: []const u8,
    tag: []const u8,
    associated_data: []const u8,
    plaintext: []u8,
) bool {
    std.debug.assert(plaintext.len == ciphertext.len);
    var state = asconInitialise(key, nonce);
    absorbAssociatedData(&state, associated_data);
    state[4] ^= @as(u64, 1) << 63;

    var pos: usize = 0;
    while (ciphertext.len - pos >= RATE_BYTES) : (pos += RATE_BYTES) {
        const c0 = loadLe64(ciphertext[pos .. pos + 8]);
        const c1 = loadLe64(ciphertext[pos + 8 .. pos + 16]);
        storeLe64(plaintext[pos .. pos + 8], state[0] ^ c0);
        storeLe64(plaintext[pos + 8 .. pos + 16], state[1] ^ c1);
        state[0] = c0;
        state[1] = c1;
        asconPermute(&state, P8_START);
    }
    const remainder = ciphertext[pos..];
    if (remainder.len > 0) {
        const low_len = @min(8, remainder.len);
        var s0: [8]u8 = undefined;
        storeLe64(&s0, state[0]);
        for (0..low_len) |i| plaintext[pos + i] = s0[i] ^ remainder[i];
        if (remainder.len > 8) {
            const high_len = remainder.len - 8;
            var s1: [8]u8 = undefined;
            storeLe64(&s1, state[1]);
            for (0..high_len) |i| plaintext[pos + 8 + i] = s1[i] ^ remainder[8 + i];
        }
    }
    if (remainder.len >= 8) {
        state[0] = loadLe64(remainder[0..8]);
        const high = remainder[8..];
        const high_mask: u64 = if (high.len == 0) 0 else (@as(u64, 1) << @intCast(8 * high.len)) - 1;
        state[1] = (state[1] & ~high_mask) | loadLe64(high);
        state[1] ^= @as(u64, 1) << @intCast(8 * high.len);
    } else {
        const low_mask: u64 = if (remainder.len == 0) 0 else (@as(u64, 1) << @intCast(8 * remainder.len)) - 1;
        state[0] = (state[0] & ~low_mask) | loadLe64(remainder);
        state[0] ^= @as(u64, 1) << @intCast(8 * remainder.len);
    }

    const expected = asconFinalise(&state, key);
    if (tag.len > expected.len) return false;
    var diff: u8 = 0;
    for (tag, 0..) |b, i| diff |= b ^ expected[i];
    return diff == 0;
}

// ---------------------------------------------------------------------------
// SCSS-264 AEAD packet layer
// ---------------------------------------------------------------------------

pub const SCSS_PROTOCOL_VERSION: u8 = 1;
pub const SCSS_VERSION_FLAG: u8 = 0x10;
pub const SCSS_HEADER_BYTES: usize = 6;
pub const SCSS_MIN_PAYLOAD: usize = 16;
pub const SCSS_MAX_PAYLOAD: usize = 64;
pub const SCSS_MAX_PACKET: usize = SCSS_HEADER_BYTES + SCSS_MAX_PAYLOAD + 16;

pub const ScssError = error{
    PacketFormat,
    TagProfileMismatch,
    Replay,
    AuthenticationFailed,
    CounterExhausted,
};

pub const Scss264 = struct {
    enc_key: [16]u8,
    tag_bytes: usize,
    selector: u8,
    epoch: u64,
    counter: u32 = 0,
    last_accepted: ?u32 = null,

    pub fn init(enc_key: *const [16]u8, tag_bits: u16, epoch: u64) Scss264 {
        return .{
            .enc_key = enc_key.*,
            .tag_bytes = if (tag_bits == 128) 16 else 8,
            .selector = if (tag_bits == 128) 0 else 1,
            .epoch = epoch,
        };
    }

    fn nonceFor(self: *const Scss264, counter: u32) [16]u8 {
        var nonce = [_]u8{0} ** 16;
        std.mem.writeInt(u64, nonce[0..8], self.epoch, .little);
        std.mem.writeInt(u32, nonce[8..12], counter, .little);
        return nonce;
    }

    /// Builds header || ciphertext || tag[0..tag_bytes] and advances the
    /// per-sender counter. Returns the packet length.
    pub fn encryptPacket(self: *Scss264, plaintext: []const u8, out: []u8) ScssError!usize {
        if (plaintext.len < SCSS_MIN_PAYLOAD or plaintext.len > SCSS_MAX_PAYLOAD) return error.PacketFormat;
        const counter = self.counter;
        if (counter == std.math.maxInt(u32)) return error.CounterExhausted;
        const version_flags: u8 = SCSS_VERSION_FLAG | self.selector;
        var header: [SCSS_HEADER_BYTES]u8 = undefined;
        header[0] = version_flags;
        header[1] = @intCast(plaintext.len);
        std.mem.writeInt(u32, header[2..6], counter, .little);
        const nonce = self.nonceFor(counter);
        const packet_len = SCSS_HEADER_BYTES + plaintext.len + self.tag_bytes;
        if (out.len < packet_len) return error.PacketFormat;
        @memcpy(out[0..SCSS_HEADER_BYTES], &header);
        const tag = asconEncrypt(&self.enc_key, &nonce, plaintext, &header, out[SCSS_HEADER_BYTES .. SCSS_HEADER_BYTES + plaintext.len]);
        @memcpy(out[SCSS_HEADER_BYTES + plaintext.len .. packet_len], tag[0..self.tag_bytes]);
        self.counter = counter + 1;
        return packet_len;
    }

    /// Validates framing/replay before authentication, authenticates, and only
    /// then records the accepted counter and reports the plaintext length.
    pub fn decryptPacket(self: *Scss264, packet: []const u8, plaintext: []u8) ScssError!usize {
        if (packet.len < SCSS_HEADER_BYTES) return error.PacketFormat;
        const version_flags = packet[0];
        if ((version_flags >> 4) != SCSS_PROTOCOL_VERSION) return error.PacketFormat;
        if ((version_flags & 0x0E) != 0) return error.PacketFormat;
        const selector: u8 = version_flags & 0x01;
        if (selector != self.selector) return error.TagProfileMismatch;
        const payload_len: usize = packet[1];
        if (payload_len < SCSS_MIN_PAYLOAD or payload_len > SCSS_MAX_PAYLOAD) return error.PacketFormat;
        if (packet.len != SCSS_HEADER_BYTES + payload_len + self.tag_bytes) return error.PacketFormat;
        const counter = std.mem.readInt(u32, packet[2..6], .little);
        if (self.last_accepted) |last| {
            if (counter <= last) return error.Replay;
        }
        if (plaintext.len < payload_len) return error.PacketFormat;
        const nonce = self.nonceFor(counter);
        const ct = packet[SCSS_HEADER_BYTES .. SCSS_HEADER_BYTES + payload_len];
        const tag = packet[SCSS_HEADER_BYTES + payload_len ..];
        if (!asconDecrypt(&self.enc_key, &nonce, ct, tag, packet[0..SCSS_HEADER_BYTES], plaintext[0..payload_len])) {
            return error.AuthenticationFailed;
        }
        self.last_accepted = counter;
        return payload_len;
    }
};
