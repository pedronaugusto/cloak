//! How deep std's AES reaches: the stack a kernel running it must erase, for JOSE's
//! constructions (`cipher.zig`). The record kernels (`tls/crypto/Kernels.zig`) build in a module
//! of their own and keep their copy; a test holds the two equal.
const std = @import("std");
const builtin = @import("builtin");
const aegis = @import("aegis");

/// The stack a record or mask kernel reaches, with room (under 2 KiB optimized): every record
/// pays for this scrub, so it is the records' own.
pub const record_depth = if (builtin.optimize == .debug) 32 * 1024 else 4 * 1024;
/// The stack an AES kernel reaches where std runs AES in software (x86_64 without AES-NI and
/// AVX, AArch64 without its AES instructions), with room: the software rounds keep the key
/// schedule and their tables in std's frames, about 19 KiB optimized and 88 KiB in Debug on
/// x86_64 (AES-256-GCM the deepest).
pub const software_depth = if (builtin.optimize == .debug) 128 * 1024 else 32 * 1024;

/// What a kernel running std's AES erases.
pub fn depth() usize {
    return if (std.crypto.core.aes.has_hardware_support) record_depth else software_depth;
}

/// The length CBC gives a message of `length` bytes under PKCS#7 padding, which always adds some.
pub fn cbcLength(length: usize) usize {
    return (length / 16 + 1) * 16;
}

/// CBC encryption with PKCS#7 padding of `m` into `c`, `cbcLength(m.len)` bytes. It authenticates
/// nothing: what calls it does. Run under `scrubbed` at `depth()`, which erases the key's schedule.
pub fn cbcEncrypt(comptime Aes: type, c: []u8, m: []const u8, iv: *const [16]u8, key: *const [Aes.key_bits / 8]u8) void {
    @setRuntimeSafety(true);
    aegis.assert.invariant(c.len == cbcLength(m.len), "a CBC ciphertext buffer is cbcLength(message) bytes");
    const ctx = Aes.initEnc(key.*);
    var previous = iv.*;
    const pad: u8 = @intCast(c.len - m.len); // 1..16, the PKCS#7 count
    var owner: aegis.Secret([16]u8) = .init(undefined);
    defer owner.deinit();
    const block = owner.exposeMut();
    for (0..c.len / 16) |b| {
        for (block, 0..) |*x, k| {
            const at = b * 16 + k;
            x.* = (if (at < m.len) m[at] else pad) ^ previous[k];
        }
        ctx.encrypt(block, block);
        @memcpy(c[b * 16 ..][0..16], block);
        previous = block.*;
    }
}

test "CBC encryption is NIST's, with a block of padding after whole blocks" {
    // SP 800-38A F.2.5, CBC-AES256.Encrypt.
    const key: [32]u8 = .{ 0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4 };
    const iv: [16]u8 = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    const plain: [32]u8 = .{ 0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51 };
    const wanted: [32]u8 = .{ 0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b, 0xfb, 0xd6, 0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb, 0x80, 0x8d, 0x67, 0x9f, 0x77, 0x7b, 0xc6, 0x70, 0x2c, 0x7d };
    var out: [48]u8 = undefined;
    cbcEncrypt(std.crypto.core.aes.Aes256, &out, &plain, &iv, &key);
    try std.testing.expectEqualSlices(u8, &wanted, out[0..32]);
    try std.testing.expectEqual(@as(usize, 16), cbcLength(15));
}
