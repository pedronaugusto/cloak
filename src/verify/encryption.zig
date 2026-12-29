//! Public-key encryption to a parsed key: RSAES-OAEP (RFC 8017 7.1.1), the encoding
//! `crypto/pkcs1.zig`'s and the public operation `crypto/rsa.zig`'s, as signature verification
//! takes it.
//! No private operation here: decryption is `PrivateKey.decrypt`'s.
const std = @import("std");
const builtin = @import("builtin");
const aegis = @import("aegis");
const Secret = aegis.Secret;
const A = @import("../certificate/Algorithm.zig");
const pkcs1 = @import("../crypto/pkcs1.zig");
const kernel = @import("../crypto/rsa.zig");

pub const Error = error{
    /// Not an RSA key, or one restricted to RSASSA-PSS (a signing key).
    UnsupportedAlgorithm,
    /// Not a key RSA signatures would be verified under: 2048 to 4096 bits, an odd exponent of
    /// at least 3, no ROCA fingerprint.
    InvalidPublicKey,
    /// Longer than the key carries: `k - 2 * hLen - 2` bytes for a `k`-byte modulus.
    MessageTooLong,
    /// The seed is not `seedLength(scheme)` bytes.
    InvalidSeed,
};

/// The longest ciphertext: a 4096-bit modulus's length.
pub const max_ciphertext = pkcs1.max_em;

/// How many fresh bytes one encryption under `scheme` draws: OAEP's seed, its hash's length.
pub fn seedLength(scheme: A.Encryption) usize {
    return switch (scheme) {
        .oaep => |oaep| oaep.hash.length(),
    };
}

/// Stack an encryption reaches below its entry, erased when it returns: the message, the seed and
/// the masks made of it as the hashes and the public operation spill them. A test measures it.
const stack: usize = if (builtin.optimize == .debug) 128 * 1024 else 24 * 1024;

/// Encrypts `message` to `key` under `scheme`, `seed` exactly `seedLength(scheme)` fresh bytes.
/// Returns the ciphertext, as long as the modulus, in `out`.
pub fn encrypt(key: A.PublicKey, scheme: A.Encryption, message: []const u8, seed: []const u8, out: *[max_ciphertext]u8) Error![]const u8 {
    return aegis.secret.scrubbed(stack, encryptMessage, .{ key, scheme, message, seed, out });
}

fn encryptMessage(key: A.PublicKey, scheme: A.Encryption, message: []const u8, seed: []const u8, out: *[max_ciphertext]u8) Error![]const u8 {
    @setRuntimeSafety(true);
    const rsa = switch (key) {
        .rsa => |rsa| if (rsa.pss_only) return error.UnsupportedAlgorithm else rsa,
        else => return error.UnsupportedAlgorithm,
    };
    try A.checkRsa(rsa.modulus, rsa.exponent);
    const k = rsa.modulus.len;
    // The encoding holds the message: erased with it.
    var em_owner: Secret([pkcs1.max_em]u8) = .init(undefined);
    defer em_owner.deinit();
    const em = em_owner.exposeMut();
    switch (scheme) {
        .oaep => |oaep| try pkcs1.encode(oaep, message, seed, em[0..k]),
    }
    kernel.public(rsa.modulus, rsa.exponent, em[0..k], out[0..k]) catch |err| switch (err) {
        // checkRsa held the modulus odd and 2048 to 4096 bits, and the exponent nonzero.
        error.InvalidKey => return error.InvalidPublicKey,
        error.OutOfRange => aegis.assert.never("EM's leading byte is zero, so it is below n"),
    };
    return out[0..k];
}

test "an encryption reaches less stack than the depth that erases it" {
    // Any odd modulus that is no fingerprinted one does: the operation is the public one.
    const modulus: [max_ciphertext]u8 = @splat(0xff);
    const key: A.PublicKey = .{ .rsa = .{ .modulus = &modulus, .exponent = "\x01\x00\x01" } };
    const seed: [pkcs1.max_digest]u8 = @splat(0x53);
    var out: [max_ciphertext]u8 = undefined;
    var reached: usize = 0;
    for ([_]pkcs1.Hash{ .sha1, .sha256, .sha384, .sha512 }) |hash| {
        const scheme: A.Encryption = .{ .oaep = .{ .hash = hash, .mgf_hash = hash } };
        _ = try encrypt(key, scheme, "message", seed[0..seedLength(scheme)], &out);
        reached = @max(reached, aegis.secret.stackReach(4 * stack, encryptMessage, .{ key, scheme, "message", seed[0..seedLength(scheme)], &out }));
    }
    try std.testing.expect(reached != 0);
    try std.testing.expect(reached < stack);
}
