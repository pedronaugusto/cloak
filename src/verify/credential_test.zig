//! The credential owners' keys and key derivation, checked by the verifier's own signatures and by
//! published vectors.
const std = @import("std");
const expect = @import("shakedown").expect;
const Rsa = @import("../credentials/Rsa.zig");
const Sign = @import("../credentials/Sign.zig");
const signature = @import("signature.zig");
const Algorithm = @import("../certificate/Algorithm.zig");
const Kdf = @import("../credentials/Kdf.zig");
const EdKey = @import("../credentials/EdKey.zig");
const testdata = @import("testdata");
test "a key with composite factors releases no wrong signature" {
    // Its numbers agree (n = pq, the CRT congruences) but p and q are not prime: the parse
    // checks agreement, and the private operation refuses any signature the public key rejects.
    var material: Rsa.Key = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&material));
    Rsa.parse(testdata.file("verify/fixtures/rsa-composite.der"), &material) catch |err| {
        // The kernel may refuse the shape outright; that releases nothing either.
        return expect.equal(error.UnsupportedKey, err);
    };
    const public: Algorithm.PublicKey = .{ .rsa = .{ .modulus = material.n[0..material.size], .exponent = material.e[0..material.exponent_size] } };
    var released: usize = 0;
    for (0..32) |i| {
        var message: [8]u8 = undefined;
        std.mem.writeInt(u64, &message, i, .big);
        var noise: [Sign.rsa.noise_length]u8 = @splat(@truncate(i));
        var out: [Sign.max_signature]u8 = undefined;
        const made = Sign.rsa.pkcs1(std.crypto.hash.sha2.Sha256, &material.crt, &message, &noise, &out) catch |err| {
            try expect.equal(error.SigningFailed, err);
            continue;
        };
        released += 1;
        try signature.verify(public, .{ .rsa = .sha256 }, &message, made);
    }
    // A failed check prints counts only, never prepared private material.
    try std.testing.expect(released <= 32);
}

test "an Ed25519 seed expands to the public key of RFC 8032's vector" {
    // RFC 8032 7.1's first vector: a published seed, nothing to erase.
    var seed: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&seed, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    var key: [64]u8 = undefined;
    EdKey.create(&seed, &key);
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    try expect.equalSlices(u8, &seed, key[0..32]);
    try expect.equalSlices(u8, &expected, key[32..64]);
}

test "PBKDF2 takes a password longer than a block, with every hash, and gives part of a block" {
    // Synthetic public inputs only: the std oracle does not promise scratch erasure.
    const password: [200]u8 = @splat(0x61);
    inline for (.{ std.crypto.hash.Sha1, std.crypto.hash.sha2.Sha256, std.crypto.hash.sha2.Sha384, std.crypto.hash.sha2.Sha512 }, .{ std.crypto.auth.hmac.HmacSha1, std.crypto.auth.hmac.sha2.HmacSha256, std.crypto.auth.hmac.sha2.HmacSha384, std.crypto.auth.hmac.sha2.HmacSha512 }) |Hash, Hmac| {
        for ([_]usize{ 1, 19, 20, 21, 31, 32 }) |length| {
            var owned: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &owned);
            var reference: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &reference);
            try Kdf.derive(Hash, owned[0..length], &password, "salt\x00bound", 17);
            try std.crypto.pwhash.pbkdf2(reference[0..length], &password, "salt\x00bound", 17, Hmac);
            try std.testing.expect(std.mem.eql(u8, owned[0..length], reference[0..length]));
        }
    }
}
