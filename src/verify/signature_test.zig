const std = @import("std");
const expect = @import("shakedown").expect;
const S = @import("signature.zig");
const testdata = @import("testdata");
test "public Ed25519 signature verifies possession and rejects changed messages" {
    const E = std.crypto.sign.Ed25519;
    const key = try E.KeyPair.generateDeterministic(@splat(19));
    const pk = key.public_key.toBytes();
    const sig = try key.sign("certificate", null);
    const bytes = sig.toBytes();
    try S.verify(.{ .ed25519 = &pk }, .ed25519, "certificate", &bytes);
    try expect.failure(error.InvalidSignature, S.verify(.{ .ed25519 = &pk }, .ed25519, "other", &bytes));
}

test "an Ed25519 verification decodes the key alone, and refuses a commitment of x = 0 whose equation holds" {
    const E = @import("../crypto/edwards25519.zig");
    const work = @import("../crypto/work.zig");
    const one: [32]u8 = .{1} ++ @as([31]u8, @splat(0));
    const zero: [32]u8 = @splat(0);
    const scalar: [32]u8 = @as([31]u8, @splat(0x5a)) ++ .{0x05};
    const r: [32]u8 = @as([31]u8, @splat(0x33)) ++ .{0x07};
    var plain: [32]u8 = undefined;
    E.base(&plain, &scalar);
    // The same key with the point of order 2 added: [k] of it is that point for an odd k.
    var mixed: [32]u8 = undefined;
    E.mulDoubleBasePublic(&mixed, &one, &E.decode(&E.Affine.order_two_encoding).?, &scalar);
    var held = [_]usize{ 0, 0, 0 };
    for (0..64) |i| {
        const message = [_]u8{@truncate(i)};
        inline for (.{ &plain, &plain, &mixed }, .{ null, &E.Affine.identity_encoding, &E.Affine.order_two_encoding }, 0..) |key, commitment, which| {
            var signature: [64]u8 = undefined;
            if (comptime which == 0) E.base(signature[0..32], &r) else signature[0..32].* = commitment.*;
            var wide: [64]u8 = undefined;
            var hash = std.crypto.hash.sha2.Sha512.init(.{});
            hash.update(signature[0..32]);
            hash.update(key);
            hash.update(&message);
            hash.final(&wide);
            const k = E.reduce64(&wide);
            // S = k a + r, or k a: [S]B - [k]A is the commitment, where k is odd for the last.
            signature[32..].* = E.mulAdd(&k, &scalar, if (which == 0) &r else &zero);
            var found: [32]u8 = undefined;
            E.mulDoubleBasePublic(&found, &k, &E.decode(key).?.neg(), signature[32..]);
            if (std.mem.eql(u8, &found, signature[0..32])) {
                held[which] += 1;
                var counts: work.Counts = .{};
                work.observe(&counts);
                defer work.observe(null);
                const verdict = S.verify(.{ .ed25519 = key }, .ed25519, &message, &signature);
                if (which == 0) try verdict else try expect.failure(error.InvalidSignature, verdict);
                try expect.equal(@as(usize, 1), counts.ed25519_decodings);
            }
        }
    }
    // Each equation held, the last for the odd k among 64.
    try expect.equal(@as(usize, 64), held[0]);
    try expect.equal(@as(usize, 64), held[1]);
    try std.testing.expect(held[2] > 8 and held[2] < 56);
}

test "F09 catalogue_rsa_signature_full_encoding (modern public certificate signature vectors including full PSS padding)" {
    const C = @import("../certificate.zig");
    inline for (.{ "p256", "p384", "ed25519", "rsa2048", "rsa3072", "rsa4096", "rsa2048-pss0", "rsa2048-pss32", "rsa2048-pss48", "rsa3072-pss0", "rsa3072-pss32", "rsa3072-pss48", "rsa4096-pss0", "rsa4096-pss32", "rsa4096-pss48" }) |name| {
        const cert = try C.parse(testdata.file("verify/fixtures/vectors/" ++ name ++ ".der"), .{});
        try S.verify(cert.public_key, cert.signature_algorithm, cert.tbs, cert.signature);
        try expect.failure(error.InvalidSignature, S.verify(cert.public_key, cert.signature_algorithm, "altered", cert.signature));
    }
}

test "F08 catalogue_signature_workspace_and_rsa_size (oversized and resized signatures fail before any workspace; the largest supported keys verify)" {
    const C = @import("../certificate.zig");
    var huge: [65536]u8 = @splat(0xff);
    inline for (.{ "rsa4096", "rsa4096-pss32" }) |name| {
        const cert = try C.parse(testdata.file("verify/fixtures/vectors/" ++ name ++ ".der"), .{});
        try S.verify(cert.public_key, cert.signature_algorithm, cert.tbs, cert.signature);
        // The same integer one byte longer: RSA signatures are exactly the modulus's length.
        var longer: [513]u8 = undefined;
        longer[0] = 0;
        @memcpy(longer[1..], cert.signature);
        try expect.failure(error.InvalidSignature, S.verify(cert.public_key, cert.signature_algorithm, cert.tbs, &longer));
        try expect.failure(error.InvalidSignature, S.verify(cert.public_key, cert.signature_algorithm, cert.tbs, cert.signature[1..]));
        try expect.failure(error.InvalidSignature, S.verify(cert.public_key, cert.signature_algorithm, cert.tbs, &huge));
    }
    // An ECDSA signature far larger than any curve's, well formed as DER.
    const p256 = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    try S.verify(p256.public_key, p256.signature_algorithm, p256.tbs, p256.signature);
    const half = (huge.len - 16) / 2;
    huge[0..4].* = .{ 0x30, 0x82, @truncate((2 * (half + 4)) >> 8), @truncate(2 * (half + 4)) };
    for (0..2) |i| {
        const at = 4 + i * (half + 4);
        huge[at..][0..4].* = .{ 0x02, 0x82, @truncate(half >> 8), @truncate(half) };
        huge[at + 4] = 0x01;
    }
    try expect.failure(error.InvalidSignature, S.verify(p256.public_key, p256.signature_algorithm, p256.tbs, huge[0 .. 4 + 2 * (half + 4)]));
}

test "an RSA verification makes its modulus's constants with doublings a word's width past it" {
    const work = @import("../crypto/work.zig");
    const C = @import("../certificate.zig");
    inline for (.{ .{ "rsa2048", 33 }, .{ "rsa3072", 49 }, .{ "rsa4096", 65 } }) |case| {
        const cert = try C.parse(testdata.file("verify/fixtures/vectors/" ++ case[0] ++ ".der"), .{});
        var counts: work.Counts = .{};
        work.observe(&counts);
        defer work.observe(null);
        try S.verify(cert.public_key, cert.signature_algorithm, cert.tbs, cert.signature);
        try expect.equal(@as(usize, case[1]), counts.modulus_doublings);
    }
}

test "a message's digest is refused for the algorithms that sign the message itself" {
    var out: [S.max_digest]u8 = undefined;
    try expect.failure(error.UnsupportedAlgorithm, S.digestOf(.ed25519, "message", &out));
    try expect.failure(error.UnsupportedAlgorithm, S.digestOf(.{ .mldsa = .mldsa65 }, "message", &out));
    try expect.failure(error.UnsupportedAlgorithm, S.digestOf(.{ .unsupported = "\x2a\x03" }, "message", &out));
    try expect.equal(@as(usize, 48), (try S.digestOf(.{ .ecdsa = .sha384 }, "message", &out)).len);
}
