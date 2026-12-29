const std = @import("std");
const expect = @import("shakedown").expect;
const A = @import("Algorithm.zig");
const Certificate = @import("Certificate.zig");
const p521 = @import("../crypto/p521.zig");
const testdata = @import("testdata");

test "F24 catalogue_algorithm_identifier_and_empty_point (keys and signature identifiers take exactly their legal parameters; empty and unknown keys are refused)" {
    const p256 = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
    // A zero-byte EC point, a lone point-format byte, and a valid point.
    try expect.failure(error.InvalidPublicKey, A.publicKey("\x30\x18" ++ p256 ++ "\x03\x01\x00"));
    try expect.failure(error.InvalidPublicKey, A.publicKey("\x30\x19" ++ p256 ++ "\x03\x02\x00\x04"));
    const g = std.crypto.ecc.P256.basePoint.toUncompressedSec1();
    _ = try A.publicKey("\x30\x59" ++ p256 ++ "\x03\x42\x00" ++ g);
    // An EC key without its curve, or with an unknown one.
    try std.testing.expect(std.meta.isError(A.publicKey("\x30\x4f\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x03\x42\x00" ++ g)));
    // secp256k1 (1.3.132.0.10), a curve cloak does not take.
    try expect.failure(error.UnsupportedAlgorithm, A.publicKey("\x30\x56\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x42\x00" ++ g));
    // P-521's OID with a P-256-sized point.
    try expect.failure(error.InvalidPublicKey, A.publicKey("\x30\x56\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x23\x03\x42\x00" ++ g));
    // Ed25519: parameters are absent (RFC 8410), so a NULL is refused.
    const ed = (try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(3))).public_key.toBytes();
    _ = try A.publicKey("\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" ++ ed);
    try expect.failure(error.InvalidPublicKey, A.publicKey("\x30\x2c\x30\x07\x06\x03\x2b\x65\x70\x05\x00\x03\x21\x00" ++ ed));
    // An unknown key type.
    try expect.failure(error.UnsupportedAlgorithm, A.publicKey("\x30\x2a\x30\x05\x06\x03\x2b\x65\x71\x03\x21\x00" ++ ed));
    // Signature identifiers: ECDSA and Ed25519 take no parameters, PKCS#1 v1.5 takes NULL or
    // nothing, and RSASSA-PSS needs its parameters.
    try expect.equal(A.Signature{ .ecdsa = .sha256 }, try A.signature("\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02"));
    try expect.failure(error.InvalidDer, A.signature("\x30\x0c\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x05\x00"));
    try expect.failure(error.InvalidDer, A.signature("\x30\x07\x06\x03\x2b\x65\x70\x05\x00"));
    try expect.equal(A.Signature{ .rsa = .sha256 }, try A.signature("\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"));
    try expect.failure(error.InvalidDer, A.signature("\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x04\x00"));
    try expect.failure(error.InvalidDer, A.signature("\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a"));
    // The certificate's outer algorithm must equal the one its signed body names.
    const der = testdata.file("verify/fixtures/vectors/p256.der");
    _ = try Certificate.parse(der, .{});
    var altered = der.*;
    const ecdsa_sha256 = "\x2a\x86\x48\xce\x3d\x04\x03\x02";
    const outer = std.mem.findLast(u8, &altered, ecdsa_sha256).?;
    try std.testing.expect(outer != std.mem.find(u8, &altered, ecdsa_sha256).?);
    altered[outer + ecdsa_sha256.len - 1] = 3; // ecdsa-with-SHA384
    try expect.failure(error.InvalidCertificate, Certificate.parse(&altered, .{}));
}

const pss_oid = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
const sha256 = "\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";
const sha224 = "\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00";
const sha1 = "\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00";
const mgf1_oid = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08";

/// A constructed element of `tag` around `value`, short enough for a length of one byte.
fn tagged(comptime tag: u8, comptime value: []const u8) []const u8 {
    return comptime blk: {
        if (value.len >= 0x80) @compileError("the length takes the long form");
        break :blk &[_]u8{ tag, value.len } ++ value;
    };
}

/// RSASSA-PSS's AlgorithmIdentifier with the parameters' fields given.
fn pss(comptime fields: []const u8) []const u8 {
    return comptime tagged(0x30, pss_oid ++ tagged(0x30, fields));
}

const pss_hash = tagged(0xa0, sha256);
const pss_mask = tagged(0xa1, tagged(0x30, mgf1_oid ++ sha256));
const pss_salt = "\xa2\x03\x02\x01\x20";

test "RSASSA-PSS parameters outside what cloak verifies are an unsupported algorithm, malformed ones none at all" {
    try expect.equal(A.Signature{ .pss = .{ .hash = .sha256, .mgf_hash = .sha256, .salt_length = 32 } }, try A.signature(pss(pss_hash ++ pss_mask ++ pss_salt)));
    // RFC 4055 section 3.1: an absent hash is SHA-1, an absent mask function MGF1 with SHA-1, and
    // SHA-1 written out is the same.
    const outside = comptime [_][]const u8{
        "",
        pss_salt,
        pss_hash ++ pss_salt,
        pss_mask ++ pss_salt,
        tagged(0xa0, sha1) ++ tagged(0xa1, tagged(0x30, mgf1_oid ++ sha1)),
        tagged(0xa0, sha224) ++ tagged(0xa1, tagged(0x30, mgf1_oid ++ sha224)) ++ "\xa2\x03\x02\x01\x1c",
        // A mask function that is not MGF1 (1.2.3), with parameters of its own and without.
        pss_hash ++ tagged(0xa1, tagged(0x30, "\x06\x02\x2a\x03\x04\x01\x00")) ++ pss_salt,
        pss_hash ++ tagged(0xa1, tagged(0x30, "\x06\x02\x2a\x03")) ++ pss_salt,
    };
    inline for (outside) |fields| {
        const algorithm = try A.signature(pss(fields));
        try expect.equalSlices(u8, pss_oid[2..], algorithm.unsupported);
    }
    const malformed = comptime [_][]const u8{
        // Fields out of order, a field twice, one that is no field, and a byte that is no element.
        pss_mask ++ pss_hash ++ pss_salt,
        pss_salt ++ pss_salt,
        "\xa4\x03\x02\x01\x01",
        "\xa2",
        // The default salt length written out, and one that is no INTEGER.
        "\xa2\x03\x02\x01\x14",
        "\xa2\x03\x04\x01\x20",
        // SHA-1 with parameters that are not NULL, and MGF1 without its hash.
        tagged(0xa0, "\x30\x0a\x06\x05\x2b\x0e\x03\x02\x1a\x02\x01\x01"),
        pss_hash ++ tagged(0xa1, tagged(0x30, mgf1_oid)) ++ pss_salt,
    };
    inline for (malformed) |fields| try expect.failure(error.InvalidDer, A.signature(pss(fields)));
}

test "an RSASSA-PSS trailer field is 1, written out or absent" {
    const fields = pss_hash ++ pss_mask ++ pss_salt;
    const wanted: A.Signature = .{ .pss = .{ .hash = .sha256, .mgf_hash = .sha256, .salt_length = 32 } };
    try expect.equal(wanted, try A.signature(pss(fields)));
    try expect.equal(wanted, try A.signature(pss(fields ++ "\xa3\x03\x02\x01\x01")));
    // Another value, no INTEGER, the field twice, and before the salt.
    inline for (.{ fields ++ "\xa3\x03\x02\x01\x02", fields ++ "\xa3\x03\x02\x01\x00", fields ++ "\xa3\x03\x04\x01\x01", fields ++ "\xa3\x03\x02\x01\x01\xa3\x03\x02\x01\x01", pss_hash ++ pss_mask ++ "\xa3\x03\x02\x01\x01" ++ pss_salt }) |refused| {
        try expect.failure(error.InvalidDer, A.signature(pss(refused)));
    }
}

test "checkEc: each curve's generator passes; another length, a compressed or off-curve point fails" {
    const p256 = std.crypto.ecc.P256.basePoint.toUncompressedSec1();
    const p384 = std.crypto.ecc.P384.basePoint.toUncompressedSec1();
    const p521_g = p521.generator.toSec1();
    try A.checkEc(.p256, &p256);
    try A.checkEc(.p384, &p384);
    try A.checkEc(.p521, &p521_g);
    try expect.failure(error.InvalidPublicKey, A.checkEc(.p384, &p256));
    try expect.failure(error.InvalidPublicKey, A.checkEc(.p521, p521_g[0 .. p521_g.len - 1]));
    inline for (.{ .{ A.Curve.p256, p256 }, .{ A.Curve.p384, p384 }, .{ A.Curve.p521, p521_g } }) |case| {
        var off = case[1];
        off[off.len - 1] ^= 1;
        try expect.failure(error.InvalidPublicKey, A.checkEc(case[0], &off));
        var compressed = case[1];
        compressed[0] = 2;
        try expect.failure(error.InvalidPublicKey, A.checkEc(case[0], &compressed));
    }
}

test "checkEd25519: the base point and RFC 8032's key pass; a y not below p, the identity and small-order points fail" {
    const hex = std.fmt.hexToBytes;
    var key: [32]u8 = undefined;
    // The base point, and RFC 8032 7.1's TEST 1 public key.
    _ = try hex(&key, "5866666666666666666666666666666666666666666666666666666666666666");
    try A.checkEd25519(&key);
    _ = try hex(&key, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    try A.checkEd25519(&key);
    for ([_][]const u8{
        // y = p: not a canonical encoding.
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // The identity (x = 0, y = 1) and the point of order 2 (x = 0, y = -1).
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // Points of order 8, x not zero: refused by their order alone.
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    }) |bad| {
        _ = try hex(&key, bad);
        try expect.failure(error.InvalidPublicKey, A.checkEd25519(&key));
    }
}
