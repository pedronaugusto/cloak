const std = @import("std");
const expect = @import("shakedown").expect;
const C = @import("../certificate.zig");
const D = @import("../wire/Der.zig");
const R = @import("revocation.zig");
const T = @import("../types.zig");
const testdata = @import("testdata");
const Builder = @import("../wire/Builder.zig");

/// An issuer whose CRLs and OCSP responses a test signs, for what no fixture holds.
const Issuer = struct {
    const Ed25519 = std.crypto.sign.Ed25519;
    const algorithm = "\x30\x05\x06\x03\x2b\x65\x70";
    /// 2026-01-01 00:00:00, when all it signs was made.
    const made = 1767225600;
    const utc_time = "260101000000Z";
    const generalized_time = "20260101000000Z";

    pair: Ed25519.KeyPair,
    public: [32]u8,
    spki: [44]u8,

    fn init() !Issuer {
        const pair = try Ed25519.KeyPair.generateDeterministic(@splat(7));
        const public = pair.public_key.toBytes();
        return .{ .pair = pair, .public = public, .spki = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".* ++ public };
    }

    /// The fixtures' leaf under their CA, which holds this issuer's key.
    fn path(self: *const Issuer) ![2]C.Certificate {
        const leaf = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
        var ca = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
        ca.public_key = .{ .ed25519 = &self.public };
        ca.spki = &self.spki;
        return .{ leaf, ca };
    }

    fn signed(self: *const Issuer, b: *Builder, tbs: []const u8) !void {
        const signature = try self.pair.sign(tbs, null);
        const mark = try b.open(0x30);
        try b.raw(tbs);
        try b.raw(algorithm);
        try b.bits(&signature.toBytes());
        try b.close(mark);
    }

    /// A CRL that lists nothing, of the number `number`.
    fn crl(self: *const Issuer, name: []const u8, number: []const u8) ![]u8 {
        var tbs = Builder.init(std.testing.allocator);
        defer tbs.deinit();
        const list = try tbs.open(0x30);
        try tbs.small(1);
        try tbs.raw(algorithm);
        try tbs.raw(name);
        try tbs.element(0x17, utc_time);
        const tagged = try tbs.open(0xa0);
        const extensions = try tbs.open(0x30);
        const extension = try tbs.open(0x30);
        try tbs.element(0x06, "\x55\x1d\x14");
        const value = try tbs.open(0x04);
        try tbs.unsigned(number);
        try tbs.close(value);
        try tbs.close(extension);
        try tbs.close(extensions);
        try tbs.close(tagged);
        try tbs.close(list);
        var b = Builder.init(std.testing.allocator);
        defer b.deinit();
        try self.signed(&b, tbs.written());
        return b.toOwnedSlice();
    }

    /// An OCSP response that says `cert` is good.
    fn ocsp(self: *const Issuer, name: []const u8, cert: *const C.Certificate) ![]u8 {
        const Sha1 = std.crypto.hash.Sha1;
        var name_hash: [Sha1.digest_length]u8 = undefined;
        var key_hash: [Sha1.digest_length]u8 = undefined;
        Sha1.hash(cert.issuer, &name_hash, .{});
        Sha1.hash(&self.public, &key_hash, .{});
        var tbs = Builder.init(std.testing.allocator);
        defer tbs.deinit();
        const data = try tbs.open(0x30);
        try tbs.element(0xa1, name);
        try tbs.element(0x18, generalized_time);
        const responses = try tbs.open(0x30);
        const single = try tbs.open(0x30);
        const id = try tbs.open(0x30);
        try tbs.raw("\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00");
        try tbs.element(0x04, &name_hash);
        try tbs.element(0x04, &key_hash);
        try tbs.unsigned(cert.serial);
        try tbs.close(id);
        try tbs.element(0x80, "");
        try tbs.element(0x18, generalized_time);
        try tbs.close(single);
        try tbs.close(responses);
        try tbs.close(data);
        var b = Builder.init(std.testing.allocator);
        defer b.deinit();
        const response = try b.open(0x30);
        try b.element(0x0a, &.{0});
        const tagged = try b.open(0xa0);
        const bytes = try b.open(0x30);
        try b.element(0x06, "\x2b\x06\x01\x05\x05\x07\x30\x01\x01");
        const basic = try b.open(0x04);
        try self.signed(&b, tbs.written());
        try b.close(basic);
        try b.close(bytes);
        try b.close(tagged);
        try b.close(response);
        return b.toOwnedSlice();
    }
};

test "an OCSP response names the issuer by the bytes of the certificate it answers for" {
    const issuer = try Issuer.init();
    var path = try issuer.path();
    // One name, a UTF8String in the CA's certificate and a PrintableString in the leaf's.
    path[1].subject = "\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Test";
    path[0].issuer = "\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x13\x04Test";
    const response = try issuer.ocsp(path[1].subject, &path[0]);
    defer std.testing.allocator.free(response);
    try expect.equal(.good, (try R.check(&path, Issuer.made, .{ .mode = .required }, .{ .ocsp = &.{response} })).status);
}

test "a CRL's number is any of up to 20 octets" {
    const issuer = try Issuer.init();
    const path = try issuer.path();
    for ([_]usize{ 1, 4, 5, 8, 9, 20 }) |length| {
        const number: [20]u8 = @splat(0x7a);
        const crl = try issuer.crl(path[1].subject, number[0..length]);
        defer std.testing.allocator.free(crl);
        try expect.equal(.good, (try R.check(&path, Issuer.made, .{ .mode = .required }, .{ .crls = &.{crl} })).status);
    }
    const crl = try issuer.crl(path[1].subject, &@as([21]u8, @splat(0x7a)));
    defer std.testing.allocator.free(crl);
    try expect.failure(error.InvalidRevocation, R.check(&path, Issuer.made, .{}, .{ .crls = &.{crl} }));
}

test "a leaf trusted as its own anchor is not refused for the OCSP response or CRL of its issuer" {
    const now = try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10);
    const path = [_]C.Certificate{try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{})};
    try expect.equal(.not_present, (try R.check(&path, now, .{}, .{ .ocsp = &.{testdata.file("verify/fixtures/vectors/good.ocsp")} })).status);
    try expect.equal(.not_present, (try R.check(&path, now, .{}, .{ .crls = &.{testdata.file("verify/fixtures/vectors/good.crl")} })).status);
}

test "revocation work requires a bounded selected path" {
    try expect.failure(error.VerificationLimit, R.check(&.{}, 0, .{}, .{}));
    try expect.equal(.unchecked, (try R.check(&.{}, 0, .{ .mode = .off }, .{})).status);
}

test "offline CRL and OCSP authority signature serial freshness and required coverage" {
    const now = try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10);
    const path = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{}), try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{}) };
    const good_crl = testdata.file("verify/fixtures/vectors/good.crl");
    const bad_crl = testdata.file("verify/fixtures/vectors/revoked.crl");
    const good_ocsp = testdata.file("verify/fixtures/vectors/good.ocsp");
    const bad_ocsp = testdata.file("verify/fixtures/vectors/revoked.ocsp");
    try expect.equal(.good, (try R.check(&path, now, .{ .mode = .required }, .{ .crls = &.{good_crl} })).status);
    try expect.equal(.good, (try R.check(&path, now, .{ .mode = .required }, .{ .ocsp = &.{good_ocsp} })).status);
    try expect.failure(error.Revoked, R.check(&path, now, .{}, .{ .crls = &.{bad_crl} }));
    try expect.failure(error.Revoked, R.check(&path, now, .{}, .{ .ocsp = &.{bad_ocsp} }));
    try expect.failure(error.MissingRevocation, R.check(&path, now, .{ .mode = .required }, .{}));
    try expect.failure(error.StaleRevocation, R.check(&path, now + 86400 * 2, .{}, .{ .ocsp = &.{good_ocsp} }));
    var corrupted: [good_ocsp.len]u8 = good_ocsp.*;
    var response = (try D.single(good_ocsp, 0x30)).reader();
    _ = try response.expect(10);
    var body = (try D.single((try response.expect(0xa0)).value, 0x30)).reader();
    _ = try body.expect(6);
    var basic = (try D.single((try body.expect(4)).value, 0x30)).reader();
    _ = try basic.expect(0x30);
    _ = try basic.expect(0x30);
    const sig = try D.octetBits((try basic.expect(3)).value);
    const offset = std.mem.find(u8, good_ocsp, sig).?;
    corrupted[offset + sig.len - 1] ^= 1;
    try expect.failure(error.InvalidRevocation, R.check(&path, now, .{}, .{ .ocsp = &.{ &corrupted, good_ocsp } }));
}

test "offline delegated responders require their own valid evidence and CRLs cover rollover paths" {
    const now = try std.fmt.parseInt(i64, testdata.file("verify/fixtures/offline/time.txt"), 10);
    const leaf = try C.parse(testdata.file("verify/fixtures/offline/leaf.der"), .{});
    const ca = try C.parse(testdata.file("verify/fixtures/offline/ca.der"), .{});
    const rollover = try C.parse(testdata.file("verify/fixtures/offline/rollover.der"), .{});
    const path = [_]C.Certificate{ leaf, ca };
    const crl = testdata.file("verify/fixtures/offline/good.crl");
    const ocsp = testdata.file("verify/fixtures/offline/delegated.ocsp");
    try expect.failure(error.MissingRevocation, R.check(&path, now, .{}, .{ .ocsp = &.{ocsp} }));
    try expect.equal(.good, (try R.check(&path, now, .{ .mode = .required }, .{ .ocsp = &.{ocsp}, .crls = &.{crl} })).status);
    try expect.failure(error.Revoked, R.check(&path, now, .{}, .{ .ocsp = &.{ocsp}, .crls = &.{testdata.file("verify/fixtures/offline/responder-revoked.crl")} }));
    try expect.failure(error.UnsupportedRevocation, R.check(&path, now, .{}, .{ .crls = &.{testdata.file("verify/fixtures/offline/invalid-remove.crl")} }));
    const rolled_path = [_]C.Certificate{ leaf, rollover, ca };
    try expect.equal(.good, (try R.check(&rolled_path, now, .{ .mode = .required, .coverage = .whole_path }, .{ .crls = &.{crl} })).status);
    const deadline = (try R.check(&path, now, .{}, .{ .crls = &.{crl} })).expires.?;
    try expect.equal(.good, (try R.check(&path, deadline, .{}, .{ .crls = &.{crl} })).status);
    try expect.failure(error.StaleRevocation, R.check(&path, deadline + 1, .{}, .{ .crls = &.{crl} }));
}

test "F22 catalogue_revocation_matching_entry_and_responder (signed responses select the target, regardless of entry order)" {
    const now = try std.fmt.parseInt(i64, testdata.file("verify/fixtures/catalogue/time.txt"), 10);
    const path = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/catalogue/target.der"), .{}), try C.parse(testdata.file("verify/fixtures/catalogue/ca.der"), .{}) };
    try expect.equal(.good, (try R.check(&path, now, .{ .mode = .required }, .{ .ocsp = &.{testdata.file("verify/fixtures/catalogue/good-neighbor.ocsp")} })).status);
    for ([_][]const u8{ testdata.file("verify/fixtures/catalogue/good-first.ocsp"), testdata.file("verify/fixtures/catalogue/target-first.ocsp") }) |response| {
        try expect.failure(error.Revoked, R.check(&path, now, .{ .mode = .required }, .{ .ocsp = &.{response} }));
    }
    try expect.failure(error.InvalidRevocation, R.check(&path, now, .{ .mode = .required }, .{ .ocsp = &.{testdata.file("verify/fixtures/catalogue/unrelated.ocsp")} }));
}

test "the revocation status is good only when evidence covers every certificate the policy names" {
    const offline = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/offline/leaf.der"), .{}), try C.parse(testdata.file("verify/fixtures/offline/ca.der"), .{}) };
    const vectors = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{}), try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{}) };
    const crl = testdata.file("verify/fixtures/offline/good.crl");
    const ocsp = testdata.file("verify/fixtures/vectors/good.ocsp");
    const crl_time = try std.fmt.parseInt(i64, testdata.file("verify/fixtures/offline/time.txt"), 10);
    const ocsp_time = try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10);
    // Each response covers the certificate its issuer signed, here in an intermediate's place
    // below a leaf neither speaks of.
    const under_crl = [_]C.Certificate{ vectors[0], offline[0], offline[1] };
    const under_ocsp = [_]C.Certificate{ offline[0], vectors[0], vectors[1] };
    for ([_]T.Coverage{ .leaf, .whole_path }) |coverage| {
        const by_crl = try R.check(&under_crl, crl_time, .{ .coverage = coverage }, .{ .crls = &.{crl} });
        try expect.equal(T.RevocationStatus.not_present, by_crl.status);
        // What was read still bounds the verdict.
        try std.testing.expect(by_crl.expires != null);
        try expect.equal(T.RevocationStatus.not_present, (try R.check(&under_ocsp, ocsp_time, .{ .coverage = coverage }, .{ .ocsp = &.{ocsp} })).status);
        try expect.failure(error.MissingRevocation, R.check(&under_crl, crl_time, .{ .mode = .required, .coverage = coverage }, .{ .crls = &.{crl} }));
        try expect.equal(T.RevocationStatus.good, (try R.check(&offline, crl_time, .{ .coverage = coverage }, .{ .crls = &.{crl} })).status);
    }
}
