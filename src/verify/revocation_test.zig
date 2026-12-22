const std = @import("std");
const expect = @import("shakedown").expect;
const C = @import("../certificate.zig");
const D = @import("../wire/Der.zig");
const R = @import("revocation.zig");
const T = @import("../types.zig");
const testdata = @import("testdata");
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
