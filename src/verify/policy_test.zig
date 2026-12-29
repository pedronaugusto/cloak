const std = @import("std");
const expect = @import("shakedown").expect;
const Work = @import("Work.zig");
const C = @import("../certificate.zig");
const P = @import("policy.zig");
const testdata = @import("testdata");
const a = "\x2a\x03\x04";
const b = "\x2a\x03\x05";
const policy_a = "\x30\x07\x30\x05\x06\x03\x2a\x03\x04";
const policy_b = "\x30\x07\x30\x05\x06\x03\x2a\x03\x05";
fn extension(cert: *C.Certificate, id: u8, value: []const u8) void {
    const oid = switch (id) {
        32 => "\x55\x1d\x20",
        33 => "\x55\x1d\x21",
        else => unreachable,
    };
    cert.extensions[cert.extension_count] = .{ .oid = oid, .critical = true, .value = value };
    cert.extension_count += 1;
}
test "policy tree explicit OIDs mapping inhibition and null tree are enforced" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    var path = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{}), try C.parse(testdata.file("verify/fixtures/vectors/p384.der"), .{}), try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{}) };
    extension(&path[0], 32, policy_b);
    extension(&path[1], 32, policy_a);
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{}, 256, &work));
    extension(&path[1], 33, "\x30\x0c\x30\x0a\x06\x03\x2a\x03\x04\x06\x03\x2a\x03\x05");
    try P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{}, 256, &work);
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .required_policies = &.{a}, .inhibit_mapping = true }, &.{}, 256, &work));
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .required_policies = &.{b} }, &.{}, 256, &work));
    path[0].extension_count = 0;
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .explicit_policy = true }, &.{}, 256, &work));
    try expect.failure(error.VerificationLimit, P.check(std.testing.allocator, &path, .{}, &.{}, 0, &work));
}

test "a mapping goes to the policy's own node, and to anyPolicy only where there is none" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    const c = "\x2a\x03\x06";
    const any_policy = "\x30\x06\x06\x04\x55\x1d\x20\x00";
    const lower = try C.parse(testdata.file("verify/fixtures/vectors/p384.der"), .{});
    var path = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{}), lower, lower, try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{}) };
    extension(&path[0], 32, "\x30\x07\x30\x05\x06\x03" ++ c);
    // The upper CA has a and anyPolicy, and maps a to b; the lower has b and anyPolicy, and maps b
    // to c. The leaf's c is the upper's a, and never its b.
    extension(&path[2], 32, "\x30\x0f\x30\x05\x06\x03" ++ a ++ any_policy);
    extension(&path[2], 33, "\x30\x0c\x30\x0a\x06\x03" ++ a ++ "\x06\x03" ++ b);
    extension(&path[1], 32, "\x30\x0f\x30\x05\x06\x03" ++ b ++ any_policy);
    extension(&path[1], 33, "\x30\x0c\x30\x0a\x06\x03" ++ b ++ "\x06\x03" ++ c);
    try P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{}, 256, &work);
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .required_policies = &.{b} }, &.{}, 256, &work));
    // With anyPolicy alone in both, the lower CA's mapping is of the anchor's own b.
    path[2].extension_count -= 2;
    path[1].extension_count -= 2;
    extension(&path[2], 32, "\x30\x08" ++ any_policy);
    extension(&path[1], 32, "\x30\x08" ++ any_policy);
    extension(&path[1], 33, "\x30\x0c\x30\x0a\x06\x03" ++ b ++ "\x06\x03" ++ c);
    try P.check(std.testing.allocator, &path, .{ .required_policies = &.{b} }, &.{}, 256, &work);
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{}, 256, &work));
}

test "anyPolicy cannot bridge disjoint request and anchor policies" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    var path = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{}), try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{}) };
    extension(&path[0], 32, "\x30\x08\x30\x06\x06\x04\x55\x1d\x20\x00");
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{b}, 256, &work));
    try P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{a}, 256, &work);
    try P.check(std.testing.allocator, &path, .{ .required_policies = &.{C.Extensions.any_policy} }, &.{b}, 256, &work);
}

test "F21 catalogue_policy_leaf_mapping_and_enablement (F14: policy comparisons and mapping work are bounded, storage never standing in for work)" {
    var path = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{}), try C.parse(testdata.file("verify/fixtures/vectors/p384.der"), .{}), try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{}) };
    extension(&path[0], 32, policy_b);
    extension(&path[1], 32, policy_a);
    extension(&path[1], 33, "\x30\x0c\x30\x0a\x06\x03\x2a\x03\x04\x06\x03\x2a\x03\x05");
    var measured: Work = .{ .remaining = 4096 };
    try P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{a}, 256, &measured);
    const cost = 4096 - measured.remaining;
    try std.testing.expect(cost > 1);
    var exact: Work = .{ .remaining = cost };
    try P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{a}, 256, &exact);
    try expect.equal(@as(usize, 0), exact.remaining);
    // A later candidate shares the owner; it cannot obtain a fresh budget.
    try expect.failure(error.VerificationLimit, P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{a}, 256, &exact));
    var short: Work = .{ .remaining = cost - 1 };
    try expect.failure(error.VerificationLimit, P.check(std.testing.allocator, &path, .{ .required_policies = &.{a} }, &.{a}, 256, &short));
    var failing: Work = .{ .remaining = 4096 };
    try expect.failure(error.PolicyViolation, P.check(std.testing.allocator, &path, .{ .required_policies = &.{b} }, &.{a}, 256, &failing));
    try std.testing.expect(failing.remaining < 4096);
}
