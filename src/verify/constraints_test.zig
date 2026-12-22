const std = @import("std");
const expect = @import("shakedown").expect;
const Work = @import("Work.zig");
const constraints = @import("constraints.zig");
const C = @import("../certificate.zig");
const testdata = @import("testdata");
test "F19 catalogue_general_name_syntax_and_constraint_forms (directoryName matching normalizes ASCII strings and retains RDN boundaries)" {
    const a = "\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Test";
    const b = "\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x13\x04tEST";
    try std.testing.expect(C.Name.equal(a, b));
}

test "F16 catalogue_wildcard_constraint_intersection_and_case (wildcard constraints exclude intersecting hosts and preserve label depth)" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    var leaf = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
    var ca = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    leaf.extensions[leaf.extension_count] = .{ .oid = "\x55\x1d\x11", .critical = false, .value = "\x30\x0f\x82\x0d*.example.com" };
    leaf.extension_count += 1;
    ca.extensions[ca.extension_count] = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "\x30\x19\xa1\x17\x30\x15\x82\x13sub.foo.example.com" };
    ca.extension_count += 1;
    // Use only the synthetic SAN, replacing the original parsed leaf SAN.
    for (leaf.extensions[0 .. leaf.extension_count - 1]) |*e| if (std.mem.eql(u8, e.oid, "\x55\x1d\x11")) {
        e.value = leaf.extensions[leaf.extension_count - 1].value;
    };
    try constraints.check(&.{ leaf, ca }, &.{}, &work);
    ca.extensions[ca.extension_count - 1].value = "\x30\x15\xa1\x13\x30\x11\x82\x0ffoo.example.com";
    try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, ca }, &.{}, &work));
}

test "an empty subject answers to no directoryName subtree, and the certificate's other names to theirs" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    // A subject alternative name of example.com, under a CA permitting O=Example and example.com.
    var leaf = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
    var ca = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    const directory = "\x30\x16\xa4\x14\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x0a\x0c\x07Example";
    ca.extensions[ca.extension_count] = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "\x30\x29\xa0\x27" ++ directory ++ "\x30\x0d\x82\x0bexample.com" };
    ca.extension_count += 1;
    // The subject the leaf was parsed with is outside the permitted directory.
    try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, ca }, &.{}, &work));
    leaf.subject = "\x30\x00";
    try constraints.check(&.{ leaf, ca }, &.{}, &work);
    ca.extensions[ca.extension_count - 1].value = "\x30\x29\xa0\x27" ++ directory ++ "\x30\x0d\x82\x0binvalid.com";
    try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, ca }, &.{}, &work));
}

test "F15 catalogue_constraints_across_all_cas (an excluded-only predecessor cannot disable later permitted subtrees)" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    const leaf = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
    var lower = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    var upper = lower;
    lower.extensions[lower.extension_count] = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "\x30\x11\xa0\x0f\x30\x0d\x82\x0bexample.com" };
    lower.extension_count += 1;
    upper.extensions[upper.extension_count] = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "\x30\x11\xa1\x0f\x30\x0d\x82\x0binvalid.com" };
    upper.extension_count += 1;
    try constraints.check(&.{ leaf, lower, upper }, &.{}, &work);
    lower.extensions[lower.extension_count - 1].value = "\x30\x11\xa0\x0f\x30\x0d\x82\x0binvalid.com";
    try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, lower, upper }, &.{}, &work));
}

test "F14 catalogue_verification_flood_charges_every_branch (constraint work: visits and byte scans charged to the exact boundary, rejected paths never refunded)" {
    const path = [_]C.Certificate{ try C.parse(testdata.file("verify/fixtures/work/work-leaf-1.der"), .{}), try C.parse(testdata.file("verify/fixtures/work/work-inter-1.der"), .{}), try C.parse(testdata.file("verify/fixtures/work/work-root.der"), .{}) };
    var measured: Work = .{ .remaining = 65536 };
    try constraints.check(&path, &.{}, &measured);
    const cost = 65536 - measured.remaining;
    try std.testing.expect(cost > 1);
    var exact: Work = .{ .remaining = cost };
    try constraints.check(&path, &.{}, &exact);
    try expect.equal(@as(usize, 0), exact.remaining);
    try expect.failure(error.VerificationLimit, constraints.check(&path, &.{}, &exact));
    var short: Work = .{ .remaining = cost - 1 };
    try expect.failure(error.VerificationLimit, constraints.check(&path, &.{}, &short));
}

test "a DNS constraint of no labels holds for every DNS name and for no other form" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    const named = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
    var addressed = named;
    for (addressed.extensions[0..addressed.extension_count]) |*e| if (std.mem.eql(u8, e.oid, "\x55\x1d\x11")) {
        e.value = "\x30\x06\x87\x04\x7f\x00\x00\x01";
    };
    var ca = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    ca.extensions[ca.extension_count] = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "\x30\x06\xa1\x04\x30\x02\x82\x00" };
    ca.extension_count += 1;
    // Excluded: a CA that issues for no DNS name still does for an address.
    try expect.failure(error.NameConstraintViolation, constraints.check(&.{ named, ca }, &.{}, &work));
    try constraints.check(&.{ addressed, ca }, &.{}, &work);
    // Permitted: every DNS name is.
    ca.extensions[ca.extension_count - 1].value = "\x30\x06\xa0\x04\x30\x02\x82\x00";
    try constraints.check(&.{ named, ca }, &.{}, &work);
    try constraints.check(&.{ addressed, ca }, &.{}, &work);
}
