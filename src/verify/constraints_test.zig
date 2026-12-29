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

test "a URI's or a mailbox's host is held to its constraint with a final dot and without" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    var leaf = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
    // The subject alone would answer to no constraint below.
    leaf.subject = "\x30\x00";
    const names = for (leaf.extensions[0..leaf.extension_count]) |*e| {
        if (std.mem.eql(u8, e.oid, "\x55\x1d\x11")) break e;
    } else return error.NoNames;
    var ca = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    const limits = &ca.extensions[ca.extension_count];
    limits.* = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "" };
    ca.extension_count += 1;
    const Case = struct { name: []const u8, permitted: []const u8, excluded: []const u8 };
    inline for (.{ "", "." }) |of_name| inline for (.{ "", "." }) |of_base| {
        const base = "example.com" ++ of_base;
        for ([_]Case{
            .{ .name = element(0x86, "https://example.com" ++ of_name ++ "/x"), .permitted = subtree(0xa0, 0x86, base), .excluded = subtree(0xa1, 0x86, base) },
            .{ .name = element(0x81, "a@example.com" ++ of_name), .permitted = subtree(0xa0, 0x81, base), .excluded = subtree(0xa1, 0x81, base) },
            .{ .name = element(0x81, "a@example.com" ++ of_name), .permitted = subtree(0xa0, 0x81, "a@" ++ base), .excluded = subtree(0xa1, 0x81, "a@" ++ base) },
        }) |case| {
            names.value = case.name;
            limits.value = case.permitted;
            try constraints.check(&.{ leaf, ca }, &.{}, &work);
            limits.value = case.excluded;
            try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, ca }, &.{}, &work));
        }
    };
    // A URI without an authority has no host, whatever its path spells.
    names.value = element(0x86, "urn:a://example.com");
    limits.value = subtree(0xa0, 0x86, "example.com");
    try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, ca }, &.{}, &work));
}

test "a subject's emailAddress is held to a mail constraint, and refused under one when it is no address" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    var leaf = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
    // Without a subjectAltName the attribute is what a mail constraint applies to.
    for (leaf.extensions[0..leaf.extension_count]) |*e| if (std.mem.eql(u8, e.oid, "\x55\x1d\x11")) {
        e.oid = "\x2a\x03";
    };
    var ca = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    const limits = &ca.extensions[ca.extension_count];
    limits.* = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "" };
    ca.extension_count += 1;
    const domain = subtree(0xa1, 0x81, ".evil.example");
    const host = subtree(0xa1, 0x81, "evil.example");
    const Case = struct { subject: []const u8, excluded: []const u8, refused: bool };
    for ([_]Case{
        .{ .subject = mailSubject(22, "a@mail.good.example"), .excluded = domain, .refused = false },
        .{ .subject = mailSubject(12, "a@good.example"), .excluded = host, .refused = false },
        .{ .subject = mailSubject(20, "a@good.example"), .excluded = host, .refused = false },
        .{ .subject = mailSubject(22, "a@mail.evil.example"), .excluded = domain, .refused = true },
        .{ .subject = mailSubject(12, "a@evil.example"), .excluded = host, .refused = true },
        // Hosts that are no DNS name, no address at all, and text that is not one byte a character.
        .{ .subject = mailSubject(22, "a@x_y.evil.example"), .excluded = domain, .refused = true },
        .{ .subject = mailSubject(12, "a@evil.example "), .excluded = host, .refused = true },
        .{ .subject = mailSubject(12, "a@evil.example,b@good.example"), .excluded = host, .refused = true },
        .{ .subject = mailSubject(12, "a@\xc3\xa9.evil.example"), .excluded = domain, .refused = true },
        .{ .subject = mailSubject(22, "evil.example"), .excluded = host, .refused = true },
        .{ .subject = mailSubject(30, "\x00a\x00@\x00e\x00v\x00i\x00l\x00.\x00e\x00x\x00a\x00m\x00p\x00l\x00e"), .excluded = host, .refused = true },
        .{ .subject = mailSubject(30, "a@good.example"), .excluded = host, .refused = true },
    }) |case| {
        leaf.subject = case.subject;
        limits.value = case.excluded;
        const checked = constraints.check(&.{ leaf, ca }, &.{}, &work);
        if (case.refused) try expect.failure(error.NameConstraintViolation, checked) else try checked;
        // Under a constraint of another form alone the attribute answers to none.
        limits.value = subtree(0xa1, 0x82, "evil.example");
        try constraints.check(&.{ leaf, ca }, &.{}, &work);
    }
    // A permitted domain takes the addresses under it and no other value.
    limits.value = subtree(0xa0, 0x81, "good.example");
    leaf.subject = mailSubject(22, "a@good.example");
    try constraints.check(&.{ leaf, ca }, &.{}, &work);
    leaf.subject = mailSubject(30, "a@good.example");
    try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, ca }, &.{}, &work));
}

test "a SmtpUTF8Mailbox is held to a mail constraint by its host, and refused under one when it is no mailbox" {
    var work: Work = .{ .remaining = 4 * 1024 * 1024 };
    var leaf = try C.parse(testdata.file("verify/fixtures/vectors/leaf.der"), .{});
    leaf.subject = "\x30\x00";
    const names = for (leaf.extensions[0..leaf.extension_count]) |*e| {
        if (std.mem.eql(u8, e.oid, "\x55\x1d\x11")) break e;
    } else return error.NoNames;
    var ca = try C.parse(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    const limits = &ca.extensions[ca.extension_count];
    limits.* = .{ .oid = "\x55\x1d\x1e", .critical = true, .value = "" };
    ca.extension_count += 1;
    const Case = struct { name: []const u8, inside: bool, bases: [2][]const u8 };
    const host: [2][]const u8 = .{ subtree(0xa0, 0x81, "good.example"), subtree(0xa1, 0x81, "good.example") };
    const domain: [2][]const u8 = .{ subtree(0xa0, 0x81, ".good.example"), subtree(0xa1, 0x81, ".good.example") };
    const address: [2][]const u8 = .{ subtree(0xa0, 0x81, "a@good.example"), subtree(0xa1, 0x81, "a@good.example") };
    for ([_]Case{
        .{ .name = utf8Name(12, "j\xc3\xb6rg@good.example"), .inside = true, .bases = host },
        .{ .name = utf8Name(12, "j\xc3\xb6rg@GOOD.example"), .inside = true, .bases = host },
        .{ .name = utf8Name(12, "j\xc3\xb6rg@mail.good.example"), .inside = false, .bases = host },
        .{ .name = utf8Name(12, "j\xc3\xb6rg@other.example"), .inside = false, .bases = host },
        .{ .name = utf8Name(12, "j\xc3\xb6rg@mail.good.example"), .inside = true, .bases = domain },
        .{ .name = utf8Name(12, "j\xc3\xb6rg@good.example"), .inside = false, .bases = domain },
        .{ .name = utf8Name(12, "j\xc3\xb6rg@notgood.example"), .inside = false, .bases = domain },
        // A constraint of one address is that address alone.
        .{ .name = utf8Name(12, "j\xc3\xb6rg@good.example"), .inside = false, .bases = address },
        .{ .name = utf8Name(12, "a@good.example"), .inside = true, .bases = address },
    }) |case| {
        names.value = case.name;
        for (case.bases, [_]bool{ case.inside, !case.inside }) |base, taken| {
            limits.value = base;
            const checked = constraints.check(&.{ leaf, ca }, &.{}, &work);
            if (taken) try checked else try expect.failure(error.NameConstraintViolation, checked);
        }
        // Under a constraint of another form alone it answers to none.
        limits.value = subtree(0xa0, 0x82, "good.example");
        try constraints.check(&.{ leaf, ca }, &.{}, &work);
    }
    // No mailbox at a DNS name, or no UTF8String: refused under either list, and under it alone.
    for ([_][]const u8{
        utf8Name(12, "good.example"),
        utf8Name(12, "@good.example"),
        utf8Name(12, "a@b@good.example"),
        utf8Name(12, "a@\xc3\xb6.good.example"),
        utf8Name(12, "\xff@good.example"),
        utf8Name(22, "a@good.example"),
    }) |name| {
        names.value = name;
        for (host ++ domain) |base| {
            limits.value = base;
            try expect.failure(error.NameConstraintViolation, constraints.check(&.{ leaf, ca }, &.{}, &work));
        }
        limits.value = subtree(0xa1, 0x82, "good.example");
        try constraints.check(&.{ leaf, ca }, &.{}, &work);
    }
}

/// A subjectAltName of one SmtpUTF8Mailbox (RFC 9598), its value a string of type `tag`.
fn utf8Name(comptime tag: u8, comptime address: []const u8) []const u8 {
    const value = [_]u8{ 0xa0, address.len + 2, tag, address.len } ++ address;
    return element(0xa0, "\x06\x08\x2b\x06\x01\x05\x05\x07\x08\x09" ++ value);
}

/// A Name of one emailAddress attribute (PKCS #9), its value a string of type `tag`.
fn mailSubject(comptime tag: u8, comptime address: []const u8) []const u8 {
    const oid = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01";
    const pair = oid ++ [_]u8{ tag, address.len } ++ address;
    return [_]u8{ 0x30, pair.len + 4, 0x31, pair.len + 2, 0x30, pair.len } ++ pair;
}

/// A SEQUENCE of the one element of `tag` holding `value`.
fn element(comptime tag: u8, comptime value: []const u8) []const u8 {
    return [_]u8{ 0x30, value.len + 2, tag, value.len } ++ value;
}

/// NameConstraints of one subtree, permitted (0xa0) or excluded (0xa1).
fn subtree(comptime list: u8, comptime tag: u8, comptime base: []const u8) []const u8 {
    return [_]u8{ 0x30, base.len + 6, list, base.len + 4, 0x30, base.len + 2, tag, base.len } ++ base;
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
