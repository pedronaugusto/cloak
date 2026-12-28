const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const testdata = @import("testdata");
const inputs = @import("../testing/inputs.zig");
const Names = @import("Names.zig");
const Certificate = @import("Certificate.zig");
const Builder = @import("../wire/Builder.zig");

const gpa = std.testing.allocator;

/// An attribute of a Name under test: its OID's content bytes, its value's tag and content.
const Part = struct { oid: []const u8, tag: u8 = 0x0c, value: []const u8 };

/// A Name's DER of `sets`, each a RelativeDistinguishedName, as they are given.
fn nameOf(sets: []const []const Part) ![]u8 {
    var b = Builder.init(gpa);
    defer b.deinit();
    const sequence = try b.open(0x30);
    for (sets) |parts| {
        const set = try b.open(0x31);
        for (parts) |part| {
            const pair = try b.open(0x30);
            try b.element(0x06, part.oid);
            try b.element(part.tag, part.value);
            try b.close(pair);
        }
        try b.close(set);
    }
    try b.close(sequence);
    return b.toOwnedSlice();
}

fn expectText(want: []const u8, sets: []const []const Part) !void {
    const name = try nameOf(sets);
    defer gpa.free(name);
    var buffer: [512]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try Names.write(&writer, name);
    try std.testing.expectEqualStrings(want, writer.buffered());
}

const cn = "\x55\x04\x03";
const ou = "\x55\x04\x0b";
const uid = "\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x01";
const dc = "\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19";
const net: []const Part = &.{.{ .oid = dc, .tag = 0x16, .value = "net" }};
const example: []const Part = &.{.{ .oid = dc, .tag = 0x16, .value = "example" }};

test "a Name is written as RFC 4514's examples (section 4) say" {
    try expectText("UID=jsmith,DC=example,DC=net", &.{ net, example, &.{.{ .oid = uid, .value = "jsmith" }} });
    try expectText("OU=Sales+CN=J.  Smith,DC=example,DC=net", &.{ net, example, &.{ .{ .oid = ou, .value = "Sales" }, .{ .oid = cn, .value = "J.  Smith" } } });
    try expectText("CN=James \\\"Jim\\\" Smith\\, III,DC=example,DC=net", &.{ net, example, &.{.{ .oid = cn, .value = "James \"Jim\" Smith, III" }} });
    try expectText("CN=Before\\0dAfter,DC=example,DC=net", &.{ net, example, &.{.{ .oid = cn, .value = "Before\rAfter" }} });
    // 1.3.6.1.4.1.1466.0, whose value is an OCTET STRING of 0x48 0x69.
    try expectText("1.3.6.1.4.1.1466.0=#04024869", &.{&.{.{ .oid = "\x2b\x06\x01\x04\x01\x8b\x3a\x00", .tag = 0x04, .value = "Hi" }}});
}

test "a Name's text escapes what would end a value or act on a terminal" {
    const Case = struct { value: []const u8, want: []const u8 };
    for ([_]Case{
        .{ .value = " edge ", .want = "CN=\\ edge\\ " },
        .{ .value = " ", .want = "CN=\\ " },
        .{ .value = "#1#", .want = "CN=\\#1#" },
        .{ .value = "a+b;c<d>e\\f", .want = "CN=a\\+b\\;c\\<d\\>e\\\\f" },
        // A value that spells another attribute is one value.
        .{ .value = "a,O=Bank", .want = "CN=a\\,O=Bank" },
        .{ .value = "\x1b[2Jx\x00\x7f", .want = "CN=\\1b[2Jx\\00\\7f" },
        // U+0085, U+202E and U+2066; letters past ASCII are themselves.
        .{ .value = "\xc2\x85\xe2\x80\xae\xe2\x81\xa6", .want = "CN=\\c2\\85\\e2\\80\\ae\\e2\\81\\a6" },
        .{ .value = "Lu\xc4\x8di\xc4\x87", .want = "CN=Lu\xc4\x8di\xc4\x87" },
    }) |case| try expectText(case.want, &.{&.{.{ .oid = cn, .value = case.value }}});
}

test "a type with no name is its dotted OID, at every size of an arc" {
    const Case = struct { oid: []const u8, want: []const u8 };
    for ([_]Case{
        .{ .oid = "\x00", .want = "0.0" },
        .{ .oid = "\x27", .want = "0.39" },
        .{ .oid = "\x28", .want = "1.0" },
        .{ .oid = "\x4f", .want = "1.39" },
        .{ .oid = "\x50", .want = "2.0" },
        // 2.999 (X.690 8.19.5's example is 2.100.3: 180, then 3).
        .{ .oid = "\x81\x34\x03", .want = "2.100.3" },
        .{ .oid = "\x88\x37", .want = "2.999" },
        // 2.25 and 2^126 - 1, the largest arc of eighteen groups; nineteen are in hexadecimal.
        .{ .oid = "\x69" ++ "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", .want = "2.25.85070591730234615865843651857942052863" },
        .{ .oid = "\x69" ++ "\x81\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", .want = "2.25.0x81ffffffffffffffffffffffffffffffffff7f" },
    }) |case| {
        const name = try nameOf(&.{&.{.{ .oid = case.oid, .tag = 0x04, .value = "x" }}});
        defer gpa.free(name);
        var buffer: [256]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&buffer);
        try Names.write(&writer, name);
        try expect.equalSlices(u8, case.want, writer.buffered()[0..case.want.len]);
        try expect.equalSlices(u8, "=#040178", writer.buffered()[case.want.len..]);
    }
}

test "an attribute's text is UTF-8 from each string type, and no text from another" {
    const Case = struct { tag: u8, value: []const u8, want: []const u8 };
    for ([_]Case{
        .{ .tag = 12, .value = "Z\xc3\xbcrich", .want = "Z\xc3\xbcrich" },
        .{ .tag = 19, .value = "Zurich", .want = "Zurich" },
        .{ .tag = 22, .value = "a@b.c", .want = "a@b.c" },
        // TeletexString: Latin-1's 0xfc.
        .{ .tag = 20, .value = "Z\xfcrich", .want = "Z\xc3\xbcrich" },
        .{ .tag = 30, .value = "\x00Z\x00\xfc\x20\xac", .want = "Z\xc3\xbc\xe2\x82\xac" },
        .{ .tag = 28, .value = "\x00\x00\x00Z\x00\x01\xf5\x11", .want = "Z\xf0\x9f\x94\x91" },
    }) |case| {
        const name = try nameOf(&.{&.{.{ .oid = cn, .tag = case.tag, .value = case.value }}});
        defer gpa.free(name);
        var attributes: Names.Attributes = try .init(name);
        const attribute = (try attributes.next()).?;
        try expect.equal(Names.Kind.common_name, attribute.kind);
        var buffer: [64]u8 = undefined;
        try expect.equalSlices(u8, case.want, try attribute.text(buffer[0 .. 3 * case.value.len]));
        if (case.tag == 20 or case.tag == 28 or case.tag == 30) try expect.failure(error.NoSpaceLeft, attribute.text(buffer[0 .. case.want.len - 1]));
        try std.testing.expect(try attributes.next() == null);
    }
    const name = try nameOf(&.{&.{.{ .oid = cn, .tag = 0x02, .value = "\x01" }}});
    defer gpa.free(name);
    var attributes: Names.Attributes = try .init(name);
    try expect.failure(error.NotText, (try attributes.next()).?.text(""));
}

test "a Name's attributes say which stand together, and a malformed Name gives none" {
    const name = try nameOf(&.{ net, &.{ .{ .oid = ou, .value = "Sales" }, .{ .oid = cn, .value = "J" } } });
    defer gpa.free(name);
    var attributes: Names.Attributes = try .init(name);
    const Want = struct { kind: Names.Kind, joined: bool };
    for ([_]Want{ .{ .kind = .domain_component, .joined = false }, .{ .kind = .organizational_unit, .joined = false }, .{ .kind = .common_name, .joined = true } }) |want| {
        const attribute = (try attributes.next()).?;
        try expect.equal(want.kind, attribute.kind);
        try expect.equal(want.joined, attribute.joined);
    }
    try std.testing.expect(try attributes.next() == null);
    for (0..name.len) |len| try std.testing.expect(std.meta.isError(Names.Attributes.init(name[0..len])));
    // An empty SET, and a value of no bytes.
    try expect.failure(error.InvalidName, Names.Attributes.init("\x30\x02\x31\x00"));
    try expect.failure(error.InvalidName, Names.Attributes.init("\x30\x0b\x31\x09\x30\x07\x06\x03\x55\x04\x03\x0c\x00"));
}

test "a subjectAltName's entries are read in order, each by its form" {
    // dNSName, rfc822Name, URI, an IPv4 and an IPv6 address, a directoryName and a registeredID (RFC 5280 4.2.1.6).
    const value = "\x30\x4e" ++
        "\x82\x0d*.example.com" ++
        "\x81\x05a@b.c" ++
        "\x86\x09https://x" ++
        "\x87\x04\xc0\x00\x02\x01" ++
        "\x87\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01" ++
        "\xa4\x0e\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01J" ++
        "\x88\x03\x2a\x03\x04";
    var names: Names.AltNames = try .init(value);
    try expect.equalSlices(u8, "*.example.com", (try names.next()).?.dns);
    try expect.equalSlices(u8, "a@b.c", (try names.next()).?.email);
    try expect.equalSlices(u8, "https://x", (try names.next()).?.uri);
    try expect.equal([4]u8{ 192, 0, 2, 1 }, (try names.next()).?.ip.v4);
    try expect.equal([16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, (try names.next()).?.ip.v6);
    var directory: Names.Attributes = try .init((try names.next()).?.directory);
    try expect.equalSlices(u8, "J", try (try directory.next()).?.text(""));
    const registered = (try names.next()).?.other;
    try expect.equal(@as(u8, 0x88), registered.tag);
    try expect.equalSlices(u8, "\x2a\x03\x04", registered.value);
    try std.testing.expect(try names.next() == null);
    var none: Names.AltNames = try .init(null);
    try std.testing.expect(try none.next() == null);
}

test "a subjectAltName entry no certificate may carry is refused where it stands" {
    const Case = struct { value: []const u8, err: anyerror };
    for ([_]Case{
        // A NUL in a host name, an address of five bytes, a mailbox without an @, a form past the last.
        .{ .value = "\x30\x07\x82\x05a\x00b.c", .err = error.InvalidCertificate },
        .{ .value = "\x30\x07\x87\x05\x01\x02\x03\x04\x05", .err = error.InvalidCertificate },
        .{ .value = "\x30\x05\x81\x03abc", .err = error.InvalidName },
        .{ .value = "\x30\x03\x89\x01x", .err = error.InvalidCertificate },
    }) |case| {
        var names: Names.AltNames = try .init(case.value);
        try expect.failure(case.err, names.next());
    }
    try std.testing.expect(std.meta.isError(Names.AltNames.init("\x30\x07\x82")));
}

test "fuzz names: what a parsed certificate names is read whole, and its text is one line" {
    try shakedown.check(gpa, {}, namesInput, .{ .cases = 64 });
}

const examples = [_][]const u8{ testdata.file("verify/fixtures/vectors/leaf.der"), testdata.file("verify/fixtures/vectors/p256.der"), testdata.file("credentials/testdata/p256.cert.der") };

fn namesInput(_: void, case: *shakedown.Case) !void {
    var buffer: [8192]u8 = undefined;
    try readNames(inputs.draw(case, &buffer, &examples, 48));
}

test "names are read from every example" {
    for (examples) |der| try readNames(der);
}

fn readNames(der: []const u8) !void {
    // fuzzed input may be a Name or not; the target checks only what is one
    if (Names.Attributes.init(der)) |_| try readText(der) else |_| {}
    // fuzzed input may parse or not; the target checks only what parses
    const certificate = Certificate.parse(der, .{}) catch return;
    var names = try certificate.altNames();
    while (try names.next()) |_| {}
    try readText(certificate.subject);
    try readText(certificate.issuer);
}

fn readText(name: []const u8) !void {
    var written: std.Io.Writer.Allocating = .init(gpa);
    defer written.deinit();
    try Names.write(&written.writer, name);
    try std.testing.expect(std.unicode.utf8ValidateSlice(written.written()));
    for (written.written()) |c| try std.testing.expect(c >= 0x20 and c != 0x7f);
}
