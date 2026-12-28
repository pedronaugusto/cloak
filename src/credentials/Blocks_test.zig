const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const testdata = @import("testdata");
const Blocks = @import("Blocks.zig");
const Pem = @import("Pem.zig");
const inputs = @import("../testing/inputs.zig");

/// "foobar", "foob" and "f" in base64 (RFC 4648 section 10), as three blocks of a file.
const three =
    "a comment\n" ++
    "-----BEGIN CERTIFICATE-----\nZm9v\nYmFy\n-----END CERTIFICATE-----\n" ++
    "-----BEGIN PRIVATE KEY-----\r\nZm9vYg==\r\n-----END PRIVATE KEY-----\r\n" ++
    "another\n\n" ++
    "-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----\n\n";

/// The longest label there is.
const longest: *const [64]u8 = &@splat('L');

test "credential PEM blocks come in the text's order, each with its kind, label and bytes" {
    const gpa = std.testing.allocator;
    var reader: Blocks.Reader = .init(three, .{});
    const Want = struct { kind: Blocks.Kind, label: []const u8, der: []const u8 };
    for ([_]Want{
        .{ .kind = .certificate, .label = "CERTIFICATE", .der = "foobar" },
        .{ .kind = .private_key, .label = "PRIVATE KEY", .der = "foob" },
        .{ .kind = .certificate, .label = "CERTIFICATE", .der = "f" },
    }) |want| {
        var block = (try reader.next(gpa)).?;
        defer block.deinit(gpa);
        try expect.equal(want.kind, block.kind);
        try expect.equalSlices(u8, want.label, block.label);
        try expect.equalSlices(u8, want.der, block.der());
    }
    try std.testing.expect(try reader.next(gpa) == null);
    try std.testing.expect(try reader.next(gpa) == null);
}

test "credential PEM's kinds are RFC 7468's labels, and any other label is given with its text" {
    const Case = struct { label: []const u8, kind: Blocks.Kind };
    for ([_]Case{
        .{ .label = "CERTIFICATE", .kind = .certificate },
        .{ .label = "CERTIFICATE REQUEST", .kind = .certificate_request },
        .{ .label = "NEW CERTIFICATE REQUEST", .kind = .certificate_request },
        .{ .label = "X509 CRL", .kind = .crl },
        .{ .label = "CMS", .kind = .cms },
        .{ .label = "PKCS7", .kind = .cms },
        .{ .label = "PUBLIC KEY", .kind = .public_key },
        .{ .label = "PRIVATE KEY", .kind = .private_key },
        .{ .label = "ENCRYPTED PRIVATE KEY", .kind = .encrypted_private_key },
        .{ .label = "RSA PRIVATE KEY", .kind = .rsa_private_key },
        .{ .label = "EC PRIVATE KEY", .kind = .ec_private_key },
        .{ .label = "EC PARAMETERS", .kind = .ec_parameters },
        .{ .label = "DH PARAMETERS", .kind = .other },
        .{ .label = "certificate", .kind = .other },
    }) |case| {
        var buffer: [256]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&buffer);
        try Pem.write(&writer, case.label, "foobar");
        var reader: Blocks.Reader = .init(writer.buffered(), .{});
        var block = (try reader.next(std.testing.allocator)).?;
        defer block.deinit(std.testing.allocator);
        try expect.equal(case.kind, block.kind);
        try expect.equalSlices(u8, case.label, block.label);
        try expect.equalSlices(u8, "foobar", block.der());
    }
}

test "credential PEM: every block of a kind, or the only one" {
    const gpa = std.testing.allocator;
    var chain = try Blocks.all(gpa, three, .certificate, .{});
    defer chain.deinit();
    try expect.equal(@as(usize, 2), chain.items.len);
    try expect.equalSlices(u8, "foobar", chain.items[0]);
    try expect.equalSlices(u8, "f", chain.items[1]);
    var key = try Blocks.one(gpa, three, .private_key, .{});
    defer key.deinit(gpa);
    try expect.equalSlices(u8, "foob", key.der());
    try expect.failure(error.SeveralBlocks, Blocks.one(gpa, three, .certificate, .{}));
    try expect.failure(error.NoBlock, Blocks.one(gpa, three, .crl, .{}));
    try expect.failure(error.NoBlock, Blocks.all(gpa, three, .crl, .{}));
    try expect.failure(error.NoBlock, Blocks.all(gpa, "", .certificate, .{}));
    // A damaged block fails the file, whatever kind was asked for.
    try expect.failure(error.InvalidPem, Blocks.one(gpa, "-----BEGIN PRIVATE KEY-----\nZm9vYg==\n-----END PRIVATE KEY-----\n-----BEGIN X-----\nZg=\n-----END X-----\n", .private_key, .{}));
}

test "credential PEM: a chain and a key as OpenSSL writes them are what cloak's parsers take" {
    const gpa = std.testing.allocator;
    const file = testdata.file("credentials/testdata/p256.cert.pem") ++ testdata.file("credentials/testdata/p256.pkcs8.pem");
    var certificate = try Blocks.one(gpa, file, .certificate, .{});
    defer certificate.deinit(gpa);
    try expect.equalSlices(u8, testdata.file("credentials/testdata/p256.cert.der"), certificate.der());
    var key = try Blocks.one(gpa, file, .private_key, .{});
    defer key.deinit(gpa);
    try expect.equalSlices(u8, testdata.file("credentials/testdata/p256.pkcs8.der"), key.der());
}

test "credential PEM: a key encrypted as RFC 1421 says is no RSA or EC key's DER, and has a kind that says so" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{ testdata.file("credentials/testdata/rsa.legacy-aes256.pem"), testdata.file("credentials/testdata/p256.legacy-aes128.pem") }) |text| {
        var block = try Blocks.one(gpa, text, .legacy_encrypted_key, .{});
        defer block.deinit(gpa);
        try expect.failure(error.NoBlock, Blocks.one(gpa, text, .rsa_private_key, .{}));
        try expect.failure(error.NoBlock, Blocks.one(gpa, text, .ec_private_key, .{}));
    }
}

test "credential PEM refuses what RFC 7468 does not allow" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{
        // Labels: none, a hyphen or space at an end or doubled, a control or non-ASCII character,
        // a line break, one character past 64.
        "-----BEGIN -----\nZg==\n-----END -----\n",
        "-----BEGIN X -----\nZg==\n-----END X -----\n",
        "-----BEGIN  X-----\nZg==\n-----END  X-----\n",
        "-----BEGIN A  B-----\nZg==\n-----END A  B-----\n",
        "-----BEGIN A\x00B-----\nZg==\n-----END A\x00B-----\n",
        "-----BEGIN \xc3\xa9-----\nZg==\n-----END \xc3\xa9-----\n",
        "-----BEGIN A\nB-----\nZg==\n-----END A\nB-----\n",
        "-----BEGIN " ++ longest ++ "L" ++ "-----\nZg==\n-----END " ++ longest ++ "L" ++ "-----\n",
        // Markers: another END, none, one cut, one that shares its line.
        "-----BEGIN X-----\nZg==\n-----END Y-----\n",
        "-----BEGIN X-----\nZg==\n",
        "-----BEGIN X-----\nZg==\n-----END X----",
        "-----BEGIN X-----Zg==\n-----END X-----\n",
        "-----BEGIN X-----\nZg==-----END X-----\n",
        "-----BEGIN X-----\nZg==\n-----END X----- and more\n",
        // A block that lost its END or its BEGIN beside a sound one.
        "-----BEGIN X-----\nZg==\n-----BEGIN X-----\nZg==\n-----END X-----\n",
        "Zg==\n-----END X-----\n-----BEGIN X-----\nZg==\n-----END X-----\n",
        // Base64: a blank or another character inside a line, padding short, past the end or in the
        // middle, bits past the last byte, the URL alphabet.
        "-----BEGIN X-----\nZm 9v\n-----END X-----\n",
        "-----BEGIN X-----\nZm\t9v\n-----END X-----\n",
        "-----BEGIN X-----\nZm9*\n-----END X-----\n",
        "-----BEGIN X-----\nZg=\n-----END X-----\n",
        "-----BEGIN X-----\nZg===\n-----END X-----\n",
        "-----BEGIN X-----\nZg==Zg==\n-----END X-----\n",
        "-----BEGIN X-----\nZh==\n-----END X-----\n",
        "-----BEGIN X-----\n_-8=\n-----END X-----\n",
        // After a sound block, an END line and a BEGIN marker cut short; text with no block.
        "-----BEGIN X-----\nZg==\n-----END X-----\nZg==\n-----END X-----\n",
        "-----BEGIN X-----\nZg==\n-----END X-----\n-----BEGI",
        "more\n",
    }) |text| {
        errdefer std.debug.print("taken: {s}\n", .{text});
        try expect.failure(error.InvalidPem, Blocks.all(gpa, text, .other, .{}));
    }
}

test "credential PEM takes blanks around its lines, any line length and any line break" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{
        "-----BEGIN X-----\nZm9vYmFy\n-----END X-----",
        "-----BEGIN X-----  \n  Zm9v \t\nYmFy\n\n\t-----END X-----\t\n",
        "-----BEGIN X-----\r\nZ\r\nm9vYmFy\r\n-----END X-----\r\n",
        "-----BEGIN X-----\rZm9v\rYmFy\r-----END X-----\r",
    }) |text| {
        var block = try Blocks.one(gpa, text, .other, .{});
        defer block.deinit(gpa);
        try expect.equalSlices(u8, "foobar", block.der());
        try expect.equalSlices(u8, "X", block.label);
    }
    // The longest label, and one with each separator.
    inline for (.{ longest, "A-B C" }) |label| {
        var block = try Blocks.one(gpa, "-----BEGIN " ++ label ++ "-----\nZg==\n-----END " ++ label ++ "-----\n", .other, .{});
        defer block.deinit(gpa);
        try expect.equalSlices(u8, label, block.label);
    }
}

test "credential PEM: a chain is read out of the text openssl s_client writes around it" {
    const gpa = std.testing.allocator;
    const text = "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN=example.com\n   i:CN=Example CA\n" ++
        "-----BEGIN CERTIFICATE-----\nZm9vYmFy\n-----END CERTIFICATE-----\n 1 s:CN=Example CA\n   i:CN=Example Root\n" ++
        "-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----\n---\nServer certificate\nsubject=CN=example.com\n---\n";
    var chain = try Blocks.all(gpa, text, .certificate, .{});
    defer chain.deinit();
    try expect.equal(@as(usize, 2), chain.items.len);
    try expect.equalSlices(u8, "foobar", chain.items[0]);
    try expect.equalSlices(u8, "f", chain.items[1]);
}

test "credential PEM holds a text to its limits, each at its last value" {
    const gpa = std.testing.allocator;
    const text = "-----BEGIN X-----\nZm9vYmFy\n-----END X-----\n-----BEGIN X-----\nZg==\n-----END X-----\n";
    var taken = try Blocks.all(gpa, text, .other, .{ .bytes = .fromRaw(text.len), .block_bytes = .fromRaw(6), .blocks = .fromRaw(2) });
    taken.deinit();
    try expect.failure(error.InputLimit, Blocks.all(std.testing.failing_allocator, text, .other, .{ .bytes = .fromRaw(text.len - 1) }));
    try expect.failure(error.InputLimit, Blocks.all(gpa, text, .other, .{ .block_bytes = .fromRaw(5) }));
    try expect.failure(error.InputLimit, Blocks.all(gpa, text, .other, .{ .blocks = .fromRaw(1) }));
    // A block of no bytes is nothing any parser takes.
    try expect.failure(error.InputLimit, Blocks.all(gpa, "-----BEGIN X-----\n-----END X-----\n", .other, .{}));
}

test "credential PEM: a text cut anywhere is refused or gives fewer whole blocks, never part of one" {
    const gpa = std.testing.allocator;
    for (0..three.len) |len| {
        var cut = Blocks.all(gpa, three[0..len], .certificate, .{}) catch |err| {
            try std.testing.expect(err == error.InvalidPem or err == error.NoBlock);
            continue;
        };
        defer cut.deinit();
        try expect.equalSlices(u8, "foobar", cut.items[0]);
        if (cut.items.len == 2) try expect.equalSlices(u8, "f", cut.items[1]);
    }
}

test "credential PEM allocation failures leave nothing behind" {
    var no_resize = shakedown.alloc.NoResize.init(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), picks, .{});
}

fn picks(gpa: std.mem.Allocator) !void {
    var chain = try Blocks.all(gpa, three, .certificate, .{});
    chain.deinit();
    var key = try Blocks.one(gpa, three, .private_key, .{});
    key.deinit(gpa);
    // The error's own path releases the block it held.
    if (Blocks.one(gpa, three, .certificate, .{})) |_| return error.TestUnexpectedResult else |err| if (err != error.SeveralBlocks) return err;
}

test "fuzz PEM blocks: what is read is written and read again as the same bytes" {
    try shakedown.check(std.testing.allocator, {}, blocksInput, .{ .cases = 64 });
}

fn blocksInput(_: void, case: *shakedown.Case) !void {
    var buffer: [8192]u8 = undefined;
    try readAgain(inputs.draw(case, &buffer, &.{ three, testdata.file("credentials/testdata/p256.cert.pem"), testdata.file("credentials/testdata/p256.legacy-aes128.pem") }, 96));
}

test "PEM blocks read again: every example" {
    for ([_][]const u8{ three, testdata.file("credentials/testdata/p256.cert.pem"), "", "-----BEGIN ", "-----BEGIN X-----" }) |text| try readAgain(text);
}

fn readAgain(text: []const u8) !void {
    const gpa = std.testing.allocator;
    var reader: Blocks.Reader = .init(text, .{});
    while (true) {
        // fuzzed text may be sound or not; the target checks only the blocks it gives
        var block = (reader.next(gpa) catch return) orelse return;
        defer block.deinit(gpa);
        var written: std.Io.Writer.Allocating = .init(gpa);
        defer written.deinit();
        try Pem.write(&written.writer, block.label, block.der());
        var again: Blocks.Reader = .init(written.written(), .{});
        var same = (try again.next(gpa)).?;
        defer same.deinit(gpa);
        try expect.equalSlices(u8, block.label, same.label);
        try expect.equalSlices(u8, block.der(), same.der());
        try std.testing.expect(try again.next(gpa) == null);
    }
}
