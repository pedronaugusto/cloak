const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const inputs = @import("../../testing/inputs.zig");
const ClientHello = @import("ClientHello.zig");
const Hello = @import("Hello.zig");
const Transport = @import("../crypto/Suite.zig").Transport;

fn encode(out: []u8, options: Hello.Options, session: []const u8, cookie: []const u8) ![]u8 {
    const x: [32]u8 = @splat(7);
    const shares = [_]Hello.Share{.{ .group = .x25519, .bytes = &x }};
    return Hello.client(out, &@as([32]u8, @splat(9)), session, "", &shares, cookie, options, .{});
}

test "client hello parser reads what the client encoder writes" {
    var out: [4096]u8 = undefined;
    const wire = try encode(&out, .{ .sni = "example.com", .alpn = &.{ "h2", "http/1.1" }, .transport = .quic, .parameters = "tp" }, "", "");
    const hello = try ClientHello.parse(wire, .quic);
    try expect.equalSlices(u8, "example.com", hello.server_name);
    try std.testing.expect(hello.offers13() and !hello.offers12());
    try std.testing.expect(hello.offersSuite(0x1301) and hello.offersSuite(0x1303) and hello.offersSuite(0x1302));
    try std.testing.expect(hello.offersGroup(.x25519_mlkem768) and hello.offersGroup(.p384));
    try std.testing.expect(hello.accepts(0x0403) and hello.accepts(0x0807) and !hello.accepts(0x0201));
    try std.testing.expect(hello.shareFor(.x25519) != null and hello.shareFor(.p256) == null);
    try std.testing.expect(!hello.sharesOutsideGroups());
    try expect.equalSlices(u8, "tp", hello.parameters.?);
    try expect.equalSlices(u8, "h2", hello.selectAlpn(&.{ "h3", "h2" }).?);
    try std.testing.expect(hello.selectAlpn(&.{"h3"}) == null);
    try std.testing.expect(!hello.early_data and !hello.has_psk);
}

test "client hello parser rejects hostile structure" {
    var out: [4096]u8 = undefined;
    const good = try encode(&out, .{ .sni = "example.com" }, "0123456789abcdef0123456789abcdef", "");
    var copy: [4096]u8 = undefined;
    // Truncation at every length is a length error.
    for (0..good.len) |len| try std.testing.expect(std.meta.isError(ClientHello.parse(good[0..len], .stream)));
    // A session id above 32 bytes, an odd suite list, a non-null compression method.
    @memcpy(copy[0..good.len], good);
    copy[38] = 33;
    try std.testing.expect(std.meta.isError(ClientHello.parse(copy[0..good.len], .stream)));
    @memcpy(copy[0..good.len], good);
    copy[38 + 1 + 32 + 1] = 5;
    try std.testing.expect(std.meta.isError(ClientHello.parse(copy[0..good.len], .stream)));
    // Trailing bytes after the extension block.
    @memcpy(copy[0..good.len], good);
    copy[good.len] = 0;
    std.mem.writeInt(u24, copy[1..4], @intCast(good.len - 3), .big);
    try expect.failure(error.InvalidLength, ClientHello.parse(copy[0 .. good.len + 1], .stream));
}

test "client hello parser enforces extension rules" {
    // body: version, random, empty session, one suite, null compression, then extensions.
    const prefix = "\x03\x03rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr\x00\x00\x02\x13\x01\x01\x00";
    const versions = "\x00\x2b\x00\x03\x02\x03\x04";
    const zeros32: [32]u8 = @splat(0);
    // One identity "x" aged zero, and its 32-byte binder.
    const psk = "\x00\x29\x00\x2c\x00\x07\x00\x01x\x00\x00\x00\x00\x00\x21\x20" ++ zeros32;
    const modes = "\x00\x2d\x00\x02\x01\x01";
    const cases = [_]struct { extensions: []const u8, err: ?anyerror }{
        .{ .extensions = versions, .err = null },
        .{ .extensions = "", .err = null },
        .{ .extensions = versions ++ versions, .err = error.DuplicateExtension },
        .{ .extensions = versions ++ "\x00\x2a\x00\x01x", .err = error.DecodeError },
        .{ .extensions = versions ++ psk ++ modes, .err = error.IllegalParameter },
        .{ .extensions = versions ++ modes ++ psk, .err = null },
        .{ .extensions = versions ++ psk, .err = error.MissingExtension },
        // F68: an offer that is not two lists, an empty identity, a short binder, counts that differ.
        .{ .extensions = versions ++ modes ++ "\x00\x29\x00\x01x", .err = error.InvalidLength },
        .{ .extensions = versions ++ modes ++ "\x00\x29\x00\x2b\x00\x06\x00\x00\x00\x00\x00\x00\x00\x21\x20" ++ zeros32, .err = error.DecodeError },
        .{ .extensions = versions ++ modes ++ "\x00\x29\x00\x2b\x00\x07\x00\x01x\x00\x00\x00\x00\x00\x20\x1f" ++ zeros32[0..31], .err = error.DecodeError },
        .{ .extensions = versions ++ modes ++ "\x00\x29\x00\x33\x00\x0e\x00\x01x\x00\x00\x00\x00\x00\x01y\x00\x00\x00\x00\x00\x21\x20" ++ zeros32, .err = error.IllegalParameter },
        .{ .extensions = versions ++ "\x00\x00\x00\x0c\x00\x0a\x00\x00\x07a b c.d", .err = error.IllegalParameter },
        .{ .extensions = versions ++ "\x00\x0a\x00\x03\x00\x01\x00", .err = error.DecodeError },
        .{ .extensions = versions ++ "\x00\x33\x00\x0e\x00\x0c\x00\x1d\x00\x02xx\x00\x1d\x00\x02xx", .err = error.IllegalParameter },
        .{ .extensions = versions ++ "\x00\x10\x00\x04\x00\x02\x00h", .err = error.DecodeError },
    };
    for (cases) |case| {
        var message: [256]u8 = undefined;
        const body_len = prefix.len + 2 + case.extensions.len;
        message[0] = 1;
        std.mem.writeInt(u24, message[1..4], @intCast(body_len), .big);
        @memcpy(message[4..][0..prefix.len], prefix);
        std.mem.writeInt(u16, message[4 + prefix.len ..][0..2], @intCast(case.extensions.len), .big);
        @memcpy(message[6 + prefix.len ..][0..case.extensions.len], case.extensions);
        const wire = message[0 .. 4 + body_len];
        if (case.err) |expected| {
            try expect.failure(expected, ClientHello.parse(wire, .stream));
        } else _ = try ClientHello.parse(wire, .stream);
    }
}

test "client hello fingerprint ignores the extensions a retry may change" {
    var first_buf: [4096]u8 = undefined;
    var second_buf: [4096]u8 = undefined;
    const x: [32]u8 = @splat(7);
    const p256: [65]u8 = @splat(4);
    const random: [32]u8 = @splat(1);
    const first = try ClientHello.parse(try Hello.client(&first_buf, &random, "", "", &.{.{ .group = .x25519, .bytes = &x }}, "", .{ .sni = "example.com" }, .{}), .stream);
    const second = try ClientHello.parse(try Hello.client(&second_buf, &random, "", "", &.{.{ .group = .p256, .bytes = &p256 }}, "cookie", .{ .sni = "example.com" }, .{}), .stream);
    try expect.equal(first.fingerprint(), second.fingerprint());
    // A changed name, ALPN list or random is a different hello.
    const renamed = try ClientHello.parse(try Hello.client(&second_buf, &random, "", "", &.{.{ .group = .p256, .bytes = &p256 }}, "", .{ .sni = "example.net" }, .{}), .stream);
    try std.testing.expect(!std.mem.eql(u8, &first.fingerprint(), &renamed.fingerprint()));
    const other_random: [32]u8 = @splat(2);
    const reseeded = try ClientHello.parse(try Hello.client(&second_buf, &other_random, "", "", &.{.{ .group = .x25519, .bytes = &x }}, "", .{ .sni = "example.com" }, .{}), .stream);
    try std.testing.expect(!std.mem.eql(u8, &first.fingerprint(), &reseeded.fingerprint()));
}

/// A QUIC hello that offers early data with a ticket.
fn earlyHello(out: []u8) ![]u8 {
    const x: [32]u8 = @splat(7);
    const ticket: [40]u8 = @splat(5);
    const offers = [_]Hello.PskOffer{.{ .identity = &ticket, .age = 0x01020304, .binder_len = 32 }};
    const wire = try Hello.client(out, &@as([32]u8, @splat(9)), "", "", &.{.{ .group = .x25519, .bytes = &x }}, "", .{ .sni = "example.com", .alpn = &.{"h3"}, .transport = .quic, .parameters = "tp" }, .{ .modes = true, .offers = &offers, .early = true });
    // The binder, which its writer fills in.
    @memset(wire[wire.len - 32 ..], 0xbb);
    return wire;
}

test "a QUIC hello's early data, its ticket, age and binder are read as they were written" {
    var out: [1024]u8 = undefined;
    const wire = try earlyHello(&out);
    const hello = try ClientHello.parse(wire, .quic);
    try std.testing.expect(hello.early_data and hello.has_psk and hello.psk_dhe);
    const offer = hello.pskIdentity(0).?;
    try expect.equalSlices(u8, &@as([40]u8, @splat(5)), offer.identity);
    try expect.equal(@as(u32, 0x01020304), offer.age);
    try expect.equalSlices(u8, &@as([32]u8, @splat(0xbb)), hello.pskBinder(0));
    try std.testing.expect(hello.pskIdentity(1) == null);
}

test "fuzz client hello parser" {
    try shakedown.check(std.testing.allocator, {}, fuzz, .{});
}

fn fuzz(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    var bytes: [4096]u8 = undefined;
    var input: []u8 = inputs.draw(case, &bytes, &.{}, 48);
    var real: [1024]u8 = undefined;
    var transport: Transport = .stream;
    if (shakedown.gen.boolean(s)) {
        // Start from a real hello, QUIC's with early data among them, and overwrite a few bytes of it.
        if (shakedown.gen.boolean(s)) transport = .quic;
        const seed = if (transport == .quic) try earlyHello(&real) else try encode(&real, .{ .sni = "example.com", .alpn = &.{"h2"} }, "", "");
        for (0..shakedown.gen.int(s, u3)) |_| seed[shakedown.gen.intRange(s, u16, 0, @intCast(seed.len - 1))] = shakedown.gen.int(s, u8);
        input = seed;
    }
    // a fuzzed hello may parse or not; the target checks only what parses
    if (ClientHello.parse(input, transport)) |hello| {
        try std.testing.expect(hello.random.len == 32 and hello.session.len <= 32);
        // Every identity a server may look at has a binder of a digest's length.
        var index: usize = 0;
        while (hello.pskIdentity(index)) |_| : (index += 1) try std.testing.expect(hello.pskBinder(index).len >= 32);
        // No supported_versions extension (a TLS 1.2 hello, or the extension's type edited away) leaves no versions.
        try std.testing.expect(hello.versions.len == 0 or (hello.versions.len >= 2 and hello.versions.len % 2 == 0));
        try std.testing.expect(hello.suites.len >= 2);
        _ = hello.fingerprint();
        _ = hello.shareFor(.x25519);
        _ = hello.selectAlpn(&.{"h2"});
        _ = hello.sharesOutsideGroups();
    } else |_| {}
}

test "client hello without an extension block parses and offers no version" {
    // A TLS 1.2 style hello: version, random, empty session, one suite, null compression, nothing more.
    const body = "\x03\x03rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr\x00\x00\x02\xc0\x2b\x01\x00";
    var message: [64]u8 = undefined;
    message[0] = 1;
    std.mem.writeInt(u24, message[1..4], body.len, .big);
    @memcpy(message[4..][0..body.len], body);
    const hello = try ClientHello.parse(message[0 .. 4 + body.len], .stream);
    try std.testing.expect(!hello.offers13());
    try std.testing.expect(hello.offersSuite(0xc02b));
    try expect.equal(@as(usize, 0), hello.extensions.len);
}

/// A ClientHello whose extension block is supported_versions and `n` one-byte extensions with
/// IDs spread over every high byte, in the order `order` gives (0: ascending, 1: descending),
/// the extension of index `changed` (if any) holding another byte.
fn spreadHello(out: []u8, n: usize, order: u1, changed: ?usize) ![]const u8 {
    const prefix = "\x03\x03rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr\x00\x00\x02\x13\x01\x01\x00";
    const versions = "\x00\x2b\x00\x03\x02\x03\x04";
    var at: usize = 4 + prefix.len + 2;
    @memcpy(out[at..][0..versions.len], versions);
    at += versions.len;
    for (0..n) |k| {
        const i = if (order == 0) k else n - 1 - k;
        // IDs 0x0100 + 0x0101*i wrap over every high byte; none is a known extension's.
        const id: u16 = @truncate(0x0100 + 0x0101 * i);
        std.mem.writeInt(u16, out[at..][0..2], id, .big);
        std.mem.writeInt(u16, out[at + 2 ..][0..2], 1, .big);
        out[at + 4] = if (changed == i) 'y' else 'x';
        at += 5;
    }
    out[0] = 1;
    std.mem.writeInt(u24, out[1..4], @intCast(at - 4), .big);
    @memcpy(out[4..][0..prefix.len], prefix);
    std.mem.writeInt(u16, out[4 + prefix.len ..][0..2], @intCast(at - 6 - prefix.len), .big);
    return out[0..at];
}

test "F101 catalogue_extension_count_unbounded_unique (the retry fingerprint covers every extension of a large hello)" {
    var a: [8192]u8 = undefined;
    var b: [8192]u8 = undefined;
    for ([_]usize{ 3, 64, 200, 1000 }) |n| {
        const first = try ClientHello.parse(try spreadHello(&a, n, 0, null), .stream);
        const same = try ClientHello.parse(try spreadHello(&b, n, 0, null), .stream);
        try expect.equal(first.fingerprint(), same.fingerprint());
        for ([_]usize{ 0, n / 2, n - 1 }) |i| {
            const other = try ClientHello.parse(try spreadHello(&b, n, 0, i), .stream);
            try std.testing.expect(!std.mem.eql(u8, &first.fingerprint(), &other.fingerprint()));
        }
    }
}

test "F104 catalogue_retry_hello_extension_order (the retry fingerprint binds every extension's content, in ascending type order, not the order sent)" {
    // RFC 8446 section 4.1.2's MUST is the client's; the server compares what the second hello
    // offers, as BoringSSL, OpenSSL and rustls do: wolfSSL's second DTLS 1.3 hello reorders.
    var a: [8192]u8 = undefined;
    var b: [8192]u8 = undefined;
    for ([_]usize{ 3, 64, 1000 }) |n| {
        const ascending = try ClientHello.parse(try spreadHello(&a, n, 0, null), .stream);
        const descending = try ClientHello.parse(try spreadHello(&b, n, 1, null), .stream);
        try expect.equal(ascending.fingerprint(), descending.fingerprint());
        // Reordered and changed is still a different hello, wherever the change sits.
        for ([_]usize{ 0, n / 2, n - 1 }) |i| {
            const changed = try ClientHello.parse(try spreadHello(&b, n, 1, i), .stream);
            try std.testing.expect(!std.mem.eql(u8, &ascending.fingerprint(), &changed.fingerprint()));
        }
    }
}

/// A ClientHello with supported_versions, supported_groups listing `n` groups spread over every
/// high byte and a key share (one byte) for each, the share of index `repeat` (if any) naming
/// group 0's again and the one of index `outside` (if any) a group the list leaves out.
fn sharesHello(out: []u8, n: usize, repeat: ?usize, outside: ?usize) ![]const u8 {
    const prefix = "\x03\x03rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr\x00\x00\x02\x13\x01\x01\x00";
    const versions = "\x00\x2b\x00\x03\x02\x03\x04";
    var at: usize = 4 + prefix.len + 2;
    @memcpy(out[at..][0..versions.len], versions);
    at += versions.len;
    const group = struct {
        fn of(i: usize) u16 {
            return @truncate(0x0100 + 0x0101 * i);
        }
    }.of;
    std.mem.writeInt(u16, out[at..][0..2], 10, .big);
    std.mem.writeInt(u16, out[at + 2 ..][0..2], @intCast(2 + 2 * n), .big);
    std.mem.writeInt(u16, out[at + 4 ..][0..2], @intCast(2 * n), .big);
    at += 6;
    for (0..n) |i| {
        std.mem.writeInt(u16, out[at..][0..2], group(i), .big);
        at += 2;
    }
    std.mem.writeInt(u16, out[at..][0..2], 51, .big);
    std.mem.writeInt(u16, out[at + 2 ..][0..2], @intCast(2 + 5 * n), .big);
    std.mem.writeInt(u16, out[at + 4 ..][0..2], @intCast(5 * n), .big);
    at += 6;
    for (0..n) |i| {
        const id = if (repeat == i) group(0) else if (outside == i) group(n) else group(i);
        std.mem.writeInt(u16, out[at..][0..2], id, .big);
        std.mem.writeInt(u16, out[at + 2 ..][0..2], 1, .big);
        out[at + 4] = 'k';
        at += 5;
    }
    out[0] = 1;
    std.mem.writeInt(u24, out[1..4], @intCast(at - 4), .big);
    @memcpy(out[4..][0..prefix.len], prefix);
    std.mem.writeInt(u16, out[4 + prefix.len ..][0..2], @intCast(at - 6 - prefix.len), .big);
    return out[0..at];
}

test "F107 catalogue_key_share_count_unbounded_unique (any number of key shares, each group once and among the groups)" {
    // RFC 8446 section 4.2.8: client_shares<0..2^16-1> sets no count; a group shared twice is
    // illegal_parameter, and so is a share outside supported_groups. tlsfuzzer's
    // test-tls13-unrecognised-groups offers up to 246 (past 32 they were refused).
    var buf: [16384]u8 = undefined;
    for ([_]usize{ 3, 33, 246, 1000 }) |n| {
        const hello = try ClientHello.parse(try sharesHello(&buf, n, null, null), .stream);
        try std.testing.expect(!hello.sharesOutsideGroups());
        for ([_]usize{ 1, n / 2, n - 1 }) |i| {
            try expect.failure(error.IllegalParameter, ClientHello.parse(try sharesHello(&buf, n, i, null), .stream));
            const outside = try ClientHello.parse(try sharesHello(&buf, n, null, i), .stream);
            try std.testing.expect(outside.sharesOutsideGroups());
        }
    }
}

test "F109 catalogue_hello_decoded_before_judged (a hello whose lengths do not add up is decode_error, even when its misread compression methods lack null)" {
    // tlsfuzzer's test-invalid-client-hello-w-record-overflow: one TLS 1.2 hello with its
    // compression methods' length, its cipher suites' length or its session id's length changed.
    // RFC 8446 section 6 (and RFC 5246 section 7.2.2): a field out of its range, or a length that
    // does not fit the message, is decode_error; illegal_parameter is for a hello that decodes.
    const tail = "\x00\x3f\x00\x17\x00\x00\x00\x0a\x00\x06\x00\x04\x00\x17\x01\x00\x00\x0d\x00\x12\x00\x10\x02\x03\x02\x01\x04\x03\x04\x01\x05\x03\x05\x01\x06\x03\x06\x01\x00\x32\x00\x12\x00\x10\x02\x03\x02\x01\x04\x03\x04\x01\x05\x03\x05\x01\x06\x03\x06\x01\xff\x01\x00\x01\x00";
    const head = "\x01\x00\x00\x6a\x03\x03" ++ @as([32]u8, @splat(0));
    // An empty compression list is out of compression_methods<1..2^8-1>.
    try expect.failure(error.DecodeError, ClientHello.parse(head ++ "\x00\x00\x02\xc0\x2f\x00\x00" ++ tail, .stream));
    // 32 bytes of suites: the compression list read from the extensions has no null, and the
    // extensions' length then passes the message's end.
    try undecodable(head ++ "\x00\x00\x20\xc0\x2f\x01\x00" ++ tail);
    // A session id of 26 bytes swallows the suites.
    try undecodable(head ++ "\x1a\x00\x02\xc0\x2f\x01\x00" ++ tail);
    // The same hello, well formed, decodes; without the null method it is illegal_parameter.
    _ = try ClientHello.parse(head ++ "\x00\x00\x02\xc0\x2f\x01\x00" ++ tail, .stream);
    try expect.failure(error.IllegalParameter, ClientHello.parse(head ++ "\x00\x00\x02\xc0\x2f\x01\x01" ++ tail, .stream));
}

/// Refused as undecodable: a field out of range or a length past its container, both decode_error.
fn undecodable(wire: []const u8) !void {
    if (ClientHello.parse(wire, .stream)) |_| return error.TestUnexpectedResult else |err| switch (err) {
        error.DecodeError, error.InvalidLength => {},
        else => return err,
    }
}

test "F111 catalogue_hello_version_tolerance (a stream hello naming any version above TLS 1.2 without supported_versions offers TLS 1.2, 0xfefe too)" {
    // tlsfuzzer's test-version-numbers: RFC 5246 appendix E.1 and RFC 8446 section 4.2.1, a server
    // answers a higher legacy_version with the highest version it speaks. A stream knows no DTLS
    // numbering: 0xfefe is a version above TLS 1.2.
    const tail = "\x00\x00\x02\xc0\x2f\x01\x00\x00\x00";
    inline for (.{ "\x03\x03", "\x03\x04", "\x03\xfe", "\x04\x00", "\xfe\xfe", "\xff\xff" }) |version| {
        const wire = "\x01\x00\x00\x2b" ++ version ++ @as([32]u8, @splat(0)) ++ tail;
        const hello = try ClientHello.parse(wire, .stream);
        try std.testing.expect(hello.offers12());
        try std.testing.expect(!hello.offers13());
    }
    const old = try ClientHello.parse("\x01\x00\x00\x2b\x03\x02" ++ @as([32]u8, @splat(0)) ++ tail, .stream);
    try std.testing.expect(!old.offers12());
}

test "F145 catalogue_dtls_hello_version_tolerance (a datagram hello naming any version above DTLS 1.2 without supported_versions offers DTLS 1.2, 0xfdff too)" {
    // BoGo's MajorVersionTolerance-DTLS. DTLS numbers versions downward, so every number below
    // 0xfefd is above DTLS 1.2, a major version past 254 included (RFC 5246 appendix E.1, by
    // RFC 6347 section 4.1's numbering).
    const tail = "\x00\x00\x00\x02\xc0\x2b\x01\x00\x00\x00";
    inline for (.{ "\xfe\xfd", "\xfe\xfc", "\xfe\x00", "\xfd\xff", "\x03\x03" }) |version| {
        const wire = "\x01\x00\x00\x2c" ++ version ++ @as([32]u8, @splat(0)) ++ tail;
        const hello = try ClientHello.parse(wire, .datagram);
        try std.testing.expect(hello.offers12());
        try std.testing.expect(!hello.offers13());
    }
    // DTLS 1.0 (0xfeff) is below DTLS 1.2.
    const old = try ClientHello.parse("\x01\x00\x00\x2c\xfe\xff" ++ @as([32]u8, @splat(0)) ++ tail, .datagram);
    try std.testing.expect(!old.offers12());
}

/// A TLS 1.3 hello (one suite, null compression) carrying `extensions`, in `out`.
fn helloWith(out: []u8, extensions: []const u8) []const u8 {
    const prefix = "\x03\x03rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr\x00\x00\x02\x13\x01\x01\x00";
    const body_len = prefix.len + 2 + extensions.len;
    out[0] = 1;
    std.mem.writeInt(u24, out[1..4], @intCast(body_len), .big);
    @memcpy(out[4..][0..prefix.len], prefix);
    std.mem.writeInt(u16, out[4 + prefix.len ..][0..2], @intCast(extensions.len), .big);
    @memcpy(out[6 + prefix.len ..][0..extensions.len], extensions);
    return out[0 .. 4 + body_len];
}

test "F112 catalogue_server_name_ranges_decode_error (an empty server_name list or host name is decode_error; a name that is no host name is illegal_parameter)" {
    // tlsfuzzer's test-invalid-server-name-extension. RFC 6066 section 3: server_name_list<1..2^16-1>
    // and HostName<1..2^16-1>; a vector out of its range is decode_error (RFC 8446 section 6).
    var out: [256]u8 = undefined;
    // An empty list.
    try expect.failure(error.DecodeError, ClientHello.parse(helloWith(&out, "\x00\x00\x00\x02\x00\x00"), .stream));
    // One host_name entry, empty.
    try expect.failure(error.DecodeError, ClientHello.parse(helloWith(&out, "\x00\x00\x00\x05\x00\x03\x00\x00\x00"), .stream));
    // A name with a space decodes and is refused as a value.
    try expect.failure(error.IllegalParameter, ClientHello.parse(helloWith(&out, "\x00\x00\x00\x0c\x00\x0a\x00\x00\x07a b c.d"), .stream));
    const hello = try ClientHello.parse(helloWith(&out, "\x00\x00\x00\x0c\x00\x0a\x00\x00\x07a-b.c.d"), .stream);
    try expect.equalSlices(u8, "a-b.c.d", hello.server_name);
}

test "F127 catalogue_quic_parameters_off_quic_unsupported (quic_transport_parameters on another carrier is unsupported_extension)" {
    // RFC 9001 section 8.2: a fatal unsupported_extension alert MUST be sent when the extension
    // is received and the transport is not QUIC.
    var out: [256]u8 = undefined;
    try expect.failure(error.UnsolicitedExtension, ClientHello.parse(helloWith(&out, "\x00\x39\x00\x00"), .stream));
    const hello = try ClientHello.parse(helloWith(&out, "\x00\x39\x00\x00"), .quic);
    try expect.equal(@as(usize, 0), hello.parameters.?.len);
}

test "F138 catalogue_certificate_authorities_decoded (a ClientHello's certificate_authorities is an authorities<3..2^16-1> of names<1..2^16-1> filling its extension, else decode_error)" {
    // RFC 8446 section 4.2.4: `DistinguishedName authorities<3..2^16-1>`, each
    // `opaque DistinguishedName<1..2^16-1>`. Unread before (BoGo's RejectEmptyCertificateAuthorities
    // and ExtensionTrailingData-CertificateAuthorities rows, server side).
    var out: [256]u8 = undefined;
    // An empty list.
    try expect.failure(error.DecodeError, ClientHello.parse(helloWith(&out, "\x00\x2f\x00\x02\x00\x00"), .stream));
    // An empty name.
    try expect.failure(error.DecodeError, ClientHello.parse(helloWith(&out, "\x00\x2f\x00\x04\x00\x02\x00\x00"), .stream));
    // A name running past its list.
    try expect.failure(error.DecodeError, ClientHello.parse(helloWith(&out, "\x00\x2f\x00\x05\x00\x03\x00\x05\x30"), .stream));
    // A byte after the list.
    try expect.failure(error.DecodeError, ClientHello.parse(helloWith(&out, "\x00\x2f\x00\x08\x00\x05\x00\x03\x30\x01\x00\xff"), .stream));
    const hello = try ClientHello.parse(helloWith(&out, "\x00\x2f\x00\x07\x00\x05\x00\x03\x30\x01\x00"), .stream);
    try expect.equalSlices(u8, "\x00\x03\x30\x01\x00", hello.authorities.?);
}

test "PSK property: an offer parses exactly when it is OfferedPsks, and reads back its identities and binders" {
    // OfferedPsks (RFC 8446 section 4.2.11), as parse documents it: identities<7..2^16-1> of
    // identity<1..2^16-1> and an age, then binders<33..2^16-1> of binder<32..255>, one for each
    // identity, nothing after. A hello whose offer is that parses, and pskIdentity, pskBinder and
    // truncated read it back; any other is refused. Offers drawn well formed and then, half the
    // time, one byte changed, cut short or lengthened, against a decoder written from the RFC.
    try shakedown.check(std.testing.allocator, {}, offeredPsks, .{ .cases = 2048, .seed = 0x95c1 });
}

const Offer = struct {
    identities: [64]ClientHello.PskIdentity = undefined,
    binders: [64][]const u8 = undefined,
    count: usize = 0,
    /// The binders list with its length: what follows the part the binders cover.
    binders_wire: usize = 0,
};

/// OfferedPsks read from the RFC's grammar, by position, apart from the parser's Reader.
fn modelOffer(body: []const u8) ?Offer {
    var o: Offer = .{};
    if (body.len < 2) return null;
    const ids_len = std.mem.readInt(u16, body[0..2], .big);
    if (body.len < 4 + ids_len) return null;
    const ids = body[2..][0..ids_len];
    const binders_len = std.mem.readInt(u16, body[2 + ids_len ..][0..2], .big);
    if (body.len != 4 + ids_len + binders_len or ids_len == 0 or binders_len == 0) return null;
    const binders = body[4 + ids_len ..];
    var at: usize = 0;
    while (at < ids.len) : (o.count += 1) {
        if (at + 2 > ids.len or o.count == o.identities.len) return null;
        const n = std.mem.readInt(u16, ids[at..][0..2], .big);
        if (n == 0 or at + 2 + n + 4 > ids.len) return null;
        o.identities[o.count] = .{ .identity = ids[at + 2 ..][0..n], .age = std.mem.readInt(u32, ids[at + 2 + n ..][0..4], .big) };
        at += 2 + n + 4;
    }
    at = 0;
    var binder_count: usize = 0;
    while (at < binders.len) : (binder_count += 1) {
        const n = binders[at];
        if (n < 32 or at + 1 + n > binders.len or binder_count == o.binders.len) return null;
        o.binders[binder_count] = binders[at + 1 ..][0..n];
        at += 1 + n;
    }
    if (binder_count != o.count) return null;
    o.binders_wire = 2 + binders.len;
    return o;
}

fn offeredPsks(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    var body_buf: [1024]u8 = undefined;
    var w: usize = 4;
    const count = shakedown.gen.intRange(s, usize, 1, 4);
    for (0..count) |_| {
        // Now and then an empty identity, which the grammar refuses.
        const n = if (shakedown.gen.intRange(s, u8, 0, 15) == 0) 0 else shakedown.gen.intRange(s, usize, 1, 40);
        std.mem.writeInt(u16, body_buf[w..][0..2], @intCast(n), .big);
        for (body_buf[w + 2 ..][0 .. n + 4]) |*b| b.* = shakedown.gen.int(s, u8);
        w += 2 + n + 4;
    }
    // The body starts at 2: the identities list's length, then the list.
    std.mem.writeInt(u16, body_buf[2..4], @intCast(w - 4), .big);
    const binders_at = w;
    w += 2;
    // One binder for each identity, or now and then one too many or too few.
    const binders = switch (shakedown.gen.intRange(s, u8, 0, 15)) {
        0 => count + 1,
        1 => count - 1,
        else => count,
    };
    for (0..binders) |_| {
        const n = shakedown.gen.intRange(s, usize, 31, 48);
        body_buf[w] = @intCast(n);
        for (body_buf[w + 1 ..][0..n]) |*b| b.* = shakedown.gen.int(s, u8);
        w += 1 + n;
    }
    std.mem.writeInt(u16, body_buf[binders_at..][0..2], @intCast(w - binders_at - 2), .big);
    var body: []u8 = body_buf[2..w];
    switch (shakedown.gen.intRange(s, u8, 0, 5)) {
        0 => body[shakedown.gen.intRange(s, usize, 0, body.len - 1)] ^= shakedown.gen.intRange(s, u8, 1, 255),
        1 => body = body[0..shakedown.gen.intRange(s, usize, 0, body.len - 1)],
        2 => {
            body_buf[w] = shakedown.gen.int(s, u8);
            body = body_buf[2 .. w + 1];
        },
        else => {},
    }
    // supported_versions and psk_key_exchange_modes, then the offer, last as it must be.
    var extensions: [1100]u8 = undefined;
    const lead = "\x00\x2b\x00\x03\x02\x03\x04\x00\x2d\x00\x02\x01\x01\x00\x29";
    @memcpy(extensions[0..lead.len], lead);
    std.mem.writeInt(u16, extensions[lead.len..][0..2], @intCast(body.len), .big);
    @memcpy(extensions[lead.len + 2 ..][0..body.len], body);
    var out: [1200]u8 = undefined;
    const wire = helloWith(&out, extensions[0 .. lead.len + 2 + body.len]);

    const model = modelOffer(body);
    const hello = ClientHello.parse(wire, .stream) catch {
        try std.testing.expect(model == null);
        return;
    };
    const m = model orelse return error.TestUnexpectedResult;
    try std.testing.expect(hello.has_psk);
    for (m.identities[0..m.count], m.binders[0..m.count], 0..) |identity, binder, i| {
        const got = hello.pskIdentity(i).?;
        try expect.equalSlices(u8, identity.identity, got.identity);
        try expect.equal(identity.age, got.age);
        try expect.equalSlices(u8, binder, hello.pskBinder(i));
    }
    try std.testing.expect(hello.pskIdentity(m.count) == null);
    // The binders cover the hello up to their list, which ends it.
    try expect.equalSlices(u8, wire[0 .. wire.len - m.binders_wire], hello.truncated(wire));
}
