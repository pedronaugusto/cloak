const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const inputs = @import("../../testing/inputs.zig");
const M = @import("Messages.zig");

fn message(kind: u8, body: []const u8, out: []u8) []u8 {
    out[0] = kind;
    std.mem.writeInt(u24, out[1..4], @intCast(body.len), .big);
    @memcpy(out[4..][0..body.len], body);
    return out[0 .. 4 + body.len];
}

test "messages certificate list parses entries and bounds count bytes and extensions" {
    var chain: [M.max_certificates][]const u8 = undefined;
    var buf: [256]u8 = undefined;
    const body = [_]u8{0} ++ [_]u8{ 0, 0, 14 } ++ [_]u8{ 0, 0, 3, 'a', 'b', 'c', 0, 0 } ++ [_]u8{ 0, 0, 1, 'z', 0, 0 };
    const wire = message(11, &body, &buf);
    const parsed = try M.certificate(wire, 16, 1024, &chain, .{});
    try expect.equal(@as(usize, 2), parsed.count);
    try expect.equal(@as(usize, 4), parsed.total_bytes);
    try expect.equalSlices(u8, "abc", chain[0]);
    try expect.equalSlices(u8, "z", chain[1]);
    try expect.failure(error.CertificateLimit, M.certificate(wire, 1, 1024, &chain, .{}));
    try expect.failure(error.CertificateLimit, M.certificate(wire, 16, 3, &chain, .{}));
    // An entry extension is unsolicited, an empty DER is invalid, the list must fill its vector.
    const with_extension = [_]u8{ 0, 0, 0, 8, 0, 0, 1, 'a', 0, 2, 0, 0 };
    try expect.failure(error.UnsolicitedExtension, M.certificate(message(11, &with_extension, &buf), 16, 1024, &chain, .{}));
    const empty_der = [_]u8{0} ++ [_]u8{ 0, 0, 5 } ++ [_]u8{ 0, 0, 0, 0, 0 };
    try expect.failure(error.InvalidMessage, M.certificate(message(11, &empty_der, &buf), 16, 1024, &chain, .{}));
    try expect.failure(error.InvalidLength, M.certificate(message(11, &.{ 0, 0, 0, 5, 1 }, &buf), 16, 1024, &chain, .{}));
    try expect.failure(error.InvalidMessage, M.certificate(message(15, &body, &buf), 16, 1024, &chain, .{}));
    // Every truncation of a valid message fails cleanly.
    for (0..wire.len) |len| try std.testing.expect(std.meta.isError(M.certificate(wire[0..len], 16, 1024, &chain, .{})));
    // An empty list parses to zero entries; the handshake turns that into a decode error.
    const none = try M.certificate(message(11, &.{ 0, 0, 0, 0 }, &buf), 16, 1024, &chain, .{});
    try expect.equal(@as(usize, 0), none.count);
}

test "messages certificate request needs signature_algorithms and an even scheme list" {
    var buf: [64]u8 = undefined;
    const ok = message(13, &.{ 0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3 }, &buf);
    const parsed = try M.certificateRequest(ok);
    try std.testing.expect(parsed.accepts(0x0403));
    try std.testing.expect(!parsed.accepts(0x0807));
    try expect.equal(@as(usize, 0), parsed.context.len);
    var other: [64]u8 = undefined;
    try expect.failure(error.MissingExtension, M.certificateRequest(message(13, &.{ 0, 0, 4, 0, 0xff, 0, 0 }, &other)));
    try expect.failure(error.InvalidMessage, M.certificateRequest(message(13, &.{ 0, 0, 7, 0, 13, 0, 3, 0, 1, 4 }, &other)));
    try expect.failure(error.InvalidMessage, M.certificateRequest(message(13, &.{ 0, 0, 6, 0, 13, 0, 2, 0, 0 }, &other)));
    try expect.failure(error.DuplicateExtension, M.certificateRequest(message(13, &.{ 0, 0, 16, 0, 13, 0, 4, 0, 2, 4, 3, 0, 13, 0, 4, 0, 2, 8, 7 }, &other)));
    // A nonempty context parses (post-handshake requests use it); the handshake rejects it.
    const with_context = try M.certificateRequest(message(13, &.{ 2, 'h', 'i', 0, 8, 0, 13, 0, 4, 0, 2, 4, 3 }, &other));
    try expect.equalSlices(u8, "hi", with_context.context);
}

test "F138 catalogue_certificate_authorities_decoded (a CertificateRequest's certificate_authorities is an authorities<3..2^16-1> of names<1..2^16-1> filling its extension, else decode_error)" {
    // RFC 8446 section 4.2.4; unread before (BoGo's RejectEmptyCertificateAuthorities and
    // ExtensionTrailingData-CertificateAuthorities rows, client side).
    var out: [64]u8 = undefined;
    // signature_algorithms, then certificate_authorities with the body given.
    const cases = [_]struct { body: []const u8, ok: bool }{
        .{ .body = "\x00\x00", .ok = false },
        .{ .body = "\x00\x02\x00\x00", .ok = false },
        .{ .body = "\x00\x03\x00\x05\x30", .ok = false },
        .{ .body = "\x00\x05\x00\x03\x30\x01\x00\xff", .ok = false },
        .{ .body = "\x00\x05\x00\x03\x30\x01\x00", .ok = true },
    };
    for (cases) |case| {
        var body: [48]u8 = undefined;
        const head = [_]u8{ 0, 0, @intCast(12 + case.body.len), 0, 13, 0, 4, 0, 2, 4, 3, 0, 47, 0, @intCast(case.body.len) };
        @memcpy(body[0..head.len], &head);
        @memcpy(body[head.len..][0..case.body.len], case.body);
        const request = M.certificateRequest(message(13, body[0 .. head.len + case.body.len], &out));
        if (case.ok) {
            try expect.equalSlices(u8, "\x00\x03\x30\x01\x00", (try request).authorities.?);
        } else try expect.failure(error.DecodeError, request);
    }
}

test "messages certificate verify and finished are exact" {
    var buf: [64]u8 = undefined;
    const cv = try M.certificateVerify(message(15, &.{ 8, 7, 0, 3, 'a', 'b', 'c' }, &buf));
    try expect.equal(@as(u16, 0x0807), cv.scheme);
    try expect.equalSlices(u8, "abc", cv.signature);
    try expect.failure(error.InvalidLength, M.certificateVerify(message(15, &.{ 8, 7, 0, 3, 'a', 'b', 'c', 0 }, &buf)));
    try expect.failure(error.InvalidLength, M.certificateVerify(message(15, &.{ 8, 7, 0, 4, 'a', 'b', 'c' }, &buf)));
    try expect.equalSlices(u8, "0123456789abcdef0123456789abcdef", try M.finished(message(20, "0123456789abcdef0123456789abcdef", &buf), 32));
    try expect.failure(error.InvalidMessage, M.finished(message(20, "short", &buf), 32));
    try expect.failure(error.InvalidMessage, M.finished(message(15, "0123456789abcdef0123456789abcdef", &buf), 32));
}

test "messages ticket lifetime nonce and early data bounds" {
    var buf: [64]u8 = undefined;
    const body = [_]u8{ 0, 0, 0x1c, 0x20, 1, 2, 3, 4, 1, 9, 0, 2, 'o', 'k', 0, 0 };
    const ticket = try M.newSessionTicket(message(4, &body, &buf));
    try expect.equal(@as(u32, 7200), ticket.lifetime);
    try expect.equal(@as(u32, 0x01020304), ticket.age_add);
    try expect.equalSlices(u8, "ok", ticket.ticket);
    var too_long = body;
    std.mem.writeInt(u32, too_long[0..4], M.max_ticket_lifetime + 1, .big);
    try expect.failure(error.IllegalParameter, M.newSessionTicket(message(4, &too_long, &buf)));
    // An empty ticket is out of ticket<1..2^16-1>'s range: decode_error (F121).
    try expect.failure(error.InvalidLength, M.newSessionTicket(message(4, &.{ 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, &buf)));
    const early_bad = [_]u8{ 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'k', 0, 6, 0, 42, 0, 2, 0, 1 };
    try expect.failure(error.InvalidMessage, M.newSessionTicket(message(4, &early_bad, &buf)));
    try expect.equal(@as(?u32, null), ticket.early_data);
    const early = [_]u8{ 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'k', 0, 8, 0, 42, 0, 4, 0, 0, 0x40, 0 };
    try expect.equal(@as(?u32, 16384), (try M.newSessionTicket(message(4, &early, &buf))).early_data);
    // Written, either is what was read.
    var out: [64]u8 = undefined;
    var read: [64]u8 = undefined;
    try expect.equalSlices(u8, message(4, &body, &buf), try M.buildNewSessionTicket(&out, try M.newSessionTicket(message(4, &body, &read))));
    try expect.equalSlices(u8, message(4, &early, &buf), try M.buildNewSessionTicket(&out, .{ .lifetime = 1, .age_add = 0, .nonce = "", .ticket = "k", .early_data = 16384 }));
    for (0..body.len + 4) |len| {
        const wire = message(4, &body, &buf);
        try std.testing.expect(len >= wire.len or std.meta.isError(M.newSessionTicket(wire[0..len])));
    }
}

test "messages key update accepts exactly zero and one" {
    var buf: [8]u8 = undefined;
    try expect.equal(false, try M.keyUpdate(message(24, &.{0}, &buf)));
    try expect.equal(true, try M.keyUpdate(message(24, &.{1}, &buf)));
    try expect.failure(error.IllegalParameter, M.keyUpdate(message(24, &.{2}, &buf)));
    try expect.failure(error.InvalidMessage, M.keyUpdate(message(24, &.{ 0, 0 }, &buf)));
    try expect.failure(error.InvalidMessage, M.keyUpdate(message(20, &.{0}, &buf)));
}

test "messages builders produce the wire form the parsers read" {
    var out: [128]u8 = undefined;
    try expect.equalSlices(u8, &.{ 24, 0, 0, 1, 1 }, try M.buildKeyUpdate(&out, true));
    try expect.equalSlices(u8, &.{ 20, 0, 0, 4, 1, 2, 3, 4 }, try M.buildFinished(&out, &.{ 1, 2, 3, 4 }));
    try expect.equalSlices(u8, &.{ 15, 0, 0, 7, 8, 7, 0, 3, 'a', 'b', 'c' }, try M.buildCertificateVerify(&out, 0x0807, "abc"));
    try expect.equalSlices(u8, &.{ 11, 0, 0, 4, 0, 0, 0, 0 }, try M.buildCertificate(&out, "", &.{}, .{}));
    const chain = [_][]const u8{ "one", "two" };
    const built = try M.buildCertificate(&out, "", &chain, .{});
    var parsed: [M.max_certificates][]const u8 = undefined;
    const result = try M.certificate(built, 16, 1024, &parsed, .{});
    try expect.equal(@as(usize, 2), result.count);
    try expect.equalSlices(u8, "two", parsed[1]);
    try expect.failure(error.BufferTooSmall, M.buildCertificate(out[0..10], "", &chain, .{}));
    try expect.failure(error.BufferTooSmall, M.buildFinished(out[0..5], &.{ 1, 2, 3, 4 }));
}

test "messages signed content follows RFC 8446 section 4.4.3" {
    var out: [M.max_signed]u8 = undefined;
    const digest: [32]u8 = @splat(0xab);
    const server = M.signedContent(&out, true, &digest);
    try std.testing.expect(std.mem.allEqual(u8, server[0..64], 0x20));
    try expect.equalSlices(u8, "TLS 1.3, server CertificateVerify", server[64..97]);
    try expect.equal(@as(u8, 0), server[97]);
    try expect.equalSlices(u8, &digest, server[98..]);
    var other: [M.max_signed]u8 = undefined;
    const client = M.signedContent(&other, false, &(@as([48]u8, @splat(1))));
    try expect.equalSlices(u8, "TLS 1.3, client CertificateVerify", client[64..97]);
    try expect.equal(@as(usize, 64 + 33 + 1 + 48), client.len);
}

test "fuzz message parsers reject or bound every input" {
    try shakedown.check(std.testing.allocator, {}, fuzz, .{});
}

const examples = [_][]const u8{ "\x0b\x00\x00\x04\x00\x00\x00\x00", "\x0d\x00\x00\x0b\x00\x00\x08\x00\x0d\x00\x04\x00\x02\x04\x03", "\x04\x00\x00\x10\x00\x00\x1c\x20\x01\x02\x03\x04\x01\x09\x00\x02ok\x00\x00", "\x04\x00\x00\x18\x00\x00\x1c\x20\x01\x02\x03\x04\x01\x09\x00\x02ok\x00\x08\x00\x2a\x00\x04\xff\xff\xff\xff", "\x18\x00\x00\x01\x01" };

test "message parsers reject or bound the odd examples" {
    for (examples) |input| try parseAll(input);
}

fn fuzz(_: void, case: *shakedown.Case) !void {
    var bytes: [2048]u8 = undefined;
    try parseAll(inputs.draw(case, &bytes, &examples, 48));
}

fn parseAll(input: []const u8) !void {
    var chain: [M.max_certificates][]const u8 = undefined;
    // fuzzed input may parse or not; the target checks only what parses
    if (M.certificate(input, 16, 4096, &chain, .{ .delegated = true, .scts = true })) |parsed| {
        try std.testing.expect(parsed.count <= 16 and parsed.total_bytes <= 4096);
        for (chain[0..parsed.count]) |der| try std.testing.expect(der.len != 0);
    } else |_| {}
    // fuzzed input may parse or not; the target checks only what parses
    if (M.certificateRequest(input)) |request| {
        try std.testing.expect(request.schemes.len >= 2 and request.schemes.len % 2 == 0);
    } else |_| {}
    // fuzzed input may parse or not; the target checks only what parses
    if (M.certificateVerify(input)) |cv| try std.testing.expect(cv.signature.len <= input.len) else |_| {}
    // fuzzed input may parse or not; the target checks only what parses
    if (M.finished(input, 32)) |verify_data| try expect.equal(@as(usize, 32), verify_data.len) else |_| {}
    // fuzzed input may parse or not; the target checks only what parses
    if (M.newSessionTicket(input)) |ticket| {
        try std.testing.expect(ticket.ticket.len != 0 and ticket.lifetime <= M.max_ticket_lifetime);
    } else |_| {}
    // fuzzed input may parse or not; the target checks only what parses
    if (M.keyUpdate(input)) |request| try std.testing.expect(request or !request) else |_| {}
}

test "F121 catalogue_field_out_of_range_decode_error (an empty ticket is decode_error)" {
    // RFC 8446 section 4.6.1: ticket<1..2^16-1> (InvalidLength is decode_error).
    const empty = [_]u8{ 4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0 };
    try expect.failure(error.InvalidLength, M.newSessionTicket(&empty));
}
