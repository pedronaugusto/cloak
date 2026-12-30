const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const inputs = @import("../../testing/inputs.zig");
const Handshake = @import("Handshake.zig");
const Suite13 = @import("../crypto/Suite.zig").Suite13;
const Group = @import("../crypto/Group.zig").Group;
const QuicPair = @import("../../testing/QuicPair.zig").QuicPair;
const peer_module = @import("../../testing/Peer.zig");
const Alert = @import("../wire/Alert.zig").Alert;

fn retrying(group: Group) ?Group {
    return if (group == .p256 or group == .p384) group else null;
}

test "quic handshake completes for every suite and group and hands off matching secrets" {
    inline for (std.enums.values(Suite13)) |suite| {
        inline for (.{ Group.x25519, Group.x25519_mlkem768, Group.p256 }) |group| {
            const P = QuicPair(suite);
            const pair = try P.init(std.testing.allocator, .{ .group = group, .retry = retrying(group), .alpn = "h3" }, .{});
            defer pair.deinit();
            try pair.run();
            try std.testing.expect(pair.authenticated);
            // Four traffic secrets, each once, matching the peer's independent derivation.
            try expect.equal(@as(usize, 4), pair.secrets.items.len);
            const s = pair.secrets.items;
            try expect.equal(Handshake.Level.handshake, s[0].level);
            try expect.equal(Handshake.Direction.read, s[0].direction);
            try expect.equalSlices(u8, &pair.peer.server_hs, s[0].bytes[0..s[0].len]);
            try expect.equal(Handshake.Direction.write, s[1].direction);
            try expect.equalSlices(u8, &pair.peer.client_hs, s[1].bytes[0..s[1].len]);
            try expect.equal(Handshake.Level.application, s[2].level);
            try expect.equalSlices(u8, &pair.peer.server_app, s[2].bytes[0..s[2].len]);
            try expect.equalSlices(u8, &pair.peer.client_app, s[3].bytes[0..s[3].len]);
            // The server's transport parameters arrived before authentication completed.
            try expect.equalSlices(u8, "server-params", pair.peer_parameters.items);
            try expect.equalSlices(u8, "server-params", pair.hs.info().?.peer_parameters);
            // The first flight carries our parameters and no legacy session id or CCS.
            try expect.equalSlices(u8, "client-params", pair.peer.seen.quic_parameters[0..pair.peer.seen.quic_parameters_len]);
            try expect.equal(@as(usize, 0), pair.peer.seen.session_id_len);
            try std.testing.expect(pair.peer.seen.versions_only_13);
            try std.testing.expect(pair.peer.seen.offeredAlpn("h3"));
            // The exporter matches the peer's.
            var ours: [16]u8 = undefined;
            var theirs: [16]u8 = undefined;
            try pair.hs.exportKeyingMaterial(&ours, "EXPERIMENTAL quic", "");
            try pair.peer.exportKey(&theirs, "EXPERIMENTAL quic", "");
            try expect.equalSlices(u8, &theirs, &ours);
        }
    }
}

test "quic event order installs a level before data is sent at it" {
    const pair = try QuicPair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .alpn = "h3" }, .{});
    defer pair.deinit();
    try pair.run();
    // d: ClientHello; r,w: handshake secrets; p: parameters; r: app read; d: Finished; w: app write; a.
    try expect.equalSlices(u8, "drwprdwa", pair.events.items);
}

test "F44 catalogue_quic_levels_hrr_parameters_and_secret_authority" {
    const P = QuicPair(.aes_128_gcm_sha256);
    // Rejected parameters end the handshake with the chosen alert and no authentication.
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{ .reject_parameters = true });
        defer pair.deinit();
        try expect.failure(error.Closed, pair.run());
        try std.testing.expect(!pair.authenticated);
        try expect.equal(@as(?Alert, .illegal_parameter), pair.alert);
        try std.testing.expect(pair.hs.info() == null);
        // Only the handshake secrets were ever handed out: no application secret.
        for (pair.secrets.items) |secret| try expect.equal(Handshake.Level.handshake, secret.level);
    }
    // Missing, duplicated or unneeded extensions.
    for ([_]struct { config: peer_module.Config, err: anyerror }{
        .{ .config = .{ .alpn = "h3", .omit_quic_parameters = true }, .err = error.MissingExtension },
        .{ .config = .{ .alpn = "h3", .duplicate_quic_parameters = true }, .err = error.DuplicateExtension },
        .{ .config = .{}, .err = error.NoApplicationProtocol },
        .{ .config = .{ .alpn = "h3", .tamper = .bad_finished }, .err = error.BadFinished },
        .{ .config = .{ .alpn = "h3", .tamper = .bad_signature }, .err = error.BadSignature },
        .{ .config = .{ .alpn = "h3", .tamper = .missing_certificate_verify }, .err = error.UnexpectedMessage },
        .{ .config = .{ .alpn = "h3", .tamper = .zero_key_share }, .err = error.WeakKey },
    }) |case| {
        const pair = try P.init(std.testing.allocator, case.config, .{});
        defer pair.deinit();
        try expect.failure(case.err, pair.run());
        try std.testing.expect(!pair.authenticated);
        try std.testing.expect(pair.hs.info() == null);
        try std.testing.expect(pair.alert != null or pair.hs.failure() != null);
        for (pair.secrets.items) |secret| try std.testing.expect(secret.level != .application);
    }
}

test "quic data at the wrong level is refused" {
    const P = QuicPair(.aes_128_gcm_sha256);
    // The server's encrypted flight arriving at the Initial level.
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
        defer pair.deinit();
        try pair.start();
        const hello = try std.testing.allocator.dupe(u8, pair.peer.level(.initial));
        defer std.testing.allocator.free(hello);
        const flight = try std.testing.allocator.dupe(u8, pair.peer.level(.handshake));
        defer std.testing.allocator.free(flight);
        // Hold the ServerHello back and offer the flight at the wrong level.
        try expect.failure(error.UnexpectedMessage, pair.hs.receive(.initial, flight));
        try expect.failure(error.Closed, pair.hs.receive(.initial, hello));
    }
    // A ServerHello offered at the Handshake level.
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
        defer pair.deinit();
        try pair.start();
        const hello = try std.testing.allocator.dupe(u8, pair.peer.level(.initial));
        defer std.testing.allocator.free(hello);
        try expect.failure(error.WrongEpoch, pair.hs.receive(.handshake, hello));
    }
}

test "quic key-changing messages end their level" {
    const P = QuicPair(.aes_128_gcm_sha256);
    // Trailing bytes after the ServerHello in the same call.
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
        defer pair.deinit();
        try pair.start();
        const hello = pair.peer.level(.initial);
        var longer = try std.testing.allocator.alloc(u8, hello.len + 4);
        defer std.testing.allocator.free(longer);
        @memcpy(longer[0..hello.len], hello);
        @memcpy(longer[hello.len..], &[_]u8{ 8, 0, 0, 0 });
        try expect.failure(error.RecordAlignment, pair.hs.receive(.initial, longer));
    }
    // More bytes at the Initial level after the ServerHello was complete.
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
        defer pair.deinit();
        try pair.start();
        const hello = try std.testing.allocator.dupe(u8, pair.peer.level(.initial));
        defer std.testing.allocator.free(hello);
        try expect.equal(hello.len, try pair.hs.receive(.initial, hello));
        try expect.failure(error.LevelClosed, pair.hs.receive(.initial, &[_]u8{1}));
    }
}

test "quic handshake survives one-byte delivery and one-byte acknowledgement" {
    inline for (.{ Group.x25519, Group.p256 }) |group| {
        const pair = try QuicPair(.chacha20_poly1305_sha256).init(std.testing.allocator, .{ .group = group, .retry = retrying(group), .alpn = "h3" }, .{ .chunk = 1 });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.authenticated);
        try expect.equalSlices(u8, &pair.peer.client_app, pair.secrets.items[pair.secrets.items.len - 1].bytes[0..32]);
    }
}

test "quic post-handshake messages: tickets accepted, key updates and requests refused" {
    const P = QuicPair(.aes_128_gcm_sha256);
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3", .tickets = 2 }, .{});
        defer pair.deinit();
        try pair.run();
        const ticket = "\x04\x00\x00\x12\x00\x00\x1c\x20\x12\x34\x56\x78\x01\x07\x00\x04tkt!\x00\x00";
        try expect.equal(ticket.len, try pair.hs.receive(.application, ticket));
        try std.testing.expect(pair.hs.next() == null);
        // KeyUpdate and CertificateRequest do not exist in QUIC.
        try expect.failure(error.UnexpectedMessage, pair.hs.receive(.application, "\x18\x00\x00\x01\x00"));
    }
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
        defer pair.deinit();
        try pair.run();
        try expect.failure(error.UnexpectedMessage, pair.hs.receive(.application, "\x0d\x00\x00\x0b\x00\x00\x08\x00\x0d\x00\x04\x00\x02\x04\x03"));
    }
}

test "a QUIC ticket's early data limit is the one value RFC 9001 gives it" {
    // Section 4.6.1: 0xffffffff, or no early_data extension at all.
    const head = "\x04\x00\x00\x1a\x00\x00\x1c\x20\x12\x34\x56\x78\x01\x07\x00\x04tkt!\x00\x08\x00\x2a\x00\x04";
    const P = QuicPair(.aes_128_gcm_sha256);
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
        defer pair.deinit();
        try pair.run();
        const ticket = head ++ "\xff\xff\xff\xff";
        try expect.equal(ticket.len, try pair.hs.receive(.application, ticket));
    }
    for ([_][]const u8{ head ++ "\x00\x00\x40\x00", head ++ "\x00\x00\x00\x00", head ++ "\xff\xff\xff\xfe" }) |ticket| {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
        defer pair.deinit();
        try pair.run();
        try expect.failure(error.TicketEarlyDataLimit, pair.hs.receive(.application, ticket));
        try expect.equal(.illegal_parameter, pair.hs.failure().?);
    }
    // A ticket wrong in anything else has the error of that: here, a lifetime of more than seven days.
    const pair = try P.init(std.testing.allocator, .{ .alpn = "h3" }, .{});
    defer pair.deinit();
    try pair.run();
    try expect.failure(error.IllegalParameter, pair.hs.receive(.application, "\x04\x00\x00\x1a\x00\x09\x3a\x81" ++ head[8..] ++ "\xff\xff\xff\xff"));
}

test "quic client certificate response goes out at the handshake level" {
    const gpa = std.testing.allocator;
    const certificates = @import("../../certificates.zig");
    const key = try certificates.PrivateKey.parse(gpa, peer_module.pki.client_pem, .{});
    defer key.deinit();
    const auth = try certificates.ClientAuth.init(gpa, &.{peer_module.pki.client}, key, .{});
    defer auth.deinit();
    const pair = try QuicPair(.aes_128_gcm_sha256).init(gpa, .{ .alpn = "h3", .request_client_cert = true }, .{ .client_auth = auth });
    defer pair.deinit();
    try pair.run();
    try expect.equal(@as(usize, 1), pair.peer.client_certificates);
    try std.testing.expect(pair.peer.client_signature_ok);
    try std.testing.expect(pair.peer.client_finished_ok);
}

test "quic options require application protocols and transport parameters" {
    const gpa = std.testing.allocator;
    const whole: Handshake.Options = .{ .identity = .{ .dns = "example.com" }, .verify = .none, .parameters = "client-params", .alpn = &.{"h3"} };
    var made = try Handshake.client(gpa, whole);
    made.deinit();
    var options = whole;
    options.alpn = &.{};
    try expect.failure(error.InvalidOptions, Handshake.client(gpa, options));
    // As they are when nobody set them.
    try expect.failure(error.InvalidOptions, Handshake.client(gpa, .{ .identity = whole.identity, .verify = whole.verify, .alpn = whole.alpn }));
}

test "fuzz quic handshake input at every level never authenticates" {
    try shakedown.check(std.testing.allocator, {}, fuzz, .{ .cases = 64 });
}

const level_examples = [_][]const u8{ "\x02\x00\x00\x00", "\x08\x00\x00\x02\x00\x00", "\x0b\x00\x00\x04\x00\x00\x00\x00" };

test "quic handshake takes odd messages at every level without authenticating" {
    for (level_examples) |input| try feedLevels(input);
}

fn fuzz(_: void, case: *shakedown.Case) !void {
    var bytes: [2048]u8 = undefined;
    try feedLevels(inputs.draw(case, &bytes, &level_examples, 48));
}

fn feedLevels(input: []const u8) !void {
    const pair = try QuicPair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .alpn = "h3" }, .{});
    defer pair.deinit();
    _ = try pair.step();
    var at: usize = 0;
    var level: Handshake.Level = .initial;
    while (at < input.len) {
        const n = @min(input.len - at, 1 + (input[at] % 64));
        const used = pair.hs.receive(level, input[at..][0..n]) catch break;
        at += @max(used, 1);
        level = switch (level) {
            .initial => .handshake,
            .handshake => .application,
            .application, .early => .initial,
        };
        _ = pair.step() catch break;
    }
    try std.testing.expect(!pair.authenticated);
    try std.testing.expect(pair.hs.info() == null);
}

test "fuzz quic arbitrary handshake-level flights never authenticate" {
    try shakedown.check(std.testing.allocator, {}, fuzzFlight, .{ .cases = 64 });
}

const flight_examples = [_][]const u8{
    "\x08\x00\x00\x02\x00\x00",
    "\x08\x00\x00\x08\x00\x06\x00\x39\x00\x02xy",
    "\x08\x00\x00\x02\x00\x00\x0b\x00\x00\x04\x00\x00\x00\x00",
};

test "quic handshake takes odd handshake-level flights without authenticating" {
    for (flight_examples) |flight| try runFlight(flight);
}

fn fuzzFlight(_: void, case: *shakedown.Case) !void {
    var bytes: [3000]u8 = undefined;
    try runFlight(inputs.draw(case, &bytes, &flight_examples, 48));
}

fn runFlight(flight: []const u8) !void {
    if (flight.len == 0) return;
    const pair = try QuicPair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .raw_flight = flight, .alpn = "h3" }, .{});
    defer pair.deinit();
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        const moved = pair.step() catch break;
        if (!moved) break;
    }
    try std.testing.expect(!pair.authenticated);
    try std.testing.expect(pair.hs.info() == null);
}
