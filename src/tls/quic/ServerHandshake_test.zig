const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const inputs = @import("../../testing/inputs.zig");
const Handshake = @import("Handshake.zig");
const Suite13 = @import("../crypto/Suite.zig").Suite13;
const Group = @import("../crypto/Group.zig").Group;
const Alert = @import("../wire/Alert.zig").Alert;
const loop_module = @import("../../testing/QuicLoop.zig");
const QuicLoop = loop_module.QuicLoop;

test "quic roles agree for every suite and group and hand off matching secrets" {
    inline for (std.enums.values(Suite13)) |suite| {
        inline for (.{ Group.x25519, Group.x25519_mlkem768, Group.p256, Group.p384 }) |group| {
            // A single group on both sides; a P curve costs a retry because only X25519 or the
            // hybrid get a first share.
            const pair = try QuicLoop(suite).init(std.testing.allocator, .{ .client_groups = &.{group}, .server_groups = &.{group} });
            defer pair.deinit();
            try pair.run();
            const c = pair.client.secrets.items;
            const s = pair.server.secrets.items;
            try expect.equal(@as(usize, 4), c.len);
            try expect.equal(@as(usize, 4), s.len);
            // What one side writes at a level the other reads.
            for (c) |mine| {
                const theirs = for (s) |candidate| {
                    if (candidate.level == mine.level and candidate.direction != mine.direction) break candidate;
                } else return error.MissingSecret;
                try expect.equalSlices(u8, mine.bytes[0..mine.len], theirs.bytes[0..theirs.len]);
            }
            try expect.equalSlices(u8, "server-params", pair.client.peer_parameters.items);
            try expect.equalSlices(u8, "client-params", pair.server.peer_parameters.items);
            const ci = pair.client.hs.info().?;
            const si = pair.server.hs.info().?;
            try expect.equal(group, ci.group);
            try expect.equal(group, si.group);
            try expect.equalSlices(u8, "h3", si.alpn);
            try expect.equalSlices(u8, "example.com", si.server_name);
            var ours: [16]u8 = undefined;
            var theirs: [16]u8 = undefined;
            try pair.client.hs.exportKeyingMaterial(&ours, "EXPERIMENTAL quic", "");
            try pair.server.hs.exportKeyingMaterial(&theirs, "EXPERIMENTAL quic", "");
            try expect.equalSlices(u8, &theirs, &ours);
            // Cloak signed with the credential's key: no signing request reached the driver.
            try expect.equal(@as(usize, 0), pair.server.signed);
        }
    }
}

test "quic server events install a level before data is sent at it" {
    const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{});
    defer pair.deinit();
    try pair.run();
    // p: client parameters; w,r: handshake keys; d: ServerHello; d: server flight; w: app write;
    // r: app read once the client's Finished is expected; the client Finished completes it.
    std.debug.print("\nquic server events {s} client events {s}\n", .{ pair.server.events.items, pair.client.events.items });
    try expect.equalSlices(u8, "pdwrddddwra", pair.server.events.items);
}

test "a quic handshake that failed gives its alert and nothing after it" {
    // The client's transport parameters wait for a verdict when the failure comes.
    const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{});
    defer pair.deinit();
    _ = try pair.service(&pair.client);
    _ = try pair.drain(&pair.client, &pair.server);
    const hello = pair.server.inbox[0].items;
    try expect.equal(hello.len, try pair.server.hs.receive(.initial, hello));
    try expect.failure(error.LevelClosed, pair.server.hs.receive(.initial, "\x01"));
    try std.testing.expect(pair.server.hs.next().? == .alert);
    pair.server.hs.ack(0);
    try std.testing.expect(pair.server.hs.next() == null);
}

/// Runs the server of `pair`, whose key is held elsewhere, until its flight waits for the
/// signature, none of it taken: the signing request.
fn untilSign(pair: *QuicLoop(.aes_128_gcm_sha256)) !Handshake.Request {
    _ = try pair.service(&pair.client);
    _ = try pair.drain(&pair.client, &pair.server);
    const hello = pair.server.inbox[0].items;
    try expect.equal(hello.len, try pair.server.hs.receive(.initial, hello));
    pair.server.inbox[0].clearRetainingCapacity();
    // The client's transport parameters, accepted; then the flight's entropy.
    _ = try pair.drain(&pair.server, &pair.client);
    const drawn = pair.server.hs.request().?;
    var bytes: [512]u8 = undefined;
    const entropy = bytes[0..drawn.service.entropy];
    pair.rng.random().bytes(entropy);
    try pair.server.hs.provide(drawn.token, .{ .entropy = entropy });
    return pair.server.hs.request().?;
}

test "quic handshake data lent to the caller stays until it is acknowledged, the signature provided meanwhile" {
    const gpa = std.testing.allocator;
    const P = QuicLoop(.aes_128_gcm_sha256);
    // The room reserved for EncryptedExtensions is some 1 KiB past what they take: a long name
    // keeps it within the buffer's first 4 KiB below.
    const protocol: [120]u8 = @splat('h');
    var options: loop_module.Options = .{ .external = true, .client_groups = &.{.x25519}, .server_groups = &.{.x25519}, .client_alpn = &.{&protocol}, .server_alpn = &.{&protocol}, .server_parameters = "Z" };
    const taken = measured: {
        const pair = try P.init(gpa, options);
        defer pair.deinit();
        _ = try untilSign(pair);
        break :measured pair.server.hs.hs.state.server.scratch.?.flight.used;
    };
    // Parameters that leave less of the flight buffer's first 4 KiB than the signature takes, over the
    // one byte that was measured with.
    const parameters: [4096]u8 = @splat(0x5a);
    options.server_parameters = parameters[0 .. parameters.len - 59 - taken];
    const pair = try P.init(gpa, options);
    defer pair.deinit();
    const signing = try untilSign(pair);
    const flight = &pair.server.hs.hs.state.server.scratch.?.flight;
    const storage = flight.buf.view().ptr;
    const lent = pair.server.hs.next().?.handshake_data.bytes;
    const before = try gpa.dupe(u8, lent);
    defer gpa.free(before);
    var signature: [128]u8 = undefined;
    const length = try pair.sign(&pair.server, signing.service.sign.content, &signature);
    try pair.server.hs.provide(signing.token, .{ .signature = signature[0..length] });
    // The flight went on in a larger buffer, and what was lent did not move.
    try std.testing.expect(flight.buf.view().ptr != storage);
    try expect.equalSlices(u8, before, lent);
    try std.testing.expect(pair.server.hs.next().?.handshake_data.bytes.ptr == lent.ptr);
    try pair.run();
    try std.testing.expect(pair.client.hs.info().?.peer_authenticated);
}

test "quic server accepts a client certificate and rejects one that is missing or outside the trust" {
    {
        const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .mutual = true });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.server.hs.info().?.peer_authenticated);
        try expect.equal(@as(usize, 1), pair.server.verified);
        try expect.equal(@as(usize, 0), pair.client.signed);
    }
    {
        // Keys held elsewhere: both roles ask the driver to sign.
        const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .mutual = true, .external = true });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.server.hs.info().?.peer_authenticated);
        try expect.equal(@as(usize, 1), pair.server.signed);
        try expect.equal(@as(usize, 1), pair.client.signed);
    }
    {
        const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .mutual_without_identity = true });
        defer pair.deinit();
        try expect.failure(error.CertificateRequired, pair.run());
        try std.testing.expect(!pair.server.authenticated);
        try std.testing.expect(pair.server.hs.info() == null);
        try expect.equal(@as(?Alert, .certificate_required), pair.server.hs.failure());
    }
    {
        // The client does not trust the server chain, and says so.
        const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .distrust = true });
        defer pair.deinit();
        try expect.failure(error.VerificationRejected, pair.run());
        try expect.equal(@as(?Alert, .unknown_ca), pair.client.hs.failure());
        try std.testing.expect(!pair.client.authenticated);
        for (pair.client.secrets.items) |secret| try std.testing.expect(secret.level != .application);
    }
}

test "quic both ends know whether the server asked for a certificate, answered or refused" {
    const P = QuicLoop(.aes_128_gcm_sha256);
    for ([_]loop_module.Options{ .{}, .{ .mutual = true } }) |options| {
        const pair = try P.init(std.testing.allocator, options);
        defer pair.deinit();
        try expect.equal(options.mutual, pair.server.hs.certificateRequested());
        try std.testing.expect(!pair.client.hs.certificateRequested());
        try pair.run();
        try expect.equal(options.mutual, pair.server.hs.certificateRequested());
        try expect.equal(options.mutual, pair.client.hs.certificateRequested());
    }
    // The client has none to answer with, and the server ends the handshake.
    const pair = try P.init(std.testing.allocator, .{ .mutual_without_identity = true });
    defer pair.deinit();
    try expect.failure(error.CertificateRequired, pair.run());
    try std.testing.expect(pair.server.hs.certificateRequested() and pair.client.hs.certificateRequested());
}

test "quic rejected parameters end the handshake on either side" {
    {
        const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .reject_client_parameters = true });
        defer pair.deinit();
        try expect.failure(error.Closed, pair.run());
        try expect.equal(@as(?Alert, .illegal_parameter), pair.server.alert);
        try std.testing.expect(pair.server.hs.info() == null);
        // The server never wrote a flight or an application secret before accepting.
        try expect.equal(@as(usize, 0), pair.server.secrets.items.len);
        try expect.equal(@as(usize, 0), pair.client.inbox[@backingInt(Handshake.Level.handshake)].items.len);
    }
    {
        const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .reject_server_parameters = true });
        defer pair.deinit();
        try expect.failure(error.Closed, pair.run());
        try std.testing.expect(!pair.client.authenticated and !pair.server.authenticated);
    }
}

test "quic server refuses what it cannot serve" {
    const P = QuicLoop(.aes_128_gcm_sha256);
    const cases = [_]struct { options: loop_module.Options, err: anyerror }{
        .{ .options = .{ .client_alpn = &.{"h2"} }, .err = error.NoApplicationProtocol },
        .{ .options = .{ .client_groups = &.{.x25519}, .server_groups = &.{.p384} }, .err = error.NoSharedGroup },
    };
    inline for (cases) |case| {
        const pair = try P.init(std.testing.allocator, case.options);
        defer pair.deinit();
        try expect.failure(case.err, pair.run());
        try std.testing.expect(!pair.server.authenticated);
        try std.testing.expect(pair.server.hs.info() == null);
        try std.testing.expect(pair.server.hs.failure() != null);
        for (pair.server.secrets.items) |secret| try std.testing.expect(secret.level != .application);
    }
}

test "quic server retries a group the client did not send a share for" {
    const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .client_groups = &.{ .x25519, .p256 }, .server_groups = &.{.p256} });
    defer pair.deinit();
    try pair.run();
    try expect.equal(Group.p256, pair.server.hs.info().?.group);
    // The client sent two hellos; the server answered each at the initial level.
    var data: usize = 0;
    for (pair.server.events.items) |tag| {
        if (tag == 'd') data += 1;
    }
    try std.testing.expect(data >= 3);
}

test "quic server survives one-byte delivery" {
    inline for (.{ Group.x25519, Group.p256 }) |group| {
        const pair = try QuicLoop(.chacha20_poly1305_sha256).init(std.testing.allocator, .{ .client_groups = if (group == .x25519) &.{.x25519} else &.{ .x25519, group }, .server_groups = &.{group}, .chunk = 1, .mutual = true });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.server.hs.info().?.peer_authenticated);
    }
}

test "quic server enforces levels and alignment" {
    const P = QuicLoop(.aes_128_gcm_sha256);
    // A ClientHello offered at the handshake level.
    {
        const pair = try P.init(std.testing.allocator, .{});
        defer pair.deinit();
        _ = try pair.service(&pair.client);
        _ = try pair.drain(&pair.client, &pair.server);
        const hello = try std.testing.allocator.dupe(u8, pair.server.inbox[0].items);
        defer std.testing.allocator.free(hello);
        try expect.failure(error.WrongEpoch, pair.server.hs.receive(.handshake, hello));
    }
    // Trailing bytes after the ClientHello in the same call, and more at the initial level later.
    {
        const pair = try P.init(std.testing.allocator, .{});
        defer pair.deinit();
        _ = try pair.service(&pair.client);
        _ = try pair.drain(&pair.client, &pair.server);
        const hello = pair.server.inbox[0].items;
        var longer = try std.testing.allocator.alloc(u8, hello.len + 4);
        defer std.testing.allocator.free(longer);
        @memcpy(longer[0..hello.len], hello);
        @memcpy(longer[hello.len..], &[_]u8{ 20, 0, 0, 0 });
        try expect.failure(error.RecordAlignment, pair.server.hs.receive(.initial, longer));
    }
    // After the handshake: no post-handshake message exists for a server in QUIC.
    {
        const pair = try P.init(std.testing.allocator, .{});
        defer pair.deinit();
        try pair.run();
        try expect.failure(error.UnexpectedMessage, pair.server.hs.receive(.application, "\x18\x00\x00\x01\x00"));
        try expect.failure(error.Closed, pair.server.hs.receive(.application, "x"));
    }
}

test "quic server options require application protocols, credentials and transport parameters" {
    const gpa = std.testing.allocator;
    const pair = try QuicLoop(.aes_128_gcm_sha256).init(gpa, .{});
    defer pair.deinit();
    const whole: Handshake.ServerOptions = .{ .credentials = &.{.{ .identity = pair.server_identity }}, .parameters = "server-params", .alpn = &.{"h3"} };
    var made = try Handshake.server(gpa, whole);
    made.deinit();
    var options = whole;
    options.credentials = &.{};
    try expect.failure(error.InvalidOptions, Handshake.server(gpa, options));
    options = whole;
    options.alpn = &.{};
    try expect.failure(error.InvalidOptions, Handshake.server(gpa, options));
    // As they are when nobody set them.
    try expect.failure(error.InvalidOptions, Handshake.server(gpa, .{ .credentials = whole.credentials, .alpn = whole.alpn }));
}

test "fuzz quic server input at every level never authenticates" {
    try shakedown.check(std.testing.allocator, {}, fuzz, .{ .cases = 64 });
}

const examples = [_][]const u8{ "\x01\x00\x00\x00", "\x0b\x00\x00\x04\x00\x00\x00\x00", "\x14\x00\x00\x20" };

test "quic server takes odd messages at every level without authenticating" {
    for (examples) |input| for ([_]bool{ false, true }) |mutual| try feedLevels(input, mutual);
}

fn fuzz(_: void, case: *shakedown.Case) !void {
    var bytes: [2048]u8 = undefined;
    const mutual = shakedown.gen.boolean(case.source);
    try feedLevels(inputs.draw(case, &bytes, &examples, 48), mutual);
}

fn feedLevels(input: []const u8, mutual: bool) !void {
    const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .mutual = mutual });
    defer pair.deinit();
    var at: usize = 0;
    var level: Handshake.Level = .initial;
    while (at < input.len) {
        const n = @min(input.len - at, 1 + (input[at] % 64));
        const used = pair.server.hs.receive(level, input[at..][0..n]) catch break;
        at += @max(used, 1);
        level = switch (level) {
            .initial => .handshake,
            .handshake => .application,
            .application, .early => .initial,
        };
        _ = pair.service(&pair.server) catch break;
        _ = pair.drain(&pair.server, &pair.client) catch break;
    }
    try std.testing.expect(!pair.server.authenticated);
    try std.testing.expect(pair.server.hs.info() == null);
}

test "quic an authenticated handshake keeps what its connection uses and releases the rest, both roles" {
    const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .mutual = true });
    defer pair.deinit();
    try pair.run();
    try std.testing.expect(pair.client.hs.hs.state.client.scratch == null);
    try std.testing.expect(pair.server.hs.hs.state.server.scratch == null);
    for ([_]*const Handshake{ &pair.client.hs, &pair.server.hs }) |hs| {
        for (hs.partial[0..@backingInt(Handshake.Level.application)]) |*ended| try expect.equal(@as(usize, 0), ended.buf.view().len);
        const info = hs.info().?;
        try std.testing.expect(info.peer_authenticated);
        try expect.equalSlices(u8, "h3", info.alpn);
        try expect.equalSlices(u8, "example.com", info.server_name);
    }
    try expect.equalSlices(u8, "server-params", pair.client.hs.info().?.peer_parameters);
    try expect.equalSlices(u8, "client-params", pair.server.hs.info().?.peer_parameters);
    var ours: [16]u8 = undefined;
    var theirs: [16]u8 = undefined;
    try pair.client.hs.exportKeyingMaterial(&ours, "EXPERIMENTAL quic", "");
    try pair.server.hs.exportKeyingMaterial(&theirs, "EXPERIMENTAL quic", "");
    try expect.equalSlices(u8, &theirs, &ours);
    // The levels that ended take nothing more, and a message of the handshake at the last one is
    // refused.
    try expect.failure(error.UnexpectedMessage, pair.client.hs.receive(.application, "\x02\x00\x00\x00"));
    try expect.failure(error.LevelClosed, pair.server.hs.receive(.handshake, "\x14\x00\x00\x00"));
}
