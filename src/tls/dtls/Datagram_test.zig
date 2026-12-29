//! A cloak DTLS client against a cloak DTLS server over a simulated network.
const std = @import("std");
const expect = @import("shakedown").expect;
const Pair = @import("../../testing/DatagramPair.zig");
const suites = @import("../crypto/Suite.zig");
const Record = @import("Record.zig");

const gpa = std.testing.allocator;

fn exportersAgree(pair: *Pair) !void {
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    try pair.client.dtls.exportKeyingMaterial(&a, "EXTRACTOR-dtls_srtp", "");
    try pair.server.dtls.exportKeyingMaterial(&b, "EXTRACTOR-dtls_srtp", "");
    try expect.equalSlices(u8, &a, &b);
}

fn carriesData(pair: *Pair) !void {
    try pair.exchange(&pair.client, "ping");
    try expect.equalSlices(u8, "ping", pair.server.received.items[pair.server.received.items.len - 1]);
    try pair.exchange(&pair.server, "pong");
    try expect.equalSlices(u8, "pong", pair.client.received.items[pair.client.received.items.len - 1]);
}

test "DTLS 1.3 completes between cloak ends for every suite and carries data" {
    for ([_]suites.Suite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256, .aes_128_ccm_sha256 }) |suite| {
        const pair = try Pair.init(gpa, .{ .client_suites = &.{suite}, .server_suites = &.{suite} });
        defer pair.deinit();
        try pair.run();
        const info = pair.client.dtls.info().?;
        try expect.equal(suites.Version.tls13, info.version);
        try expect.equal(suite, info.suite);
        try std.testing.expect(info.peer_authenticated);
        try exportersAgree(pair);
        try carriesData(pair);
    }
}

test "DTLS 1.2 completes between cloak ends for every ECDSA suite and carries data" {
    for ([_]suites.Suite{ .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_ecdsa_chacha20_poly1305_sha256, .ecdhe_ecdsa_aes_128_ccm, .ecdhe_ecdsa_aes_256_ccm, .ecdhe_ecdsa_aes_128_ccm_8 }) |suite| {
        const pair = try Pair.init(gpa, .{ .client_suites = &.{suite}, .server_suites = &.{suite} });
        defer pair.deinit();
        try pair.run();
        const info = pair.server.dtls.info().?;
        try expect.equal(suites.Version.tls12, info.version);
        try expect.equal(suite, info.suite);
        try exportersAgree(pair);
        try carriesData(pair);
    }
}

test "a DTLS client takes a fully qualified name's trailing dot as the same host" {
    for (both_versions) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .server_name = "example.com." });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.client.dtls.info().?.peer_authenticated);
        try std.testing.expectEqualStrings("example.com", pair.server.dtls.info().?.server_name);
    }
}

test "raw public keys over DTLS, both versions, and CoAP's raw-key profile: DTLS 1.2, ECDHE_ECDSA_WITH_AES_128_CCM_8, P-256, both ends by their keys" {
    const cases = [_]struct { suite: suites.Suite, version: suites.Version, max: suites.Version }{
        .{ .suite = .ecdhe_ecdsa_aes_128_ccm_8, .version = .tls12, .max = .tls12 },
        .{ .suite = .ecdhe_ecdsa_aes_128_gcm_sha256, .version = .tls12, .max = .tls12 },
        .{ .suite = .aes_128_gcm_sha256, .version = .tls13, .max = .tls13 },
    };
    for (cases) |case| for ([_]bool{ false, true }) |mutual| {
        const pair = try Pair.init(gpa, .{ .client_suites = &.{case.suite}, .server_suites = &.{case.suite}, .client_max = case.max, .groups = &.{.p256}, .raw_keys = true, .mutual = mutual });
        defer pair.deinit();
        try pair.run();
        const client = pair.client.dtls.info().?;
        try expect.equal(case.version, client.version);
        try expect.equal(case.suite, client.suite);
        try std.testing.expect(client.peer_authenticated);
        try expect.equal(@as(?u16, 0), client.pin);
        const server = pair.server.dtls.info().?;
        try expect.equal(mutual, server.peer_authenticated);
        try expect.equal(if (mutual) @as(?u16, 0) else null, server.pin);
        try exportersAgree(pair);
        try carriesData(pair);
    };
}

test "a client offering both DTLS versions meets a DTLS 1.2 server" {
    const pair = try Pair.init(gpa, .{ .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256} });
    defer pair.deinit();
    try pair.run();
    try expect.equal(suites.Version.tls12, pair.client.dtls.info().?.version);
    try carriesData(pair);
}

test "DTLS client certificates, both versions" {
    for ([_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .mutual = true });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.server.dtls.info().?.peer_authenticated);
        try carriesData(pair);
    }
}

test "a small MTU fragments every flight, and the handshake completes" {
    for ([_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .mtu = 256 });
        defer pair.deinit();
        try pair.run();
        try carriesData(pair);
    }
}

test "lost, repeated and reordered datagrams: the handshake completes by retransmission" {
    var seed: u64 = 1;
    while (seed <= 24) : (seed += 1) {
        for ([_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }) |list| {
            const pair = try Pair.init(gpa, .{ .seed = seed, .client_suites = list, .server_suites = list, .mtu = 512, .loss = 150, .duplicate = 150, .reorder = 200 });
            defer pair.deinit();
            pair.run() catch |err| {
                std.debug.print("seed {d} list {d}: {s}\n", .{ seed, list.len, @errorName(err) });
                return err;
            };
            try std.testing.expect(pair.client.dtls.phase() == .connected and pair.server.dtls.phase() == .connected);
            try exportersAgree(pair);
        }
    }
}

test "a stateless cookie exchange comes first, both versions, and the handshake resumes from it" {
    for ([_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list });
        defer pair.deinit();
        try pair.run();
        try expect.equal(@as(usize, 1), pair.cookie_answers);
        try exportersAgree(pair);
        try carriesData(pair);
    }
}

test "the cookie's retry request asks for the server's preferred group when the hello lacks it" {
    // The client offers an X25519 share; the server prefers P-256, which the retry request with the
    // cookie asks for.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{ .x25519, .p256 }, .server_groups = &.{.p256} });
    defer pair.deinit();
    try pair.run();
    try expect.equal(@as(usize, 1), pair.cookie_answers);
    try expect.equal(@import("../crypto/Group.zig").Group.p256, pair.client.dtls.info().?.group);
    try carriesData(pair);
}

test "a DTLS server that requires a hybrid meets a client whose first hello shares X25519 alone" {
    // A datagram client's first hello carries the small share, so the hybrid always comes through a
    // retry request: the cookie check's, or the association's own.
    for (std.enums.values(@FieldType(Pair.Options, "admission"))) |admission| {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_require_hybrid = true, .admission = admission });
        defer pair.deinit();
        try pair.run();
        try expect.equal(.x25519_mlkem768, pair.server.dtls.info().?.group);
        try carriesData(pair);
    }
}

test "a server on a validated path and one held to three times what it received both complete" {
    for ([_]@FieldType(Pair.Options, "admission"){ .validated, .unvalidated }) |admission| {
        for ([_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }) |list| {
            const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .admission = admission });
            defer pair.deinit();
            try pair.run();
            try expect.equal(@as(usize, 0), pair.cookie_answers);
            try carriesData(pair);
        }
    }
}

test "a server that sent an unproven address all it may names no time that has passed, and goes on with the next datagram" {
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = .unvalidated });
    defer pair.deinit();
    const client = &pair.client.dtls;
    const server = &pair.server.dtls;
    var out: [2048]u8 = undefined;
    try pair.serveClient();
    while (try client.send(&out, pair.now)) |datagram| try server.receive(datagram, pair.now);
    try pair.serveServer();
    // The hello allows the whole answer, and the answer took all it allows.
    server.received_bytes = 4096;
    while (try server.send(&out, pair.now)) |_| {}
    server.sent_bytes = 3 * server.received_bytes;
    // Then the hello's first fragment comes again, empty, which DTLS 1.3 ACKs a while later.
    const again: [12]u8 = .{ 1, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0 };
    var record: [64]u8 = undefined;
    try server.receive(try Record.plaintext(.handshake, 40, &again, &record), pair.now);
    try std.testing.expect(server.ack_at != null);
    // The time named is the flight's, not the ACK's before it, and once the flight is due with
    // nothing allowed there is only the end of the wait for the client.
    const due = server.timeout().?;
    try expect.equal(pair.now.addDuration(.fromSeconds(1)), due);
    pair.now = due;
    try expect.equal(null, try server.send(&out, pair.now));
    try expect.equal(pair.now.addDuration(.fromSeconds(1 + 2 + 4 + 8 + 16 + 32 + 60 + 60)), server.timeout().?);
    try expect.equal(null, try server.send(&out, pair.now));
    try expect.equal(Datagram.Phase.handshaking, server.phase());
    try pair.run();
    try carriesData(pair);
}

test "DTLS 1.3 key updates, either side and both, move both ends to the next epochs" {
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only });
    defer pair.deinit();
    try pair.run();
    // An update takes over when its ACK comes, which waits its timer: run until none waits.
    pair.settle = true;
    // The client updates and asks the server to: both write epochs move from 3 to 4.
    try pair.client.dtls.keyUpdate(true);
    try pair.run();
    try carriesData(pair);
    var out: [256]u8 = undefined;
    try expect.equal(@as(u8, 0), (try pair.client.dtls.write("x", &out))[0] & 3);
    try expect.equal(@as(u8, 0), (try pair.server.dtls.write("x", &out))[0] & 3);
    // Five more from the server alone: its epoch reaches 9, the client's stays at 4.
    for (0..5) |_| {
        try pair.server.dtls.keyUpdate(false);
        try pair.run();
        try carriesData(pair);
    }
    try expect.equal(@as(u8, 1), (try pair.server.dtls.write("x", &out))[0] & 3);
    try expect.equal(@as(u8, 0), (try pair.client.dtls.write("x", &out))[0] & 3);
}

test "DTLS 1.2 has no key update" {
    const pair = try Pair.init(gpa, .{ .client_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256} });
    defer pair.deinit();
    try pair.run();
    try expect.failure(error.UnexpectedMessage, pair.client.dtls.keyUpdate(false));
}

test "a DTLS 1.3 session resumes from its ticket, and a TLS ticket never resumes over DTLS" {
    const SessionCache = @import("../resumption/SessionCache.zig");
    const TicketKeys = @import("../resumption/TicketKeys.zig");
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    var keys = try TicketKeys.init(gpa, .{});
    defer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(0x5c)), .fromNanoseconds(@as(i96, Pair.pki.time) * std.time.ns_per_s));
    {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &cache, .tickets = &keys });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(!pair.client.dtls.info().?.resumed);
    }
    {
        const pair = try Pair.init(gpa, .{ .seed = 99, .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &cache, .tickets = &keys });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.client.dtls.info().?.resumed);
        try std.testing.expect(pair.server.dtls.info().?.resumed);
        try std.testing.expect(pair.client.dtls.info().?.peer_authenticated);
        try carriesData(pair);
    }
}

test "a server without a cookie check asks for its group with a retry request of its own" {
    for ([_]@FieldType(Pair.Options, "admission"){ .validated, .unvalidated }) |admission| {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{ .x25519, .p384 }, .server_groups = &.{.p384}, .admission = admission });
        defer pair.deinit();
        try pair.run();
        try expect.equal(@import("../crypto/Group.zig").Group.p384, pair.server.dtls.info().?.group);
        try carriesData(pair);
    }
}

test "close_notify ends both ends and erases their keys" {
    for ([_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list });
        defer pair.deinit();
        try pair.run();
        pair.client.dtls.close();
        _ = try pair.step();
        try expect.equal(@import("Datagram.zig").Phase.closed, pair.client.dtls.phase());
        try expect.equal(@import("Datagram.zig").Phase.closed, pair.server.dtls.phase());
        for (pair.client.dtls.writers ++ pair.client.dtls.readers ++ pair.server.dtls.writers ++ pair.server.dtls.readers) |slot| try std.testing.expect(slot == null);
        var out: [64]u8 = undefined;
        try expect.failure(error.Closed, pair.client.dtls.write("late", &out));
    }
}

test "a closed DTLS association names no time and sends nothing, whatever it still had to send" {
    // The server's tickets leave the client an ACK due a quarter second later; its close comes first.
    var t = try ticketsAndKeys();
    defer t.cache.deinit();
    defer t.keys.deinit();
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &t.cache, .tickets = &t.keys });
    defer pair.deinit();
    try pair.run();
    try std.testing.expect(pair.client.dtls.timeout() != null);
    var out: [2048]u8 = undefined;
    try pair.client.dtls.receive(try writeEpoch(&pair.server.dtls, 3).seal13(.alert, "\x01\x00", "", &out), pair.now);
    try expect.equal(Datagram.Phase.closed, pair.client.dtls.phase());
    try expect.equal(null, pair.client.dtls.timeout());
    try expect.equal(null, try pair.client.dtls.send(&out, pair.now.addDuration(.fromSeconds(60))));
    // A client closed before the server's hello does not send its own again.
    const early = try Pair.init(gpa, .{});
    defer early.deinit();
    try early.serveClient();
    try std.testing.expect(try early.client.dtls.send(&out, early.now) != null);
    try std.testing.expect(early.client.dtls.timeout() != null);
    var closing = "\x15\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x01\x00".*;
    try early.client.dtls.receive(&closing, early.now);
    try expect.equal(null, early.client.dtls.timeout());
    try expect.equal(null, try early.client.dtls.send(&out, early.now.addDuration(.fromSeconds(60))));
}

test "a DTLS 1.2 association ends at its record limit, with an alert, and a DTLS 1.3 one goes on once its key update is acknowledged" {
    var out: [2048]u8 = undefined;
    const classic = try Pair.init(gpa, .{ .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256} });
    defer classic.deinit();
    try classic.run();
    const writer = writeEpoch(&classic.client.dtls, 1);
    writer.sequence = writer.record_limit - 17;
    _ = try classic.client.dtls.write("the last", &out);
    try expect.failure(error.RecordLimit, classic.client.dtls.write("x", &out));
    try expect.equal(Datagram.Phase.failed, classic.client.dtls.phase());
    // The peer is told, under the keys, and then they are gone.
    const alert = (try classic.client.dtls.send(&out, classic.now)).?;
    try expect.failure(error.PeerAlert, classic.server.dtls.receive(alert, classic.now));
    for (classic.client.dtls.writers ++ classic.client.dtls.readers) |slot| try std.testing.expect(slot == null);

    const updating = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only });
    defer updating.deinit();
    try updating.run();
    const epoch = writeEpoch(&updating.client.dtls, 3);
    epoch.sequence = epoch.record_limit - 16;
    // The server has read those before it: a DTLS 1.3 record names its number's last 16 bits alone.
    for (&updating.server.dtls.readers) |*slot| if (slot.*) |*keys| if (keys.number == 3) keys.window.mark(epoch.sequence - 1);
    try expect.failure(error.RecordLimit, updating.client.dtls.write("x", &out));
    try expect.equal(Datagram.Phase.connected, updating.client.dtls.phase());
    updating.settle = true;
    try updating.run();
    try carriesData(updating);
}

test "one write fits one datagram of the MTU, both versions, with a connection ID and without" {
    for (both_versions) |list| for ([_]?[]const u8{ null, "cid-1" }) |cid| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .client_cid = cid, .server_cid = cid });
        defer pair.deinit();
        try pair.run();
        const bytes: [2048]u8 = @splat('z');
        var out: [2048]u8 = undefined;
        for ([_]u16{ 1200, 1400, 256 }) |mtu| {
            try pair.client.dtls.setMtu(mtu);
            const limit = pair.client.dtls.writeLimit();
            const record = try pair.client.dtls.write(bytes[0..limit], &out);
            try expect.equal(@as(usize, mtu), record.len);
            try pair.server.dtls.receive(record, pair.now);
            try expect.equalSlices(u8, bytes[0..limit], pair.server.dtls.read().?);
            try expect.failure(error.InvalidLength, pair.client.dtls.write(bytes[0 .. limit + 1], &out));
        }
    };
}

test "a peer's connection ID that leaves a datagram no room for a record ends the association at once, or is passed over as a spare" {
    const long: [Record.max_cid]u8 = @splat('c');
    for (both_versions) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .admission = .validated, .mtu = 256, .client_cid = &long, .server_cid = "s" });
        defer pair.deinit();
        try expect.failure(error.MtuTooSmall, pair.run());
        try expect.equal(@as(?Datagram.Error, error.MtuTooSmall), pair.server.dtls.failure());
    }
    // An MTU that would leave the agreed one no room is refused, and the association goes on.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "c", .server_cid = &long });
    defer pair.deinit();
    try pair.run();
    try expect.failure(error.InvalidOptions, pair.client.dtls.setMtu(256));
    try carriesData(pair);
    // Spares as long, for a client whose MTU has none of the room.
    const narrow = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "c", .server_cid = "s" });
    defer narrow.deinit();
    try narrow.run();
    narrow.settle = true;
    try narrow.client.dtls.setMtu(256);
    narrow.server.dtls.own_cid_len = Record.max_cid;
    try narrow.server.dtls.newConnectionIds(&.{&long}, .spare);
    narrow.server.dtls.own_cid_len = 1;
    try narrow.run();
    try expect.equal(@as(usize, 0), narrow.client.dtls.spareConnectionIds());
    try carriesData(narrow);
}

const Datagram = @import("Datagram.zig");
const both_versions = [_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} };

/// Whether `record`, a protected record, carries `cid` where its version puts it.
fn carriesCid(record: []const u8, dtls13: bool, cid: []const u8) bool {
    if (dtls13) return record[0] & 0x10 != 0 and std.mem.eql(u8, record[1..][0..cid.len], cid);
    return record[0] == 25 and std.mem.eql(u8, record[11..][0..cid.len], cid);
}

test "connection IDs, both versions: each end's protected records carry the other's, of any length" {
    for (both_versions, [_]bool{ true, false }) |list, dtls13| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .client_cid = "c1", .server_cid = "server-cid-8" });
        defer pair.deinit();
        try pair.run();
        const client_ids = pair.client.dtls.connectionIds().?;
        try expect.equalSlices(u8, "c1", client_ids.receive);
        try expect.equalSlices(u8, "server-cid-8", client_ids.send);
        const server_ids = pair.server.dtls.connectionIds().?;
        try expect.equalSlices(u8, "server-cid-8", server_ids.receive);
        try expect.equalSlices(u8, "c1", server_ids.send);
        var out: [256]u8 = undefined;
        const from_client = try pair.client.dtls.write("x", &out);
        try std.testing.expect(carriesCid(from_client, dtls13, "server-cid-8"));
        try expect.equalSlices(u8, "server-cid-8", Datagram.connectionIdOf(from_client, 12).?);
        const from_server = try pair.server.dtls.write("y", &out);
        try std.testing.expect(carriesCid(from_server, dtls13, "c1"));
        try exportersAgree(pair);
        try carriesData(pair);
        // Under loss and reordering too, where the handshake's protected records carry them.
        const lossy = try Pair.init(gpa, .{ .seed = 7, .client_suites = list, .server_suites = list, .client_cid = "c1", .server_cid = "server-cid-8", .mtu = 400, .loss = 150, .reorder = 200 });
        defer lossy.deinit();
        try lossy.run();
        try carriesData(lossy);
    }
}

test "connection IDs: an empty one takes none, and a server that does not answer agrees on none" {
    for (both_versions, [_]bool{ true, false }) |list, dtls13| {
        {
            // The client takes none; the server's records go without, the client's with the server's.
            const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .client_cid = "", .server_cid = "srv" });
            defer pair.deinit();
            try pair.run();
            try expect.equalSlices(u8, "", pair.client.dtls.connectionIds().?.receive);
            var out: [256]u8 = undefined;
            try std.testing.expect(carriesCid(try pair.client.dtls.write("x", &out), dtls13, "srv"));
            const from_server = try pair.server.dtls.write("y", &out);
            try std.testing.expect(!carriesCid(from_server, dtls13, ""));
            try std.testing.expect(Datagram.connectionIdOf(from_server, 3) == null);
            try carriesData(pair);
        }
        {
            const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .client_cid = "abc" });
            defer pair.deinit();
            try pair.run();
            try std.testing.expect(pair.client.dtls.connectionIds() == null);
            try std.testing.expect(pair.server.dtls.connectionIds() == null);
            try carriesData(pair);
        }
    }
}

test "a protected record without the agreed connection ID is dropped, and one with an ID none agreed" {
    for (both_versions) |list| {
        {
            const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .client_cid = "c", .server_cid = "srv" });
            defer pair.deinit();
            try pair.run();
            // The client's keys seal a record without the server's ID: it authenticates under the
            // plain form, but the server expects its ID and drops it (RFC 9146 section 3).
            pair.client.dtls.cids_agreed = false;
            const before = pair.server.received.items.len;
            try pair.exchange(&pair.client, "no id");
            try expect.equal(before, pair.server.received.items.len);
            try expect.equal(Datagram.Phase.connected, pair.server.dtls.phase());
            pair.client.dtls.cids_agreed = true;
            try carriesData(pair);
        }
        {
            const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list });
            defer pair.deinit();
            try pair.run();
            // None agreed: a record carrying one is rejected (RFC 9147 section 9).
            pair.client.dtls.cids_agreed = true;
            pair.client.dtls.peer_cid_len = 2;
            pair.client.dtls.peer_cid[0..2].* = .{ 1, 2 };
            const before = pair.server.received.items.len;
            try pair.exchange(&pair.client, "an id");
            try expect.equal(before, pair.server.received.items.len);
            pair.client.dtls.cids_agreed = false;
            try carriesData(pair);
        }
    }
}

test "receivedNewest: only a record newer than every one before it" {
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "c", .server_cid = "s" });
    defer pair.deinit();
    try pair.run();
    var first: [256]u8 = undefined;
    var second: [256]u8 = undefined;
    const a = try pair.client.dtls.write("a", &first);
    const b = try pair.client.dtls.write("b", &second);
    var copy: [256]u8 = undefined;
    @memcpy(copy[0..b.len], b);
    try pair.server.dtls.receive(copy[0..b.len], pair.now);
    try std.testing.expect(pair.server.dtls.receivedNewest());
    // Older, though fresh to the replay window: delivered, but not newest.
    @memcpy(copy[0..a.len], a);
    try pair.server.dtls.receive(copy[0..a.len], pair.now);
    try expect.equalSlices(u8, "a", pair.server.dtls.read().?);
    try std.testing.expect(!pair.server.dtls.receivedNewest());
    // A forged one: dropped, not newest.
    @memcpy(copy[0..b.len], b);
    copy[b.len - 1] ^= 1;
    try pair.server.dtls.receive(copy[0..b.len], pair.now);
    try std.testing.expect(!pair.server.dtls.receivedNewest());
}

test "use_srtp: the server's first profile the client offered, keyed alike at both ends" {
    for (both_versions) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .client_srtp = &.{ .aead_aes_128_gcm, .aes128_cm_hmac_sha1_80 }, .server_srtp = &.{ .aes128_cm_hmac_sha1_32, .aes128_cm_hmac_sha1_80, .aead_aes_128_gcm } });
        defer pair.deinit();
        try pair.run();
        try expect.equal(Datagram.Srtp.aes128_cm_hmac_sha1_80, pair.client.dtls.info().?.srtp.?);
        try expect.equal(Datagram.Srtp.aes128_cm_hmac_sha1_80, pair.server.dtls.info().?.srtp.?);
        var client_keys = try pair.client.dtls.srtpKeys();
        defer client_keys.deinit();
        var server_keys = try pair.server.dtls.srtpKeys();
        defer server_keys.deinit();
        try expect.equal(@as(usize, 16), client_keys.localKey().len);
        try expect.equal(@as(usize, 14), client_keys.localSalt().len);
        try expect.equalSlices(u8, client_keys.localKey(), server_keys.remoteKey());
        try expect.equalSlices(u8, client_keys.localSalt(), server_keys.remoteSalt());
        try expect.equalSlices(u8, server_keys.localKey(), client_keys.remoteKey());
        try std.testing.expect(!std.mem.eql(u8, client_keys.localKey(), client_keys.remoteKey()));
        // RFC 5764 section 4.2's layout of the exporter's output, which takes no context: in DTLS
        // 1.2 that is not an empty one (RFC 5705 section 4).
        var material: [60]u8 = undefined;
        try pair.client.dtls.exportKeyingMaterial(&material, "EXTRACTOR-dtls_srtp", null);
        var with_empty: [60]u8 = undefined;
        try pair.client.dtls.exportKeyingMaterial(&with_empty, "EXTRACTOR-dtls_srtp", "");
        try std.testing.expect(std.mem.eql(u8, &material, &with_empty) == (pair.client.dtls.info().?.version == .tls13));
        if (pair.client.dtls.info().?.version == .tls12) {
            // RFC 5705's seed without a context: the two randoms alone.
            const secrets = pair.client.dtls.hs.state.client.tls12.?;
            var expected: [60]u8 = undefined;
            @import("../crypto/Prf.zig").prf(std.crypto.hash.sha2.Sha256, &expected, secrets.master.expose(), "EXTRACTOR-dtls_srtp", &.{ secrets.clientRandom(), secrets.serverRandom() });
            try expect.equalSlices(u8, &expected, &material);
        }
        try expect.equalSlices(u8, material[0..16], client_keys.localKey());
        try expect.equalSlices(u8, material[16..32], server_keys.localKey());
        try expect.equalSlices(u8, material[32..46], client_keys.localSalt());
        try expect.equalSlices(u8, material[46..60], server_keys.localSalt());
    }
}

test "use_srtp: none agreed when none is shared, offered or accepted" {
    const cases = [_][2][]const Datagram.Srtp{
        .{ &.{.aead_aes_256_gcm}, &.{.aead_aes_128_gcm} },
        .{ &.{}, &.{.aead_aes_128_gcm} },
        .{ &.{.aead_aes_128_gcm}, &.{} },
    };
    for (both_versions) |list| for (cases) |case| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .client_srtp = case[0], .server_srtp = case[1] });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.client.dtls.info().?.srtp == null);
        try std.testing.expect(pair.server.dtls.info().?.srtp == null);
        try expect.failure(error.NoSrtp, pair.client.dtls.srtpKeys());
    };
}

fn writeEpoch(dtls: *Datagram, number: u64) *@import("Record.zig").Epoch {
    for (&dtls.writers) |*slot| if (slot.*) |*keys| if (keys.number == number) return keys;
    unreachable;
}

fn ticketsAndKeys() !struct { cache: @import("../resumption/SessionCache.zig"), keys: @import("../resumption/TicketKeys.zig") } {
    const SessionCache = @import("../resumption/SessionCache.zig");
    const TicketKeys = @import("../resumption/TicketKeys.zig");
    var keys = try TicketKeys.init(gpa, .{});
    errdefer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(0x5c)), .fromNanoseconds(@as(i96, Pair.pki.time) * std.time.ns_per_s));
    return .{ .cache = try SessionCache.init(gpa, .{}), .keys = keys };
}

test "a peer's key update request does not stop a NewSessionTicket waiting for its ACK" {
    var t = try ticketsAndKeys();
    defer t.cache.deinit();
    defer t.keys.deinit();
    // The server's second datagram (its tickets and its ACK of the client's Finished) is lost.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &t.cache, .tickets = &t.keys, .drop_server = &.{2} });
    defer pair.deinit();
    try pair.run();
    try expect.equal(@as(usize, 0), t.cache.count());
    // While the tickets wait, the client updates and asks the server to: the server's KeyUpdate
    // is a flight of its own, and the tickets still go again (RFC 9147 section 5.8.4).
    try pair.client.dtls.keyUpdate(true);
    pair.settle = true;
    try pair.run();
    try expect.equal(@as(usize, 2), t.cache.count());
    var out: [256]u8 = undefined;
    try expect.equal(@as(u8, 0), (try pair.client.dtls.write("x", &out))[0] & 3);
    try expect.equal(@as(u8, 0), (try pair.server.dtls.write("x", &out))[0] & 3);
    for (pair.server.dtls.flights) |slot| try std.testing.expect(slot == null);
    try carriesData(pair);
}

test "a NewConnectionId and a key update in flight together both arrive" {
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "cc", .server_cid = "ss" });
    defer pair.deinit();
    try pair.run();
    // The server hands out two spares; that datagram is lost.
    try pair.server.dtls.newConnectionIds(&.{ "s1", "s2" }, .spare);
    var out: [2048]u8 = undefined;
    _ = (try pair.server.dtls.send(&out, pair.now)).?;
    try expect.failure(error.ConnectionIdPending, pair.server.dtls.newConnectionIds(&.{"s3"}, .spare));
    try pair.client.dtls.keyUpdate(true);
    pair.settle = true;
    try pair.run();
    try expect.equal(@as(usize, 2), pair.client.dtls.spareConnectionIds());
    try expect.equal(@as(u8, 0), (try pair.server.dtls.write("x", &out))[0] & 3);
    try carriesData(pair);
}

test "a message after the handshake outlasts a path that is gone past every retransmission, and a key update waits for those before it" {
    // The peer reads messages in order of their message_seq, so a ticket it never got would hold
    // back every later one. The path goes with the tickets on it, and with a key update as well.
    for ([_]bool{ false, true }) |update_too| {
        var t = try ticketsAndKeys();
        defer t.cache.deinit();
        defer t.keys.deinit();
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &t.cache, .tickets = &t.keys, .drop_server = &.{2} });
        defer pair.deinit();
        try pair.run();
        try expect.equal(@as(usize, 0), t.cache.count());
        // Every timer runs out on the lost path, and none is left.
        pair.options.loss = 1000;
        pair.settle = true;
        if (update_too) try pair.server.dtls.keyUpdate(false);
        try pair.run();
        try expect.equal(null, pair.server.dtls.timeout());
        try expect.equal(Datagram.Phase.connected, pair.server.dtls.phase());
        // The path is back: what the client sends brings the tickets again, then the update.
        pair.options.loss = 0;
        if (!update_too) try pair.server.dtls.keyUpdate(false);
        try pair.exchange(&pair.client, "back");
        try pair.run();
        try expect.equal(@as(usize, 2), t.cache.count());
        for (pair.server.dtls.flights) |slot| try std.testing.expect(slot == null);
        var out: [256]u8 = undefined;
        try expect.equal(@as(u8, 0), (try pair.server.dtls.write("x", &out))[0] & 3);
        try carriesData(pair);
    }
}

test "a key update takes over once the peer has every message before it, not at its own ACK" {
    var t = try ticketsAndKeys();
    defer t.cache.deinit();
    defer t.keys.deinit();
    // The tickets are lost, and the KeyUpdate behind them is not.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &t.cache, .tickets = &t.keys, .drop_server = &.{2} });
    defer pair.deinit();
    try pair.run();
    try pair.server.dtls.keyUpdate(false);
    try pair.flush();
    // The client holds it for its turn, and ACKs it.
    var ack: [2048]u8 = undefined;
    const now = pair.client.dtls.ack_at.?;
    while (try pair.client.dtls.send(&ack, now)) |datagram| try pair.server.dtls.receive(datagram, now);
    const acked = for (pair.server.dtls.flights) |slot| {
        const flight = slot orelse continue;
        if (flight.category == .key_update) break flight.entries.items[0].acked;
    } else false;
    try std.testing.expect(acked);
    try expect.failure(error.UpdatePending, pair.server.dtls.keyUpdate(false));
    // So the server still writes under the keys the client reads.
    try carriesData(pair);
    pair.settle = true;
    try pair.run();
    try expect.equal(@as(usize, 2), t.cache.count());
    var out: [256]u8 = undefined;
    try expect.equal(@as(u8, 0), (try pair.server.dtls.write("x", &out))[0] & 3);
    try carriesData(pair);
}

test "a connection ID message made while a key update waits for its ACK goes under the keys the update brings" {
    // No handshake message follows a KeyUpdate under the epoch it ends (RFC 8446 section 5.1).
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "cc", .server_cid = "ss" });
    defer pair.deinit();
    try pair.run();
    pair.settle = true;
    // A NewConnectionId behind the server's own update.
    try pair.server.dtls.keyUpdate(false);
    try pair.server.dtls.newConnectionIds(&.{"s1"}, .spare);
    try pair.run();
    try expect.equal(@as(usize, 1), pair.client.dtls.spareConnectionIds());
    // A RequestConnectionId behind the client's, which asks the server for one too, and the answer
    // behind another of the server's.
    try pair.client.dtls.keyUpdate(true);
    try pair.client.dtls.requestConnectionIds(1);
    try pair.run();
    try expect.equal(@as(u8, 1), pair.server.dtls.connectionIdsRequested());
    try pair.server.dtls.keyUpdate(false);
    try pair.server.dtls.newConnectionIds(&.{"s2"}, .spare);
    try pair.run();
    try expect.equal(@as(usize, 2), pair.client.dtls.spareConnectionIds());
    // The server updated three times from epoch 3, the client once.
    var out: [256]u8 = undefined;
    try expect.equal(@as(u8, 2), (try pair.server.dtls.write("x", &out))[0] & 3);
    try expect.equal(@as(u8, 0), (try pair.client.dtls.write("x", &out))[0] & 3);
    for (pair.server.dtls.flights) |slot| try std.testing.expect(slot == null);
    try carriesData(pair);
    // The KeyUpdate is lost: the message waits until the one sent again is ACKed.
    const lossy = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "cc", .server_cid = "ss" });
    defer lossy.deinit();
    try lossy.run();
    lossy.settle = true;
    try lossy.server.dtls.keyUpdate(false);
    var datagram: [2048]u8 = undefined;
    while (try lossy.server.dtls.send(&datagram, lossy.now)) |_| {}
    try lossy.server.dtls.newConnectionIds(&.{"s1"}, .immediate);
    // The update's timer stands, and nothing goes before it.
    try std.testing.expect(lossy.server.dtls.timeout() != null);
    try std.testing.expect(try lossy.server.dtls.send(&datagram, lossy.now) == null);
    try lossy.run();
    try std.testing.expect(carriesCid(try lossy.client.dtls.write("x", &out), true, "s1"));
}

test "a server's application data does not stand for the ACK of the client's final flight" {
    // The client's final flight (its third datagram) is lost.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .drop_client = &.{3} });
    defer pair.deinit();
    try pair.flush();
    try expect.equal(Datagram.Phase.connected, pair.client.dtls.phase());
    try expect.equal(Datagram.Phase.handshaking, pair.server.dtls.phase());
    // The server writes under its application keys before the client's Finished arrived, as RFC
    // 9147 section 5.8.1 allows a peer to.
    var out: [256]u8 = undefined;
    const early = try writeEpoch(&pair.server.dtls, 3).seal13(.application, "half", "", &out);
    try pair.client.dtls.receive(early, pair.now);
    try expect.equalSlices(u8, "half", pair.client.dtls.read().?);
    // The client still sends its final flight again until the server ACKs it.
    pair.settle = true;
    try pair.run();
    try expect.equal(Datagram.Phase.connected, pair.server.dtls.phase());
    try carriesData(pair);
}

test "F144 catalogue_dtls13_application_data_under_handshake_keys (application data under the DTLS 1.3 handshake keys ends the association)" {
    // BoGo's AppDataBeforeTLS13KeyChange-DTLS: RFC 9147 section 6.1, epoch 2 carries handshake
    // messages; the runner's server sends application data under it after its Finished.
    // The client's final flight is lost, so the server still holds its handshake keys.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .drop_client = &.{3} });
    defer pair.deinit();
    try pair.flush();
    try expect.equal(Datagram.Phase.connected, pair.client.dtls.phase());
    var out: [256]u8 = undefined;
    const wrong = try writeEpoch(&pair.server.dtls, 2).seal13(.application, "early", "", &out);
    try expect.failure(error.UnexpectedRecord, pair.client.dtls.receive(wrong, pair.now));
    try expect.equal(Datagram.Phase.failed, pair.client.dtls.phase());
    try expect.equal(null, pair.client.dtls.read());
}

test "F146 catalogue_dtls_record_without_content_type (an authenticated record whose inner plaintext names no content type ends the association)" {
    // BoGo's TLS13-OnlyPadding-DTLS: RFC 8446 section 5.4, unexpected_message. A record failing
    // its tag is still dropped (RFC 9147 section 4.5.2).
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only });
    defer pair.deinit();
    try pair.run();
    var out: [256]u8 = undefined;
    const forged = try writeEpoch(&pair.server.dtls, 3).seal13(.application, "forged", "", &out);
    forged[forged.len - 1] ^= 1;
    try pair.client.dtls.receive(forged, pair.now);
    try expect.equal(Datagram.Phase.connected, pair.client.dtls.phase());
    const padding = try writeEpoch(&pair.server.dtls, 3).seal13(@fromBackingInt(@intCast(0)), &@as([10]u8, @splat(0)), "", &out);
    try expect.failure(error.UnexpectedRecord, pair.client.dtls.receive(padding, pair.now));
    try expect.equal(Datagram.Phase.failed, pair.client.dtls.phase());
}

test "F148 catalogue_dtls_plaintext_held_past_the_keys (a forged plaintext message buffered ahead of its turn is dropped once keys are due, and the handshake completes)" {
    // BoGo's KeyChangeWithBufferedMessages-DTLS showed a plaintext Finished, held until its turn,
    // reaching the engine after the keys and ending the association. Forged, each comes before the
    // server's flight: a DTLS 1.2 Finished (message 4, after ServerHello, Certificate,
    // ServerKeyExchange and ServerHelloDone), due after the server's ChangeCipherSpec; a DTLS 1.3
    // EncryptedExtensions (message 1), due under the handshake keys.
    for ([_]struct { list: []const suites.Suite, kind: u8, sequence: u16 }{
        .{ .list = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .kind = 20, .sequence = 4 },
        .{ .list = suites.Suite.tls13_only, .kind = 8, .sequence = 1 },
    }) |case| {
        const pair = try Pair.init(gpa, .{ .client_suites = case.list, .server_suites = case.list, .admission = .validated });
        defer pair.deinit();
        var message: [12 + 12]u8 = @splat(0);
        message[0] = case.kind;
        std.mem.writeInt(u24, message[1..4], 12, .big);
        std.mem.writeInt(u16, message[4..6], case.sequence, .big);
        std.mem.writeInt(u24, message[9..12], 12, .big);
        var out: [64]u8 = undefined;
        const forged = try Record.plaintext(.handshake, 7, &message, &out);
        try pair.client.inbox.append(gpa, .{ .bytes = try gpa.dupe(u8, forged) });
        try pair.run();
        try carriesData(pair);
    }
}

test "F149 catalogue_dtls13_handshake_alert_epoch (a DTLS 1.3 handshake that fails before it completes sends its alert under the handshake keys)" {
    // BoGo's DTLS13-SendExtraFinished-Packed: the server's flight ends with a second Finished in
    // the same datagram. The client has made its application keys but sent nothing under them, so
    // the server reads none: the alert goes under the handshake epoch, which it reads.
    var sent: std.ArrayList([]u8) = .empty;
    defer {
        for (sent.items) |datagram| gpa.free(datagram);
        sent.deinit(gpa);
    }
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = .validated, .drop_server = &.{ 1, 2, 3, 4, 5, 6 }, .server_sent = &sent });
    defer pair.deinit();
    try pair.flush();
    const burst = for (sent.items, 0..) |datagram, i| {
        if (datagram.len == 0) break i;
    } else return error.NoFlight;
    try std.testing.expect(burst >= 1 and burst <= 6);
    // ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished: the extra
    // Finished is message 5.
    var extra: [12 + 32]u8 = @splat(0);
    extra[0] = 20;
    std.mem.writeInt(u24, extra[1..4], 32, .big);
    std.mem.writeInt(u16, extra[4..6], 5, .big);
    std.mem.writeInt(u24, extra[9..12], 32, .big);
    var buffer: [4096]u8 = undefined;
    for (sent.items[0 .. burst - 1]) |datagram| {
        @memcpy(buffer[0..datagram.len], datagram);
        try pair.client.dtls.receive(buffer[0..datagram.len], pair.now);
    }
    const last = sent.items[burst - 1];
    @memcpy(buffer[0..last.len], last);
    const record = try writeEpoch(&pair.server.dtls, 2).seal13(.handshake, &extra, "", buffer[last.len..]);
    try pair.client.dtls.receive(buffer[0 .. last.len + record.len], pair.now);
    // The Finished messages wait for the chain's verification.
    try expect.failure(error.UnexpectedMessage, pair.serveClient());
    var out: [1500]u8 = undefined;
    const alert = (try pair.client.dtls.send(&out, pair.now)).?;
    try expect.equal(@as(u8, 2), alert[0] & 3);
    try expect.failure(error.PeerAlert, pair.server.dtls.receive(alert, pair.now));
    try expect.equal(Datagram.Phase.failed, pair.server.dtls.phase());
    try expect.equal(@as(?@TypeOf(pair.server.dtls.alerts().received.?), .unexpected_message), pair.server.dtls.alerts().received);

    // Once the Finished went out, the alert goes under the application keys.
    const done = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only });
    defer done.deinit();
    try done.run();
    const padding = try writeEpoch(&done.server.dtls, 3).seal13(@fromBackingInt(@intCast(0)), &@as([10]u8, @splat(0)), "", &buffer);
    try expect.failure(error.UnexpectedRecord, done.client.dtls.receive(padding, done.now));
    const late = (try done.client.dtls.send(&out, done.now)).?;
    try expect.equal(@as(u8, 3), late[0] & 3);
    try expect.failure(error.PeerAlert, done.server.dtls.receive(late, done.now));
}

test "a warning before the ServerHello is passed over by a client that takes DTLS 1.2, and user_canceled in either version" {
    // A DTLS 1.2 server may warn that it does not know the name before its ServerHello (RFC 5246
    // section 7.2), as OpenSSL does when its application asks for it.
    const pair = try Pair.init(gpa, .{ .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256} });
    defer pair.deinit();
    try pair.serveClient();
    var unknown_name = "\x15\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x01\x70".*;
    try pair.client.dtls.receive(&unknown_name, pair.now);
    try pair.run();
    try expect.equal(suites.Version.tls12, pair.client.dtls.info().?.version);
    try carriesData(pair);
    // A client that takes DTLS 1.3 alone knows no warnings.
    const only13 = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only });
    defer only13.deinit();
    try only13.serveClient();
    try expect.failure(error.PeerAlert, only13.client.dtls.receive(&unknown_name, only13.now));
    // user_canceled says that a close_notify follows.
    const done = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only });
    defer done.deinit();
    try done.run();
    var buffer: [64]u8 = undefined;
    try done.client.dtls.receive(try writeEpoch(&done.server.dtls, 3).seal13(.alert, "\x01\x5a", "", &buffer), done.now);
    try carriesData(done);
}

test "records under keys not held yet are answered by an ACK of nothing, and the flight goes again at once" {
    // A small MTU spreads the server's flight over datagrams; the first, with the ServerHello, is
    // lost, so what follows is under keys the client does not have.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .mtu = 300, .drop_server = &.{1} });
    defer pair.deinit();
    const start = pair.now;
    try pair.run();
    try std.testing.expect(pair.client.dtls.phase() == .connected and pair.server.dtls.phase() == .connected);
    // No timer had to fire: the client's empty ACK, in the clear, brought the flight back.
    try expect.equal(start.nanoseconds, pair.now.nanoseconds);
    try carriesData(pair);
}

test "a client key held elsewhere signs through SignRequest.signWith, DTLS 1.3 and 1.2" {
    // A driver that signs away from the handshake (a worker thread, a key in another process):
    // the client's credential has no key, and each sign request is answered with the key the
    // driver holds. DTLS 1.2 asks for the transcript hash signed (`prehashed`).
    for (both_versions) |list| {
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list, .mutual = true, .client_key_elsewhere = true });
        defer pair.deinit();
        try pair.run();
        try expect.equal(Datagram.Phase.connected, pair.server.dtls.phase());
        try std.testing.expect(pair.server.dtls.info().?.peer_authenticated);
        try carriesData(pair);
    }
}

test "setTiming rescales the running retransmission timer" {
    // A caller tuning the timer to its path (RFC 9147 section 5.8.2 leaves the timer values to the
    // implementation): a running wait becomes the new first wait times the doublings so far,
    // counted from when it started; a wait already past makes the flight due at once.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = .validated });
    defer pair.deinit();
    const client = &pair.client.dtls;
    const ms: i96 = std.time.ns_per_ms;
    const at = struct {
        fn at(from: std.Io.Timestamp, ns: i96) std.Io.Timestamp {
            return .{ .nanoseconds = from.nanoseconds + ns };
        }
    }.at;
    var out: [2048]u8 = undefined;
    const t0 = pair.now;
    try pair.serveClient();
    while (try client.send(&out, t0)) |_| {}
    try expect.equal(at(t0, 1000 * ms), client.timeout().?);
    try client.setTiming(.{ .initial = .fromMilliseconds(500) });
    try expect.equal(at(t0, 500 * ms), client.timeout().?);
    // It fires there, and the next wait doubles from the new first one.
    const t1 = at(t0, 500 * ms);
    try std.testing.expect(try client.send(&out, t1) != null);
    while (try client.send(&out, t1)) |_| {}
    try expect.equal(at(t1, 1000 * ms), client.timeout().?);
    // Back to a second with one doubling done: two seconds from the retransmission.
    try client.setTiming(.{});
    try expect.equal(at(t1, 2000 * ms), client.timeout().?);
    // Shortened below what has passed: due at once.
    const t2 = at(t1, 1000 * ms);
    try client.setTiming(.{ .initial = .fromMilliseconds(250) });
    try expect.equal(at(t1, 500 * ms), client.timeout().?);
    try std.testing.expect(try client.send(&out, t2) != null);
    // Values the timer cannot run on are refused, and change nothing.
    try expect.failure(error.InvalidOptions, client.setTiming(.{ .initial = .fromNanoseconds(0) }));
    try expect.failure(error.InvalidOptions, client.setTiming(.{ .initial = .fromSeconds(2), .max = .fromSeconds(1) }));
    try expect.equal(std.Io.Duration.fromMilliseconds(250), client.timing.initial);
}

test "a client goes on for as many retransmissions as its timing names, 255 of them too, then gives up" {
    for ([_]u8{ 0, 1, 255 }) |limit| {
        var lonely = try Datagram.client(gpa, .{ .identity = .none, .verify = .none, .timing = .{ .initial = .fromMilliseconds(100), .max = .fromSeconds(1), .retransmissions = limit } });
        defer lonely.deinit();
        var buffer: [2048]u8 = @splat(0x5a);
        while (lonely.request()) |request| try lonely.provide(request.token, .{ .entropy = buffer[0..request.service.entropy] });
        var now: std.Io.Timestamp = .fromNanoseconds(0);
        var sent: usize = 0;
        while (lonely.phase() == .handshaking) {
            while (lonely.send(&buffer, now) catch null) |_| sent += 1;
            now = lonely.timeout() orelse break;
        }
        try expect.equal(@as(?Datagram.Error, error.HandshakeTimeout), lonely.failure());
        try expect.equal(@as(usize, limit) + 1, sent);
    }
}

test "the longest waits a timing names are armed on the caller's clock" {
    const longest: Datagram.Timing = .{ .initial = .max, .max = .max };
    var lonely = try Datagram.client(gpa, .{ .identity = .none, .verify = .none, .timing = longest });
    defer lonely.deinit();
    var buffer: [2048]u8 = @splat(0x5a);
    while (lonely.request()) |request| try lonely.provide(request.token, .{ .entropy = buffer[0..request.service.entropy] });
    const now: std.Io.Timestamp = .fromNanoseconds(1_767_225_600 * std.time.ns_per_s);
    while (try lonely.send(&buffer, now)) |_| {}
    try std.testing.expect(lonely.timeout().?.compare(.gt, now));
    try lonely.setTiming(.{});
    try expect.equal(now.addDuration(.fromSeconds(1)), lonely.timeout().?);
    try lonely.setTiming(longest);
    try std.testing.expect(lonely.timeout().?.compare(.gt, now));
}

test "setTiming rescales a waiting ACK" {
    // An ACK waits a quarter of the retransmission wait: a new first wait moves it with the rest
    // (BoGo's DTLS-Retransmit-PartialProgress-Server-SetTimeout).
    var t = try ticketsAndKeys();
    defer t.cache.deinit();
    defer t.keys.deinit();
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &t.cache, .tickets = &t.keys });
    defer pair.deinit();
    try pair.run();
    // The client's only timer is the tickets' ACK, a quarter second after they came.
    const due = pair.client.dtls.timeout().?;
    try expect.equal(@as(i96, std.time.ns_per_s / 4), due.nanoseconds - pair.now.nanoseconds);
    try pair.client.dtls.setTiming(.{ .initial = .fromMilliseconds(200) });
    try expect.equal(@as(i96, 50 * std.time.ns_per_ms), pair.client.dtls.timeout().?.nanoseconds - pair.now.nanoseconds);
}

test "an ACK in the clear makes a flight go again at most once a timer period" {
    // The server's flight never reaches the client.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .drop_server = &.{ 1, 2 } });
    defer pair.deinit();
    // Run the server's flight out, then forge empty ACKs: one retransmission, not one each.
    try pair.flush();
    var out: [2048]u8 = undefined;
    var datagrams: [5]usize = @splat(0);
    for (&datagrams) |*count| {
        var ack = [_]u8{ 26, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 0, 0 };
        try pair.server.dtls.receive(&ack, pair.now);
        while (try pair.server.dtls.send(&out, pair.now)) |_| count.* += 1;
    }
    try std.testing.expect(datagrams[0] != 0);
    for (datagrams[1..]) |count| try expect.equal(@as(usize, 0), count);
}

test "an ACK in the clear names plaintext records only" {
    // A retry request forces a plaintext flight of one record: the client's ACK of it in the
    // clear stops its retransmission (BoGo's DTLS-Retransmit-Server-ACK* scripts ACK a retry
    // request so).
    const retry = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{ .x25519, .p384 }, .server_groups = &.{.p384}, .admission = .validated, .drop_server = &.{1} });
    defer retry.deinit();
    try retry.flush();
    try std.testing.expect(retry.server.dtls.timeout() != null);
    var out: [2048]u8 = undefined;
    var plain = [_]u8{ 26, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 10, 0, 18, 0, 16 } ++ @as([16]u8, @splat(0));
    try retry.server.dtls.receive(&plain, retry.now);
    try expect.equal(null, try retry.server.dtls.send(&out, retry.now));
    // Nothing goes again: what is left is the wait for the client's next hello.
    try expect.equal(retry.now.addDuration(.fromSeconds(1 + 2 + 4 + 8 + 16 + 32 + 60 + 60)), retry.server.dtls.timeout().?);

    // Before the version is settled an ACK in the clear counts for nothing: the client's hello
    // goes again on its timer.
    const early = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = .validated, .drop_client = &.{1} });
    defer early.deinit();
    try early.flush();
    var hello_ack = [_]u8{ 26, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 18, 0, 16 } ++ @as([16]u8, @splat(0));
    try early.client.dtls.receive(&hello_ack, early.now);
    const hello = (try early.client.dtls.send(&out, early.client.dtls.timeout().?)).?;
    try expect.equal(@as(u8, 1), hello[13]);

    // The server's main flight is lost: an ACK in the clear naming every record of it, those
    // under the handshake keys too, covers the ServerHello alone, and the rest goes again.
    const full = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = .validated, .drop_server = &.{ 1, 2, 3, 4, 5, 6 } });
    defer full.deinit();
    try full.flush();
    var ack: [13 + 2 + 16 * 17]u8 = undefined;
    @memcpy(ack[0..11], &[_]u8{ 26, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 11 });
    std.mem.writeInt(u16, ack[11..13], 2 + 16 * 17, .big);
    std.mem.writeInt(u16, ack[13..15], 16 * 17, .big);
    for (0..17) |i| {
        const epoch: u64 = if (i == 0) 0 else 2;
        const sequence: u64 = if (i == 0) 0 else i - 1;
        std.mem.writeInt(u64, ack[15 + 16 * i ..][0..8], epoch, .big);
        std.mem.writeInt(u64, ack[15 + 16 * i + 8 ..][0..8], sequence, .big);
    }
    try full.server.dtls.receive(&ack, full.now);
    const again = (try full.server.dtls.send(&out, full.now)).?;
    // The resent records are protected ones: the ServerHello is not among them.
    try std.testing.expect(again[0] & 0xe0 == 0x20);
    try std.testing.expect(full.server.dtls.timeout() != null);
}

test "a retransmission leaves out the fragments an ACK covered" {
    // RFC 9147 section 7.2. The server's flight spreads over small datagrams and its third is
    // lost; the client ACKs the rest, and what goes again is about the lost datagram's bytes, not
    // the messages it cut whole.
    var sent: std.ArrayList([]u8) = .empty;
    defer {
        for (sent.items) |datagram| gpa.free(datagram);
        sent.deinit(gpa);
    }
    // X25519 alone keeps the ServerHello in the first datagram.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{.x25519}, .admission = .validated, .mtu = 256, .drop_server = &.{3}, .server_sent = &sent });
    defer pair.deinit();
    try pair.run();
    const first = for (sent.items, 0..) |datagram, i| {
        if (datagram.len == 0) break i;
    } else return error.NoFlight;
    try std.testing.expect(first > 4);
    const lost = sent.items[2].len;
    var again: usize = 0;
    for (sent.items[first + 1 ..]) |datagram| {
        if (datagram.len == 0) break;
        again += datagram.len;
    }
    try std.testing.expect(again != 0);
    try std.testing.expect(again <= lost + 64);
    try carriesData(pair);
}

test "part of the peer's next flight acknowledges ours in DTLS 1.3, and not in DTLS 1.2" {
    // RFC 9147 section 7.1. After a retry request DTLS 1.3 is settled: X25519MLKEM768's share
    // spreads the ServerHello over small datagrams and all but its first are lost. The client's
    // hello goes no more; at a quarter of the wait an ACK in the clear names what came.
    const settled = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{.x25519_mlkem768}, .admission = .validated, .mtu = 256, .drop_server = &.{ 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 } });
    defer settled.deinit();
    try settled.flush();
    var out: [2048]u8 = undefined;
    const ack = (try settled.client.dtls.send(&out, settled.client.dtls.timeout().?)).?;
    try expect.equal(@as(u8, 26), ack[0]);
    try expect.equal(@as(usize, 13 + 2 + 16), ack.len);
    // Nothing of the client's goes again: what is left is the wait for the rest of the ServerHello.
    try expect.equal(settled.now.addDuration(.fromSeconds(1 + 2 + 4 + 8 + 16 + 32 + 60 + 60)), settled.client.dtls.timeout().?);

    // DTLS 1.2: the ServerHello and part of the certificate came; the hello goes again on its
    // timer until the answer is whole (RFC 6347 section 4.2.4).
    const open = try Pair.init(gpa, .{ .client_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .admission = .validated, .mtu = 256, .drop_server = &.{ 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 } });
    defer open.deinit();
    try open.flush();
    try std.testing.expect(open.client.dtls.answered);
    const again = (try open.client.dtls.send(&out, open.client.dtls.timeout().?)).?;
    // A plaintext ClientHello fragment.
    try expect.equal(@as(u8, 22), again[0]);
    try expect.equal(@as(u8, 1), again[13]);
}

/// Four waits, of 1, 2, 3 and 3 seconds.
const short_timing: Datagram.Timing = .{ .initial = .fromSeconds(1), .max = .fromSeconds(3), .retransmissions = 3 };

/// `dtls`, whose peer says nothing more, gives its handshake up when all the waits of `short_timing`
/// have passed since `from`.
fn givenUp(dtls: *Datagram, from: std.Io.Timestamp) !void {
    var out: [2048]u8 = undefined;
    var now = from;
    const failure = while (dtls.timeout()) |when| {
        try std.testing.expect(when.compare(.gt, now));
        now = when;
        _ = dtls.send(&out, now) catch |err| break err;
    } else return error.NoTimer;
    try expect.equal(@as(anyerror, error.HandshakeTimeout), failure);
    try expect.equal(@as(?Datagram.Error, error.HandshakeTimeout), dtls.failure());
    try expect.equal(from.addDuration(.fromSeconds(1 + 2 + 3 + 3)), now);
    try expect.equal(null, dtls.timeout());
}

test "a DTLS 1.3 handshake whose peer goes silent with none of this end's messages left to send again is given up" {
    // The peer's flight took ours, and its timer, with it (RFC 9147 section 7.1). The wait for the
    // rest is as long as a flight's with all its retransmissions, from the last part that came.
    const Side = enum { client, server };
    for (std.enums.values(Side)) |waiting| {
        // The client is left with the first part of the server's flight; the server, asking for a
        // certificate, with the first part of the client's.
        var lost: [60]usize = undefined;
        for (&lost, 0..) |*number, i| number.* = i + 4;
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{.x25519}, .admission = .validated, .mutual = true, .mtu = 256, .drop_server = if (waiting == .client) &lost else &.{}, .drop_client = if (waiting == .server) &lost else &.{} });
        defer pair.deinit();
        try pair.client.dtls.setTiming(short_timing);
        try pair.server.dtls.setTiming(short_timing);
        try pair.flush();
        const dtls = if (waiting == .client) &pair.client.dtls else &pair.server.dtls;
        try expect.equal(Datagram.Phase.handshaking, dtls.phase());
        for (dtls.flights) |slot| if (slot) |flight| try std.testing.expect(flight.category != .handshake);
        try givenUp(dtls, pair.now);
    }
}

test "a server left with part of a hello, or with no more it may send, gives the handshake up" {
    var out: [2048]u8 = undefined;
    {
        // The hello's first datagram came, and no other.
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_ech = .grease, .admission = .validated, .mtu = 256 });
        defer pair.deinit();
        const server = &pair.server.dtls;
        try server.setTiming(short_timing);
        try expect.equal(null, server.timeout());
        try pair.serveClient();
        try server.receive((try pair.client.dtls.send(&out, pair.now)).?, pair.now);
        try std.testing.expect(try pair.client.dtls.send(&out, pair.now) != null);
        try std.testing.expect(server.request() == null);
        try expect.equal(null, try server.send(&out, pair.now));
        try givenUp(server, pair.now);
    }
    {
        // Its flight is longer than three times the hello, and the address says nothing more.
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{.x25519}, .admission = .unvalidated });
        defer pair.deinit();
        const server = &pair.server.dtls;
        try server.setTiming(short_timing);
        try pair.serveClient();
        while (try pair.client.dtls.send(&out, pair.now)) |datagram| try server.receive(datagram, pair.now);
        server.received_bytes = 200;
        try pair.serveServer();
        while (try server.send(&out, pair.now)) |_| {}
        try std.testing.expect(!server.finished_sent);
        try givenUp(server, pair.now);
    }
}

test "F150 catalogue_dtls13_message_after_key_update (a handshake message after the peer's KeyUpdate under the epoch it retired ends the association)" {
    // BoGo's KeyUpdate-ExtraMessage-DTLS and -Buffered: RFC 8446 section 5.1, handshake messages
    // do not span key changes. Each order: the extra message after the KeyUpdate, and before it.
    for ([_]bool{ false, true }) |extra_first| {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only });
        defer pair.deinit();
        try pair.run();
        const next = pair.server.dtls.send_sequence;
        var update: [13]u8 = .{ 24, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1 };
        std.mem.writeInt(u16, update[4..6], @intCast(next), .big);
        var extra = update;
        std.mem.writeInt(u16, extra[4..6], @intCast(next + 1), .big);
        var buffer: [256]u8 = undefined;
        const keys = writeEpoch(&pair.server.dtls, 3);
        const first = try keys.seal13(.handshake, if (extra_first) &extra else &update, "", &buffer);
        const second = try keys.seal13(.handshake, if (extra_first) &update else &extra, "", buffer[first.len..]);
        try expect.failure(error.RecordAlignment, pair.client.dtls.receive(buffer[0 .. first.len + second.len], pair.now));
        try expect.equal(Datagram.Phase.failed, pair.client.dtls.phase());
    }
}

test "F161 catalogue_dtls13_message_seq_never_wraps (after message 0xffff nothing is new: none is taken, none is sent)" {
    // BoGo's KeyUpdate-ReadMessageOverflow-DTLS and -WriteMessageOverflow-DTLS: RFC 9147 section
    // 5.2, a message whose message_seq is below next_receive_seq MUST be discarded, and
    // message_seq is 16 bits, so after 0xffff none is next; message 0 again is an old one.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only });
    defer pair.deinit();
    try pair.run();
    // The server's last message number: a KeyUpdate under it is taken.
    pair.server.dtls.send_sequence = 0xffff;
    pair.client.dtls.receive_sequence = 0xffff;
    try pair.server.dtls.keyUpdate(false);
    pair.settle = true;
    try pair.run();
    try carriesData(pair);
    // A message 0 under the peer's keys, of no valid body: an old number, discarded unread.
    var garbage: [12 + 7]u8 = .{ 24, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 7 } ++ "INVALID".*;
    std.mem.writeInt(u16, garbage[4..6], 0, .big);
    var buffer: [256]u8 = undefined;
    const record = try writeEpoch(&pair.server.dtls, 4).seal13(.handshake, &garbage, "", &buffer);
    try pair.client.dtls.receive(record, pair.now);
    try std.testing.expect(pair.client.dtls.failure() == null);
    try carriesData(pair);
    // The server has no message number left to send another with.
    try expect.failure(error.MessageSequenceExhausted, pair.server.dtls.keyUpdate(false));
}

test "after the peer's key update its old epoch is still read for four minutes" {
    // RFC 9147 section 8: records of an older epoch SHOULD still be processed; a reordering path
    // brings them after the first under the new keys.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only });
    defer pair.deinit();
    try pair.run();
    var late: [256]u8 = undefined;
    const old = try writeEpoch(&pair.server.dtls, 3).seal13(.application, "late", "", &late);
    try pair.server.dtls.keyUpdate(false);
    pair.settle = true;
    try pair.run();
    try carriesData(pair);
    var copy: [256]u8 = undefined;
    @memcpy(copy[0..old.len], old);
    try pair.client.dtls.receive(copy[0..old.len], pair.now);
    try expect.equalSlices(u8, "late", pair.client.dtls.read().?);
    // Four minutes on, the old keys are gone.
    var later: [256]u8 = undefined;
    const gone = try writeEpoch(&pair.server.dtls, 3).seal13(.application, "gone", "", &later);
    try pair.client.dtls.receive(gone, .{ .nanoseconds = pair.now.nanoseconds + 4 * 60 * std.time.ns_per_s });
    try expect.equal(null, pair.client.dtls.read());
}

test "F151 catalogue_dtls13_ack_skips_dropped_fragments (a record with a fragment dropped is not ACKed; the ACK list outlives an ACK)" {
    // BoGo's DTLS-Retransmit-Server-DoNotACKDiscardedFragments: RFC 9147 section 7, records
    // holding fragments neither processed nor buffered MUST NOT be acknowledged (a deadlock
    // otherwise). One record carries a fragment of the next message and one too far ahead to
    // hold; another carries the first alone.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only });
    defer pair.deinit();
    try pair.run();
    const next = pair.server.dtls.send_sequence;
    var near: [12]u8 = .{ 24, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0 };
    std.mem.writeInt(u16, near[4..6], @intCast(next), .big);
    var far = near;
    std.mem.writeInt(u16, far[4..6], @as(u16, @intCast(next)) +% 1000, .big);
    const keys = writeEpoch(&pair.server.dtls, 3);
    var buffer: [256]u8 = undefined;
    const mixed_number = keys.sequence;
    const mixed = try keys.seal13(.handshake, &(near ++ far), "", &buffer);
    try pair.client.dtls.receive(mixed, pair.now);
    const alone_number = keys.sequence;
    const alone = try keys.seal13(.handshake, &near, "", &buffer);
    try pair.client.dtls.receive(alone, pair.now);
    const listed = struct {
        fn has(dtls: *const Datagram, number: u64) bool {
            for (dtls.acks.items) |held| if (held[0] == 3 and held[1] == number) return true;
            return false;
        }
    }.has;
    try std.testing.expect(!listed(&pair.client.dtls, mixed_number));
    try std.testing.expect(listed(&pair.client.dtls, alone_number));
    // The ACK goes on its timer, and the record stays listed for the next.
    var out: [2048]u8 = undefined;
    const ack = (try pair.client.dtls.send(&out, pair.client.dtls.timeout().?)).?;
    try std.testing.expect(ack[0] & 0xe0 == 0x20);
    try std.testing.expect(listed(&pair.client.dtls, alone_number));
}

test "F160 catalogue_dtls_authenticated_fragment_refused (a malformed or oversized handshake fragment under keys ends the association)" {
    // BoGo's LargeMessage-Reject-DTLS: a DTLS 1.3 Certificate past the client's message limit,
    // under the handshake keys, was dropped as a forged plaintext one is, and the handshake
    // waited out its timer. Under keys the peer sent it: refused as on a stream. Each case once
    // per version, after the handshake: a fragment header cut short, a fragment past its record,
    // a fragment past its message, a message past the limit.
    const Case = struct { body: []const u8, err: anyerror };
    const cases = [_]Case{
        .{ .body = &.{ 4, 0, 0, 12, 0 }, .err = error.DecodeError },
        .{ .body = &.{ 4, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 50, 1, 2, 3 }, .err = error.DecodeError },
        .{ .body = &.{ 4, 0, 0, 12, 0, 0, 0, 0, 10, 0, 0, 5, 1, 2, 3, 4, 5 }, .err = error.DecodeError },
        .{ .body = &.{ 4, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3 }, .err = error.HandshakeLimit },
    };
    for ([_]bool{ true, false }) |tls13| for (cases) |case| {
        const list = if (tls13) suites.Suite.tls13_only else &[_]suites.Suite{.ecdhe_ecdsa_aes_128_gcm_sha256};
        const pair = try Pair.init(gpa, .{ .client_suites = list, .server_suites = list });
        defer pair.deinit();
        try pair.run();
        var body: [32]u8 = undefined;
        @memcpy(body[0..case.body.len], case.body);
        // The message the client expects next, so no rule about order drops it first.
        if (case.body.len >= 6) std.mem.writeInt(u16, body[4..6], @intCast(pair.client.dtls.receive_sequence), .big);
        var out: [256]u8 = undefined;
        const record = if (tls13)
            try writeEpoch(&pair.server.dtls, 3).seal13(.handshake, body[0..case.body.len], "", &out)
        else
            try writeEpoch(&pair.server.dtls, 1).seal12(.handshake, body[0..case.body.len], "", &out);
        try expect.failure(case.err, pair.client.dtls.receive(record, pair.now));
        try expect.equal(Datagram.Phase.failed, pair.client.dtls.phase());
    };
}

test "DTLS 1.3 connection IDs on request, spare and immediate" {
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "client", .server_cid = "server" });
    defer pair.deinit();
    try pair.run();
    pair.settle = true;
    try pair.client.dtls.requestConnectionIds(2);
    try expect.failure(error.ConnectionIdPending, pair.client.dtls.requestConnectionIds(1));
    try pair.run();
    try expect.equal(@as(u8, 2), pair.server.dtls.connectionIdsRequested());
    try expect.failure(error.ConnectionIdPending, pair.client.dtls.requestConnectionIds(1));
    // Those handed out have the length of the server's own.
    try expect.failure(error.NoConnectionIds, pair.server.dtls.newConnectionIds(&.{"short"}, .spare));
    try pair.server.dtls.newConnectionIds(&.{ "spare1", "spare2" }, .spare);
    try pair.run();
    try expect.equal(@as(u8, 0), pair.server.dtls.connectionIdsRequested());
    try expect.equal(@as(usize, 2), pair.client.dtls.spareConnectionIds());
    var out: [256]u8 = undefined;
    try std.testing.expect(carriesCid(try pair.client.dtls.write("x", &out), true, "server"));
    // On a new path, a spare.
    try std.testing.expect(pair.client.dtls.useSpareConnectionId());
    try std.testing.expect(carriesCid(try pair.client.dtls.write("x", &out), true, "spare1"));
    try carriesData(pair);
    // Immediate: the next record carries the new one.
    try pair.server.dtls.newConnectionIds(&.{"newone"}, .immediate);
    try pair.run();
    try std.testing.expect(carriesCid(try pair.client.dtls.write("x", &out), true, "newone"));
    try expect.equal(@as(usize, 1), pair.client.dtls.spareConnectionIds());
    try carriesData(pair);
    // The client may ask again now its request was answered.
    try pair.client.dtls.requestConnectionIds(1);
}

test "a request for connection IDs is answered by fewer than it asks for, or none, and the peer may ask again" {
    // RFC 9147 section 9: the NewConnectionId is the answer, however many it holds.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "client", .server_cid = "server" });
    defer pair.deinit();
    try pair.run();
    pair.settle = true;
    for ([_][]const []const u8{ &.{"spare1"}, &.{} }) |answer| {
        try pair.client.dtls.requestConnectionIds(10);
        try pair.run();
        try expect.equal(@as(u8, 10), pair.server.dtls.connectionIdsRequested());
        try pair.server.dtls.newConnectionIds(answer, .spare);
        try expect.equal(@as(u8, 0), pair.server.dtls.connectionIdsRequested());
        try pair.run();
    }
    try pair.client.dtls.requestConnectionIds(1);
    try pair.run();
    try expect.equal(@as(u8, 1), pair.server.dtls.connectionIdsRequested());
    try expect.equal(@as(usize, 1), pair.client.dtls.spareConnectionIds());
    try carriesData(pair);
}

test "a request for connection IDs may cross IDs handed out unasked, and the peer may ask again" {
    // RFC 9147 section 9: nothing ties a NewConnectionId to a request, so the client takes the one
    // that crossed its request as the answer.
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "client", .server_cid = "server" });
    defer pair.deinit();
    try pair.run();
    pair.settle = true;
    try pair.client.dtls.requestConnectionIds(2);
    try pair.server.dtls.newConnectionIds(&.{"spare1"}, .spare);
    try pair.run();
    try expect.equal(@as(usize, 1), pair.client.dtls.spareConnectionIds());
    try expect.equal(@as(u8, 2), pair.server.dtls.connectionIdsRequested());
    try pair.client.dtls.requestConnectionIds(1);
    try pair.run();
    try expect.equal(Datagram.Phase.connected, pair.client.dtls.phase());
    try expect.equal(Datagram.Phase.connected, pair.server.dtls.phase());
    // The newest request is the one that waits, and one NewConnectionId answers.
    try expect.equal(@as(u8, 1), pair.server.dtls.connectionIdsRequested());
    try pair.server.dtls.newConnectionIds(&.{"spare2"}, .spare);
    try pair.run();
    try expect.equal(@as(u8, 0), pair.server.dtls.connectionIdsRequested());
    try expect.equal(@as(usize, 2), pair.client.dtls.spareConnectionIds());
    try carriesData(pair);
}

test "connection ID messages: only after an agreement that allows them, and a bounded run of requests" {
    {
        const pair = try Pair.init(gpa, .{ .client_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .client_cid = "c", .server_cid = "s" });
        defer pair.deinit();
        try pair.run();
        try expect.failure(error.UnexpectedMessage, pair.client.dtls.requestConnectionIds(1));
        try expect.failure(error.UnexpectedMessage, pair.server.dtls.newConnectionIds(&.{"t"}, .spare));
    }
    {
        // The server takes no connection ID: the client sends with an empty one, so it may not ask
        // for more, and the server has none to hand out.
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "c", .server_cid = "" });
        defer pair.deinit();
        try pair.run();
        try expect.failure(error.NoConnectionIds, pair.client.dtls.requestConnectionIds(1));
        try expect.failure(error.NoConnectionIds, pair.server.dtls.newConnectionIds(&.{""}, .spare));
        // A server that sends one anyway breaks the rule: unexpected_message (RFC 9147 section 9).
        pair.server.dtls.own_cid_len = 1;
        try pair.server.dtls.newConnectionIds(&.{"z"}, .spare);
        try expect.failure(error.UnexpectedMessage, pair.run());
        try expect.equal(@import("../wire/Alert.zig").Alert.unexpected_message, pair.client.dtls.fatal_due.?);
    }
    {
        // Eight requests may wait with no answer between them, and one more ends the association;
        // an answer begins the count anew. A client that takes no answer into account asks them.
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .client_cid = "c", .server_cid = "s" });
        defer pair.deinit();
        try pair.run();
        pair.settle = true;
        for (0..2) |_| {
            try pair.server.dtls.newConnectionIds(&.{}, .spare);
            try pair.run();
            for (0..8) |_| {
                pair.client.dtls.cid_request_open = false;
                try pair.client.dtls.requestConnectionIds(3);
                try pair.run();
            }
            try expect.equal(@as(u8, 3), pair.server.dtls.connectionIdsRequested());
        }
        pair.client.dtls.cid_request_open = false;
        try pair.client.dtls.requestConnectionIds(3);
        try expect.failure(error.TooManyConnectionIdsRequested, pair.run());
        try expect.equal(@import("../wire/Alert.zig").Alert.too_many_cids_requested, pair.server.dtls.fatal_due.?);
    }
}

test "a flight puts each epoch's messages in one record per datagram, and fills each datagram it leaves" {
    // RFC 9147 section 5.5: a record may carry several handshake messages; one DTLS 1.3 record
    // per epoch and datagram spends one header and tag, and a datagram is left only when no byte
    // more of the next message fits (BoGo holds a shim to thirteen bytes: a fragment header and
    // one). Plaintext and DTLS 1.2 records keep one message each, as tinydtls reads them.
    // MTUs from the least an association takes (256) up, so tails of every length come up.
    var mtu: u16 = 256;
    while (mtu <= 1200) : (mtu += if (mtu < 700) 7 else 100) {
        for ([_][]const suites.Suite{ suites.Suite.tls13_only, &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }) |offer| {
            var sent: std.ArrayList([]u8) = .empty;
            defer {
                for (sent.items) |datagram| gpa.free(datagram);
                sent.deinit(gpa);
            }
            const pair = try Pair.init(gpa, .{ .client_suites = offer, .mtu = mtu, .server_sent = &sent });
            defer pair.deinit();
            try pair.run();
            // The server's first flight is its first burst, up to the empty mark.
            const burst = for (sent.items, 0..) |datagram, i| {
                if (datagram.len == 0) break i;
            } else return error.NoFlight;
            for (sent.items[0..burst], 0..) |datagram, i| {
                var protected: usize = 0;
                var rest = datagram;
                while (Record.split(rest, 0)) |next| : (rest = next.rest) {
                    switch (next.kind) {
                        .unified => protected += 1,
                        .classic => |header| if (header.epoch != 0) {
                            protected += 1;
                        } else if (next.record[0] == 22) {
                            // A plaintext record carries one fragment (tinydtls reads no more).
                            const body = next.record[13..];
                            try expect.equal(body.len, 12 + @as(usize, std.mem.readInt(u24, body[9..12], .big)));
                        },
                    }
                }
                try std.testing.expect(protected <= 1);
                // Every datagram but the flight's last is full: no fragment header and byte more
                // fit its record (DTLS 1.3), or no record header, fragment header and byte more
                // (one message a record).
                const room: usize = if (offer[0].tls13() != null) 13 else 13 + 12;
                if (i + 1 < burst) try std.testing.expect(datagram.len + room >= mtu);
            }
            try std.testing.expect(burst >= 2 or mtu >= 1000);
        }
    }
}

test "after the handshake the ACK goes first, then the post-handshake flights in the order they were made, the tickets in one record" {
    // Each ticket is a flight of its own, in whichever slot is free; they go in creation order,
    // and in one record, as fragments of one epoch do.
    var t = try ticketsAndKeys();
    defer t.cache.deinit();
    defer t.keys.deinit();
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &t.cache, .tickets = &t.keys });
    defer pair.deinit();
    try pair.run();
    try expect.equal(@as(usize, 2), t.cache.count());
    const server = &pair.server.dtls;
    var tickets: usize = 0;
    var record: ?u64 = null;
    var last_generation: ?u32 = null;
    for (server.sent_records[0..server.sent_records_len]) |sent| {
        if (sent.epoch != 3) continue;
        tickets += 1;
        if (record) |number| try expect.equal(number, sent.sequence) else record = sent.sequence;
        if (last_generation) |before| try std.testing.expect(sent.generation > before);
        last_generation = sent.generation;
    }
    try expect.equal(@as(usize, 2), tickets);
    // The ACK of the client's Finished went first under the application keys, record 0: a peer
    // waiting on it reads it before the tickets (BoGo's runner refused tickets ahead of it).
    try expect.equal(@as(?u64, 1), record);
}

test "post-handshake messages are ACKed a quarter of the first retransmission wait later, together" {
    // RFC 9147 section 7.1 leaves the delay to the implementation; BoringSSL's is a quarter of
    // its first retransmission wait, and its test runner refuses an ACK it is not waiting for.
    var t = try ticketsAndKeys();
    defer t.cache.deinit();
    defer t.keys.deinit();
    const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .cache = &t.cache, .tickets = &t.keys });
    defer pair.deinit();
    try pair.run();
    // Both tickets arrived, and the client's only timer is their ACK's.
    try expect.equal(@as(usize, 2), t.cache.count());
    try expect.equal(@as(i96, std.time.ns_per_s / 4), pair.client.dtls.timeout().?.nanoseconds - pair.now.nanoseconds);
    var out: [2048]u8 = undefined;
    try std.testing.expect(try pair.client.dtls.send(&out, pair.now) == null);
    // Once it passes, one ACK covers both, and the server holds no flight.
    pair.settle = true;
    try pair.run();
    for (pair.server.dtls.flights) |slot| try std.testing.expect(slot == null);
    try std.testing.expect(pair.client.dtls.timeout() == null);
}

test "a repeated flight is answered once, at its last message, however its records come" {
    // A DTLS 1.2 server's final flight has no timer: it goes again when the client's final flight
    // does (RFC 6347 section 4.2.4). It went again for each repeated message, so a flight of
    // several asked for several answers (BoGo's DTLS-Retransmit-Client-Basic-TLS12 counts them).
    // The server's final flight, its second datagram, is lost.
    const pair = try Pair.init(gpa, .{ .client_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .drop_server = &.{2} });
    defer pair.deinit();
    try pair.flush();
    try std.testing.expect(pair.server.dtls.phase() == .connected and pair.client.dtls.phase() == .handshaking);
    // The client's timer sends its final flight again; its records reach the server one per
    // datagram, as a peer may send them.
    const later = pair.client.dtls.timeout().?;
    var out: [2048]u8 = undefined;
    const again = (try pair.client.dtls.send(&out, later)).?;
    var records: usize = 0;
    var answers: usize = 0;
    var rest = again;
    while (Record.split(rest, 0)) |next| : (rest = next.rest) {
        records += 1;
        var copy: [2048]u8 = undefined;
        @memcpy(copy[0..next.record.len], next.record);
        try pair.server.dtls.receive(copy[0..next.record.len], later);
        var answer: [2048]u8 = undefined;
        while (try pair.server.dtls.send(&answer, later)) |_| answers += 1;
    }
    try std.testing.expect(records >= 3);
    try expect.equal(@as(usize, 1), answers);
}

test "a hello of any size comes again with the longest cookie of a HelloVerifyRequest" {
    // Protocol names fill the hello past the 4 KiB its buffer starts at.
    var names: [16][255]u8 = undefined;
    var alpn: [names.len][]const u8 = undefined;
    for (&names, &alpn, 0..) |*name, *protocol, i| {
        name.* = @splat('a' + @as(u8, @intCast(i))); // sixteen names
        protocol.* = name;
    }
    var lonely = try Datagram.client(gpa, .{ .identity = .none, .verify = .none, .alpn = &alpn });
    defer lonely.deinit();
    const now: std.Io.Timestamp = .fromNanoseconds(0);
    var buffer: [2048]u8 = @splat(0x5a);
    while (lonely.request()) |request| try lonely.provide(request.token, .{ .entropy = buffer[0..request.service.entropy] });
    while (try lonely.send(&buffer, now)) |_| {}
    const cookie: [255]u8 = @splat(0xc0);
    var request_buf: [300]u8 = undefined;
    const message = try @import("../handshake/Hello.zig").buildHelloVerify(&request_buf, &cookie);
    // The whole message as one fragment: type and length, message_seq 0, offset 0, length.
    var fragment: [12 + request_buf.len]u8 = undefined;
    fragment[0..4].* = message[0..4].*;
    @memset(fragment[4..9], 0);
    fragment[9..12].* = message[1..4].*;
    @memcpy(fragment[12..][0 .. message.len - 4], message[4..]);
    var record: [400]u8 = undefined;
    try lonely.receive(try Record.plaintext(.handshake, 0, fragment[0 .. 12 + message.len - 4], &record), now);
    const again = (try lonely.send(&buffer, now)).?;
    // The second hello, message_seq 1, with the cookie in the cookie field of its first fragment.
    try expect.equal(@as(u8, 1), again[13]);
    try expect.equal(@as(u16, 1), std.mem.readInt(u16, again[17..19], .big));
    try std.testing.expect(std.mem.find(u8, again, &cookie) != null);
}

// ---------------------------------------------------------------- Encrypted Client Hello

const EchKeys = @import("../../testing/EchKeys.zig");
const Group = @import("../crypto/Group.zig").Group;

/// The test certificate answers for example.com, the inner name, and *.example.org: the public
/// name is one of those.
const public_name = "public.example.org";

test "ECH over DTLS 1.3 accepted however the server meets its client: a stateless cookie, a validated path, an unproven one" {
    var keys: EchKeys = undefined;
    try keys.init(1, 7, public_name);
    defer keys.deinit();
    for ([_]@FieldType(Pair.Options, "admission"){ .cookies, .validated, .unvalidated }) |admission| {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = admission, .client_ech = .{ .config_list = keys.list }, .server_ech = &.{keys.key()} });
        defer pair.deinit();
        try pair.run();
        const client = pair.client.dtls.info().?;
        const server = pair.server.dtls.info().?;
        try std.testing.expect(client.ech_accepted and server.ech_accepted and client.peer_authenticated);
        try std.testing.expectEqualStrings("example.com", server.server_name);
        try expect.equal(@as(usize, @intFromBool(admission == .cookies)), pair.cookie_answers);
        try exportersAgree(pair);
        try carriesData(pair);
    }
}

test "ECH over DTLS 1.3, accepted or GREASE, with a connection ID of any length offered" {
    var keys: EchKeys = undefined;
    try keys.init(5, 3, public_name);
    defer keys.deinit();
    const longest: [Record.max_cid]u8 = @splat(0xc1);
    for ([_]usize{ 0, 160, 176, 200, Record.max_cid }) |len| for ([_]bool{ false, true }) |accepted| {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = .validated, .client_cid = longest[0..len], .server_cid = "srv", .client_ech = if (accepted) .{ .config_list = keys.list } else .grease, .server_ech = &.{keys.key()} });
        defer pair.deinit();
        try pair.run();
        try expect.equal(accepted, pair.client.dtls.info().?.ech_accepted);
        try expect.equalSlices(u8, longest[0..len], pair.server.dtls.connectionIds().?.send);
        try carriesData(pair);
    };
}

test "ECH over DTLS 1.3 accepted across a retry request asking for a group, stateless or the association's own, and with a small MTU" {
    var keys: EchKeys = undefined;
    try keys.init(2, 9, public_name);
    defer keys.deinit();
    // A stateless check reads a first hello whole, and an ECH hello is some 400 bytes: a smaller
    // MTU needs a path validated otherwise.
    const Case = struct { admission: @FieldType(Pair.Options, "admission"), mtu: u16 };
    for ([_]Case{ .{ .admission = .cookies, .mtu = 1200 }, .{ .admission = .validated, .mtu = 1200 }, .{ .admission = .validated, .mtu = 256 } }) |case| {
        const admission = case.admission;
        const mtu = case.mtu;
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{ .x25519, .p256 }, .server_groups = &.{.p256}, .admission = admission, .mtu = mtu, .client_ech = .{ .config_list = keys.list }, .server_ech = &.{keys.key()} });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.client.dtls.info().?.ech_accepted and pair.server.dtls.info().?.ech_accepted);
        try expect.equal(Group.p256, pair.client.dtls.info().?.group);
        try carriesData(pair);
    }
}

test "ECH over DTLS 1.3 rejected: the client ends with ech_required after its flight and keeps the retry configs" {
    var stale: EchKeys = undefined;
    try stale.init(3, 1, public_name);
    defer stale.deinit();
    var current: EchKeys = undefined;
    try current.init(4, 2, public_name);
    defer current.deinit();
    for ([_]@FieldType(Pair.Options, "admission"){ .cookies, .validated }) |admission| for ([_]?[]const Group{ null, &.{.p256} }) |server_groups| {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .groups = &.{ .x25519, .p256 }, .server_groups = server_groups, .admission = admission, .client_ech = .{ .config_list = stale.list }, .server_ech = &.{current.key()} });
        defer pair.deinit();
        try expect.failure(error.EchRejected, pair.run());
        try expect.equalSlices(u8, current.list, pair.client.dtls.echRetryConfigs().?);
        // The client's flight and then its alert go out; the server takes them, and the failed
        // client takes nothing more: `flush` ends when it is handed the server's answer.
        pair.flush() catch |err| switch (err) {
            error.Closed => {},
            else => return err,
        };
        try expect.equal(@as(?@import("../wire/Alert.zig").Alert, .ech_required), pair.client.dtls.alerts().sent);
        while (pair.server.inbox.items.len != 0) {
            const packet = pair.server.inbox.orderedRemove(0);
            defer gpa.free(packet.bytes);
            // The alert ends the server's association: that is what is checked below.
            pair.server.dtls.receive(packet.bytes, pair.now) catch |err| switch (err) {
                error.PeerAlert => {},
                else => return err,
            };
        }
        try expect.equal(@as(?@import("../wire/Alert.zig").Alert, .ech_required), pair.server.dtls.alerts().received);
    };
}

test "ECH GREASE over DTLS 1.3 changes nothing, and a server with keys serves a client without ECH" {
    var keys: EchKeys = undefined;
    try keys.init(5, 3, public_name);
    defer keys.deinit();
    for ([_]@import("../handshake/Ech.zig").Mode{ .grease, .off }) |mode| for ([_]@FieldType(Pair.Options, "admission"){ .cookies, .validated }) |admission| {
        const pair = try Pair.init(gpa, .{ .client_suites = suites.Suite.tls13_only, .server_suites = suites.Suite.tls13_only, .admission = admission, .client_ech = mode, .server_ech = &.{keys.key()} });
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(!pair.client.dtls.info().?.ech_accepted and !pair.server.dtls.info().?.ech_accepted);
        try carriesData(pair);
    };
}
