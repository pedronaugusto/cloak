//! What an end lends of its peer once the handshake completed (the texts of `info`, `peerChain`,
//! `peerLeaf`) is held and answered until `deinit`, whatever ends the connection meanwhile, while its
//! exporter refuses: both roles, over QUIC, datagrams and a stream.
const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const Connection = @import("Connection.zig");
const Datagram = @import("dtls/Datagram.zig");
const DatagramPair = @import("../testing/DatagramPair.zig");
const Duo = @import("../testing/Duo.zig");
const Handshake = @import("quic/Handshake.zig");
const Info = @import("handshake/Client.zig").Info;
const PeerChain = @import("handshake/PeerChain.zig");
const Psk = @import("handshake/Psk.zig");
const QuicLoop = @import("../testing/QuicLoop.zig").QuicLoop;
const Record = @import("dtls/Record.zig");
const Suite = @import("crypto/Suite.zig").Suite;
const Version = @import("crypto/Suite.zig").Version;
const pki = Duo.pki;

const gpa = std.testing.allocator;
const Loop = QuicLoop(.aes_128_gcm_sha256);

const provisioned_key: [32]u8 = @splat(0x42);
const provisioned: Psk.External = .{ .identity = "device-7", .secret = &provisioned_key };

fn find(_: *Psk.Lookup, query: Psk.Query) ?Psk.External {
    return if (query.version == .tls13 and std.mem.eql(u8, query.identity, provisioned.identity)) provisioned else null;
}

/// How the ends prove themselves: by certificates both ways, or by one provisioned key.
const Proof = enum { certificates, provisioned };

/// The client's suites: a provisioned key goes with those of its hash.
fn suitesFor(proof: Proof) []const Suite {
    return switch (proof) {
        .certificates => Suite.default,
        .provisioned => &.{.aes_128_gcm_sha256},
    };
}

/// What `info` lent reads as the handshake left it.
fn expectTexts(info: Info, proof: Proof, alpn: []const u8, parameters: []const u8) !void {
    try std.testing.expect(info.peer_authenticated);
    try expect.equalSlices(u8, "example.com", info.server_name);
    try expect.equalSlices(u8, alpn, info.alpn);
    try expect.equalSlices(u8, parameters, info.peer_parameters);
    switch (proof) {
        .certificates => try std.testing.expect(info.external_psk == null),
        .provisioned => try expect.equalSlices(u8, "device-7", info.external_psk.?),
    }
}

/// `chain` is what a peer with `leaf` presented, verified to the test root; none under a provisioned
/// key.
fn expectChain(chain: ?PeerChain.View, proof: Proof, leaf: []const u8) !void {
    if (proof == .provisioned) return std.testing.expect(chain == null);
    try expect.equalSlices(u8, leaf, chain.?.presented[0]);
    try expect.equal(@as(usize, 2), chain.?.verified.len);
    try expect.equalSlices(u8, leaf, chain.?.verified[0]);
    try expect.equalSlices(u8, pki.ca, chain.?.verified[1]);
}

fn expectLeaf(leaf: ?[]const u8, proof: Proof, want: []const u8) !void {
    switch (proof) {
        .certificates => try expect.equalSlices(u8, want, leaf.?),
        .provisioned => try std.testing.expect(leaf == null),
    }
}

test "over QUIC, info and the peer's certificates answer the same after a failure that follows the handshake, both roles" {
    for (std.enums.values(Proof)) |proof| {
        var lookup: Psk.Lookup = .{ .find = find };
        const pair = try Loop.init(gpa, .{
            .mutual = proof == .certificates,
            .client_psks = if (proof == .provisioned) &.{provisioned} else &.{},
            .server_psk = if (proof == .provisioned) &lookup else null,
            .keep_peer_leaf = true,
            .keep_peer_chain = true,
        });
        defer pair.deinit();
        try pair.run();
        // After the handshake a client takes session tickets alone, and a server no message.
        for ([_]struct { hs: *Handshake, message: []const u8, parameters: []const u8, leaf: []const u8 }{
            .{ .hs = &pair.client.hs, .message = "\x02\x00\x00\x00", .parameters = "server-params", .leaf = pki.p256 },
            .{ .hs = &pair.server.hs, .message = "\x18\x00\x00\x01\x00", .parameters = "client-params", .leaf = pki.client },
        }) |end| {
            const info = end.hs.info().?;
            const chain = end.hs.peerChain();
            const leaf = end.hs.peerLeaf();
            try expectTexts(info, proof, "h3", end.parameters);
            try expectChain(chain, proof, end.leaf);
            try expectLeaf(leaf, proof, end.leaf);
            try expect.failure(error.UnexpectedMessage, end.hs.receive(.application, end.message));
            try std.testing.expect(end.hs.failure() == .unexpected_message);
            // What was lent before, and what is answered now.
            try expectTexts(info, proof, "h3", end.parameters);
            try expectChain(chain, proof, end.leaf);
            try expectLeaf(leaf, proof, end.leaf);
            try std.testing.expectEqualDeep(info, end.hs.info().?);
            try std.testing.expectEqualDeep(chain, end.hs.peerChain());
            try std.testing.expectEqualDeep(leaf, end.hs.peerLeaf());
            // The secrets are gone at once.
            var out: [16]u8 = undefined;
            try expect.failure(error.WrongPhase, end.hs.exportKeyingMaterial(&out, "EXPERIMENTAL quic", ""));
        }
    }
}

test "over QUIC, everything lent is released with the handshake, whichever allocation fails" {
    for (std.enums.values(Proof)) |proof| {
        var no_resize = shakedown.alloc.NoResize.init(gpa);
        try std.testing.checkAllAllocationFailures(no_resize.allocator(), quicHandshake, .{proof});
    }
}

fn quicHandshake(allocator: std.mem.Allocator, proof: Proof) !void {
    var lookup: Psk.Lookup = .{ .find = find };
    const pair = try Loop.init(gpa, .{
        .handshake_gpa = allocator,
        .client_groups = &.{.x25519},
        .mutual = proof == .certificates,
        .client_psks = if (proof == .provisioned) &.{provisioned} else &.{},
        .server_psk = if (proof == .provisioned) &lookup else null,
        .keep_peer_leaf = true,
        .keep_peer_chain = true,
    });
    defer pair.deinit();
    try pair.run();
}

test "over datagrams, info and the peer's chain answer the same after a failure that follows the handshake, both roles and versions" {
    for ([_]struct { version: Version, proof: Proof }{
        .{ .version = .tls13, .proof = .certificates },
        .{ .version = .tls13, .proof = .provisioned },
        .{ .version = .tls12, .proof = .certificates },
    }) |case| {
        var lookup: Psk.Lookup = .{ .find = find };
        const pair = try DatagramPair.init(gpa, .{
            .client_max = case.version,
            .mutual = case.proof == .certificates,
            .client_suites = suitesFor(case.proof),
            .client_psks = if (case.proof == .provisioned) &.{provisioned} else &.{},
            .server_psk = if (case.proof == .provisioned) &lookup else null,
            .keep_peer_chain = true,
        });
        defer pair.deinit();
        try pair.run();
        // Each end's fatal alert, sealed while both have their keys.
        var to_server: [64]u8 = undefined;
        var to_client: [64]u8 = undefined;
        const alerts = [_][]u8{ try fatalAlert(pair, &pair.server, &to_client), try fatalAlert(pair, &pair.client, &to_server) };
        for ([_]*DatagramPair.Side{ &pair.client, &pair.server }, alerts, [_][]const u8{ pki.p256, pki.client }) |end, alert, leaf| {
            const info = end.dtls.info().?;
            const chain = end.dtls.peerChain();
            try expect.equal(case.version, info.version);
            try expect.failure(error.PeerAlert, end.dtls.receive(alert, pair.now));
            try expectTexts(info, case.proof, "", "");
            try expectChain(chain, case.proof, leaf);
            try expect.equal(@as(?Datagram.Error, error.PeerAlert), end.dtls.failure());
            try std.testing.expectEqualDeep(info, end.dtls.info().?);
            try std.testing.expectEqualDeep(chain, end.dtls.peerChain());
            var out: [16]u8 = undefined;
            try expect.failure(error.WrongPhase, end.dtls.exportKeyingMaterial(&out, "EXPORTER-test", ""));
        }
    }
}

/// A fatal handshake_failure under `from`'s application keys.
fn fatalAlert(pair: *DatagramPair, from: *DatagramPair.Side, out: []u8) ![]u8 {
    const tls13 = pair.client.dtls.info().?.version == .tls13;
    const number: u64 = if (tls13) 3 else 1;
    const keys: *Record.Epoch = for (&from.dtls.writers) |*slot| {
        if (slot.*) |*keys| if (keys.number == number) break keys;
    } else return error.NoKeys;
    return if (tls13) keys.seal13(.alert, &.{ 2, 40 }, "", out) else keys.seal12(.alert, &.{ 2, 40 }, "", out);
}

test "over a stream, info and the peer's certificates answer the same after a failure of either half, both roles and versions" {
    for ([_]struct { version: Version, proof: Proof }{
        .{ .version = .tls13, .proof = .certificates },
        .{ .version = .tls13, .proof = .provisioned },
        .{ .version = .tls12, .proof = .certificates },
    }) |case| for (std.enums.values(Duo.Half)) |half| {
        const mutual = case.proof == .certificates;
        var lookup: Psk.Lookup = .{ .find = find };
        const duo = try Duo.init(gpa, .{
            .client_max = case.version,
            .client_alpn = &.{"h2"},
            .server_alpn = &.{"h2"},
            .client_auth = if (mutual) .required else .none,
            .client_cert = mutual,
            .client_suites = suitesFor(case.proof),
            .client_psks = if (mutual) &.{} else &.{provisioned},
            .server_psk = if (mutual) null else &lookup,
            .keep_peer_leaf = true,
            .keep_peer_chain = true,
        });
        defer duo.deinit();
        try duo.handshake();
        for ([_]*Connection{ &duo.client, &duo.server }, [_][]const u8{ pki.p256, pki.client }) |end, leaf| {
            const info = end.info().?;
            const chain = end.peerChain();
            const lent_leaf = end.peerLeaf();
            try expect.equal(case.version, info.version);
            try Duo.failHalf(end, half);
            try expect.equal(Connection.Phase.failed, end.phase());
            try expectTexts(info, case.proof, "h2", "");
            try expectChain(chain, case.proof, leaf);
            try expectLeaf(lent_leaf, case.proof, leaf);
            try std.testing.expectEqualDeep(info, end.info().?);
            try std.testing.expectEqualDeep(chain, end.peerChain());
            try std.testing.expectEqualDeep(lent_leaf, end.peerLeaf());
            var out: [16]u8 = undefined;
            try expect.failure(error.WrongPhase, end.exportKeyingMaterial(&out, "EXPORTER-test", ""));
        }
    };
}
