//! `peerLeaf`, of `Connection` and of `quic.Handshake`: the peer's leaf certificate as the
//! handshake, or a server's post-handshake answer, proved it, both roles and both versions, a cloak
//! client against a cloak server. What RFC 8705 binds a token to.
const std = @import("std");
const expect = @import("shakedown").expect;
const types = @import("../certificates.zig").types;
const Duo = @import("../testing/Duo.zig");
const QuicHandshake = @import("quic/Handshake.zig");
const QuicLoop = @import("../testing/QuicLoop.zig").QuicLoop;
const SessionCache = @import("resumption/SessionCache.zig");
const TicketKeys = @import("resumption/TicketKeys.zig");
const Version = @import("crypto/Suite.zig").Version;
const pki = Duo.pki;

const gpa = std.testing.allocator;

fn connect(options: Duo.Options) !*Duo {
    const duo = try Duo.init(gpa, options);
    errdefer duo.deinit();
    try duo.handshake();
    return duo;
}

test "peerLeaf: a client certificate proved in a TLS 1.3 or 1.2 handshake is the server's peer leaf, the server's the client's" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        for ([_]bool{ false, true }) |ed25519| {
            const duo = try connect(.{ .client_max = version, .client_suites = if (version == .tls12) &.{.ecdhe_ecdsa_aes_128_gcm_sha256} else @import("crypto/Suite.zig").Suite.default, .client_auth = .required, .client_cert = true, .client_ed25519 = ed25519, .keep_peer_leaf = true });
            defer duo.deinit();
            try expect.equal(version, duo.server.info().?.version);
            try expect.equalSlices(u8, if (ed25519) pki.client_ed25519 else pki.client, duo.server.peerLeaf().?);
            try expect.equalSlices(u8, pki.p256, duo.client.peerLeaf().?);
        }
    }
}

test "peerLeaf: none for a client that presents no certificate, nor before the handshake completes" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        for ([_]@import("handshake/State.zig").Auth{ .none, .optional }) |auth| {
            const duo = try Duo.init(gpa, .{ .client_max = version, .client_suites = if (version == .tls12) &.{.ecdhe_ecdsa_aes_128_gcm_sha256} else @import("crypto/Suite.zig").Suite.default, .client_auth = auth, .keep_peer_leaf = true });
            defer duo.deinit();
            try std.testing.expect(duo.server.peerLeaf() == null);
            try std.testing.expect(duo.client.peerLeaf() == null);
            try duo.handshake();
            try std.testing.expect(duo.server.peerLeaf() == null);
            try expect.equalSlices(u8, pki.p256, duo.client.peerLeaf().?);
        }
    }
}

test "peerLeaf: a resumed session has none, its ticket carrying no certificate" {
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    var keys = try TicketKeys.init(gpa, .{});
    defer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(0x11)), types.RealSeconds.fromRaw(pki.time).toTimestamp());
    var options: Duo.Options = .{ .seed = 1, .cache = &cache, .tickets = &keys, .client_auth = .required, .client_cert = true, .keep_peer_leaf = true };
    const first = try connect(options);
    try expect.equalSlices(u8, pki.client, first.server.peerLeaf().?);
    first.deinit();
    options.seed = 2;
    const second = try connect(options);
    defer second.deinit();
    try std.testing.expect(second.server.info().?.resumed);
    try std.testing.expect(second.server.info().?.peer_authenticated);
    try std.testing.expect(second.server.peerLeaf() == null);
    try std.testing.expect(second.client.peerLeaf() == null);
}

test "peerLeaf: none is kept unless asked for" {
    const duo = try connect(.{ .client_auth = .required, .client_cert = true });
    defer duo.deinit();
    try std.testing.expect(duo.server.info().?.peer_authenticated);
    try std.testing.expect(duo.server.peerLeaf() == null);
    try std.testing.expect(duo.client.peerLeaf() == null);
}

test "peerLeaf: a post-handshake answer that proves a certificate sets it; an empty one keeps none" {
    {
        const duo = try connect(.{ .client_cert = true, .client_post_auth = true, .server_post_auth = true, .keep_peer_leaf = true });
        defer duo.deinit();
        try std.testing.expect(duo.server.peerLeaf() == null);
        _ = try duo.server.requestCertificate();
        try duo.pump();
        try expect.equal(@as(u64, 1), duo.server.postAuthentication().?.generation);
        try expect.equalSlices(u8, pki.client, duo.server.peerLeaf().?);
        // A second answer replaces it with its own.
        _ = try duo.server.requestCertificate();
        try duo.pump();
        try expect.equalSlices(u8, pki.client, duo.server.peerLeaf().?);
        // The client's view of the server is the handshake's.
        try expect.equalSlices(u8, pki.p256, duo.client.peerLeaf().?);
        // A failure leaves the leaf the last answer proved, and grants nothing more.
        try Duo.failHalf(&duo.server, .read);
        try expect.equalSlices(u8, pki.client, duo.server.peerLeaf().?);
        try expect.equal(null, duo.server.postAuthentication());
    }
    {
        const duo = try connect(.{ .client_post_auth = true, .server_post_auth = true, .keep_peer_leaf = true });
        defer duo.deinit();
        _ = try duo.server.requestCertificate();
        try duo.pump();
        try expect.equal(@as(u64, 1), duo.server.postAuthentication().?.generation);
        try std.testing.expect(duo.server.peerLeaf() == null);
    }
}

test "peerLeaf: over QUIC each end has the other's leaf when asked to keep it, with the chain or without" {
    for ([_]struct { leaf: bool, chain: bool }{
        .{ .leaf = true, .chain = false },
        .{ .leaf = true, .chain = true },
        .{ .leaf = false, .chain = true },
        .{ .leaf = false, .chain = false },
    }) |keep| {
        const loop = try QuicLoop(.aes_128_gcm_sha256).init(gpa, .{ .mutual = true, .keep_peer_leaf = keep.leaf, .keep_peer_chain = keep.chain });
        defer loop.deinit();
        try std.testing.expect(loop.client.hs.peerLeaf() == null and loop.server.hs.peerLeaf() == null);
        try loop.run();
        for ([_]*const QuicHandshake{ &loop.client.hs, &loop.server.hs }, [_][]const u8{ pki.p256, pki.client }) |hs, leaf| {
            if (keep.leaf) try expect.equalSlices(u8, leaf, hs.peerLeaf().?) else try std.testing.expect(hs.peerLeaf() == null);
            try expect.equal(keep.chain, hs.peerChain() != null);
        }
    }
}

test "peerLeaf: over QUIC none for a client not asked for a certificate, nor in a resumed session" {
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    var keys = try TicketKeys.init(gpa, .{});
    defer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(0x11)), types.RealSeconds.fromRaw(pki.time).toTimestamp());
    for ([_]bool{ false, true }, 1..) |resumed, seed| {
        const loop = try QuicLoop(.aes_128_gcm_sha256).init(gpa, .{ .seed = seed, .cache = &cache, .tickets = &keys, .keep_peer_leaf = true });
        defer loop.deinit();
        try loop.run();
        try expect.equal(resumed, loop.client.hs.info().?.resumed);
        try std.testing.expect(loop.server.hs.peerLeaf() == null);
        try expect.equal(!resumed, loop.client.hs.peerLeaf() != null);
    }
}
