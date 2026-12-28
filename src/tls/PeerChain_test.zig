//! `peerChain`: the certificates a peer presented and the path its verification accepted, both roles
//! and versions, over a stream, datagrams and QUIC.
const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const types = @import("../certificates.zig").types;
const DatagramPair = @import("../testing/DatagramPair.zig");
const Duo = @import("../testing/Duo.zig");
const PeerChain = @import("handshake/PeerChain.zig");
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

fn expectChain(presented: []const []const u8, verified: []const []const u8, got: ?PeerChain.View) !void {
    const view = got orelse return error.NoChain;
    try expect.equal(presented.len, view.presented.len);
    for (presented, view.presented) |want, der| try expect.equalSlices(u8, want, der);
    try expect.equal(verified.len, view.verified.len);
    for (verified, view.verified) |want, der| try expect.equalSlices(u8, want, der);
}

test "peerChain: each end has what the other presented and the path that was verified, both versions" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        const duo = try Duo.init(gpa, .{ .client_max = version, .client_auth = .required, .client_cert = true, .keep_peer_chain = true });
        defer duo.deinit();
        try std.testing.expect(duo.client.peerChain() == null and duo.server.peerChain() == null);
        try duo.handshake();
        try expectChain(&.{ pki.p256, pki.ca }, &.{ pki.p256, pki.ca }, duo.client.peerChain());
        try expectChain(&.{ pki.client, pki.ca }, &.{ pki.client, pki.ca }, duo.server.peerChain());
        // The leaf alone is another option's.
        try std.testing.expect(duo.client.peerLeaf() == null);
    }
}

test "peerChain: no path where none was checked, and nothing for a raw key or unless asked for" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        const unchecked = try connect(.{ .client_max = version, .client_verify_none = true, .keep_peer_chain = true });
        defer unchecked.deinit();
        try expectChain(&.{ pki.p256, pki.ca }, &.{}, unchecked.client.peerChain());
        try std.testing.expect(unchecked.server.peerChain() == null);
        const pins = [_][32]u8{Duo.pinOf(pki.p256)};
        const pinned = try connect(.{ .client_max = version, .client_leaf_pins = &pins, .keep_peer_chain = true });
        defer pinned.deinit();
        try expectChain(&.{ pki.p256, pki.ca }, &.{}, pinned.client.peerChain());
        const raw = try connect(.{ .client_max = version, .server_raw = .only, .client_raw_pins = &pins, .keep_peer_chain = true });
        defer raw.deinit();
        try std.testing.expect(raw.client.peerChain() == null);
        const off = try connect(.{ .client_max = version });
        defer off.deinit();
        try std.testing.expect(off.client.peerChain() == null);
    }
}

test "peerChain: a resumed session has none" {
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    var keys = try TicketKeys.init(gpa, .{});
    defer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(0x11)), types.RealSeconds.fromRaw(pki.time).toTimestamp());
    var options: Duo.Options = .{ .cache = &cache, .tickets = &keys, .keep_peer_chain = true };
    const first = try connect(options);
    try std.testing.expect(first.client.peerChain() != null);
    first.deinit();
    options.seed = 2;
    const second = try connect(options);
    defer second.deinit();
    try std.testing.expect(second.client.info().?.resumed);
    try std.testing.expect(second.client.peerChain() == null);
}

test "peerChain: a post-handshake answer that proves a certificate sets it" {
    const duo = try connect(.{ .client_cert = true, .client_post_auth = true, .server_post_auth = true, .keep_peer_chain = true });
    defer duo.deinit();
    try std.testing.expect(duo.server.peerChain() == null);
    for (0..2) |_| {
        _ = try duo.server.requestCertificate();
        try duo.pump();
        try expectChain(&.{ pki.client, pki.ca }, &.{ pki.client, pki.ca }, duo.server.peerChain());
    }
}

test "peerChain: over datagrams and QUIC, where the client leaves out its root" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        const pair = try DatagramPair.init(gpa, .{ .client_max = version, .mutual = true, .keep_peer_chain = true });
        defer pair.deinit();
        try pair.run();
        try expectChain(&.{pki.client}, &.{ pki.client, pki.ca }, pair.server.dtls.peerChain());
        try expectChain(&.{ pki.p256, pki.ca }, &.{ pki.p256, pki.ca }, pair.client.dtls.peerChain());
    }
    const loop = try QuicLoop(.aes_128_gcm_sha256).init(gpa, .{ .mutual = true, .keep_peer_chain = true });
    defer loop.deinit();
    try loop.run();
    try expectChain(&.{pki.client}, &.{ pki.client, pki.ca }, loop.server.hs.peerChain());
    try expectChain(&.{ pki.p256, pki.ca }, &.{ pki.p256, pki.ca }, loop.client.hs.peerChain());
}

test "peerChain: releases what it held, whichever allocation fails" {
    var no_resize = shakedown.alloc.NoResize.init(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), keptHandshake, .{});
}

fn keptHandshake(allocator: std.mem.Allocator) !void {
    const duo = try Duo.init(gpa, .{ .client_gpa = allocator, .server_gpa = allocator, .client_cert = true, .client_auth = .required, .client_post_auth = true, .server_post_auth = true, .keep_peer_chain = true });
    defer duo.deinit();
    try duo.handshake();
    _ = try duo.server.requestCertificate();
    try duo.pump();
}
