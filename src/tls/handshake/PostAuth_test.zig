//! The post-handshake exchange alone; the connection-level tests are in `PostAuth_test.zig` of
//! `src/tls` and the failure catalogue.
const std = @import("std");
const expect = @import("shakedown").expect;
const PostAuth = @import("PostAuth.zig");
const Transcripts = @import("Transcripts.zig");

fn base() Transcripts {
    var transcripts: Transcripts = .{};
    transcripts.commit("\x01\x00\x00\x02hi") catch unreachable;
    transcripts.select(.aes_128_gcm_sha256);
    return transcripts;
}

test "C10 post-handshake requests carry their own context, one outstanding at a time" {
    const gpa = std.testing.allocator;
    const transcripts = base();
    const post = try PostAuth.init(gpa, .server, .aes_128_gcm_sha256, &transcripts, false, false, &.{}, &.{});
    defer post.deinit();
    var buf: [256]u8 = undefined;
    const first = try post.request(&buf);
    try expect.equal(@as(u64, 1), first.number);
    // The context is the request's number: unique on the connection.
    try expect.equalSlices(u8, &.{ 13, 0, 0 }, first.message[0..3]);
    try expect.equalSlices(u8, &.{ 8, 0, 0, 0, 0, 0, 0, 0, 1 }, first.message[4..13]);
    post.publish();
    try expect.failure(error.RequestOutstanding, post.request(&buf));
    try expect.equal(PostAuth.Outcome{ .generation = 0, .authenticated = false }, post.result());
}

test "C10 post-handshake auth is a stream's: QUIC and datagrams refuse the options" {
    const Hello = @import("Hello.zig");
    const Server = @import("Server.zig");
    try Hello.validate(.{ .post_handshake_auth = true });
    try expect.failure(error.InvalidOptions, Hello.validate(.{ .post_handshake_auth = true, .transport = .quic, .alpn = &.{"h3"} }));
    try expect.failure(error.InvalidOptions, Hello.validate(.{ .post_handshake_auth = true, .transport = .datagram }));
    const gpa = std.testing.allocator;
    const pki = @import("../../testing/Peer.zig").pki;
    const certificates = @import("../../certificates.zig");
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const identity = try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    for ([_]@FieldType(Server.Options, "transport"){ .quic, .datagram }) |transport| {
        try expect.failure(error.InvalidOptions, Server.init(gpa, .{ .credentials = &credentials, .transport = transport, .alpn = &.{"h3"}, .post_handshake_auth = true }));
    }
    const server = try Server.init(gpa, .{ .credentials = &credentials, .post_handshake_auth = true });
    server.deinit();
}

test "C10 post-handshake requests stop at the most a connection counts: no context repeats" {
    const gpa = std.testing.allocator;
    const transcripts = base();
    // The last request a connection counts carries the largest number as its context.
    const last_post = try PostAuth.init(gpa, .server, .aes_128_gcm_sha256, &transcripts, false, false, &.{}, &.{});
    defer last_post.deinit();
    last_post.requests = PostAuth.max_generation - 1;
    var buf: [256]u8 = undefined;
    const last = try last_post.request(&buf);
    try expect.equal(PostAuth.max_generation, last.number);
    var context: [8]u8 = undefined;
    std.mem.writeInt(u64, &context, PostAuth.max_generation, .big);
    try expect.equalSlices(u8, &context, last.message[5..13]);
    // Past it the server builds nothing: the count stays and no exchange starts.
    const full = try PostAuth.init(gpa, .server, .aes_128_gcm_sha256, &transcripts, false, false, &.{}, &.{});
    defer full.deinit();
    full.requests = PostAuth.max_generation;
    try expect.failure(error.RequestLimit, full.request(&buf));
    try expect.equal(PostAuth.max_generation, full.requests);
    try std.testing.expect(full.exchange == null);
    // A client that has answered as many refuses the next request: its generation never wraps.
    const client = try PostAuth.init(gpa, .client, .aes_128_gcm_sha256, &transcripts, false, false, &.{}, &.{});
    defer client.deinit();
    client.outcome.store(@fromBackingInt(@intCast(@as(usize, @intCast(PostAuth.max_generation)) << 1)), .release);
    try expect.failure(error.HandshakeLimit, client.onRequest(last.message, &.{}));
    try expect.equal(PostAuth.Outcome{ .generation = PostAuth.max_generation, .authenticated = false }, client.result());
    try std.testing.expect(client.exchange == null);
}

test "C10 a post-handshake answer holds the longest context beside the largest signature" {
    const Hello = @import("Hello.zig");
    const Messages = @import("Messages.zig");
    const Terms = @import("Terms.zig");
    const certificates = @import("../../certificates.zig");
    const pki = @import("../../testing/Peer.zig").pki;
    const gpa = std.testing.allocator;
    const key = try certificates.PrivateKey.parse(gpa, pki.mldsa87_pem, .{});
    defer key.deinit();
    const auth = try certificates.ClientAuth.init(gpa, &.{ pki.mldsa87, pki.mldsa_ca }, key, .{});
    defer auth.deinit();
    const credentials = [_]Terms.ClientCredential{.{ .auth = auth }};
    const transcripts = base();
    const post = try PostAuth.init(gpa, .client, .aes_128_gcm_sha256, &transcripts, false, false, &.{}, &.{});
    defer post.deinit();
    // A context is a vector<0..255>, the server's to choose.
    const context: [255]u8 = @splat(0xc7);
    var buf: [512]u8 = undefined;
    const request = try Messages.buildCertificateRequest(&buf, &context, &.{@backingInt(Hello.SignatureScheme.mldsa87)}, &.{}, &.{});
    try post.onRequest(request, &credentials);
    const noise: [512]u8 = @splat(7);
    try post.provideEntropy(noise[0..post.need.entropy.len], &credentials);
    try std.testing.expect(post.answerReady());
    try expect.equalSlices(u8, &context, post.response().flight[5..][0..context.len]);
}
