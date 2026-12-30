const std = @import("std");
const expect = @import("shakedown").expect;
const aegis = @import("aegis");
const certificates = @import("../certificates.zig");
const Session = @import("Session.zig");
const Connection = @import("Connection.zig");
const Alert = @import("wire/Alert.zig").Alert;
const peer_module = @import("../testing/Peer.zig");
const Loopback = @import("../testing/Loopback.zig").Loopback;

const pki = peer_module.pki;

fn options(snapshot: certificates.Trust.Snapshot) Session.Options {
    return .{ .identity = .{ .dns = "example.com" }, .trust = .{ .snapshot = snapshot }, .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) }, .alpn = &.{ "h2", "http/1.1" } };
}

test "session streams plaintext both ways over std.Io and closes cleanly" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{ .alpn = "h2", .tickets = 2 });
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, options(snapshot));
    defer session.deinit();
    // A kept session is read from a later task's Io.
    session.rebind(std.testing.io);
    try expect.equalSlices(u8, "h2", session.info().?.alpn);
    try std.testing.expect(session.info().?.peer_authenticated);
    try session.writer().writeAll("GET / HTTP/1.1\r\n\r\n");
    try session.writer().flush();
    try expect.equalSlices(u8, "GET / HTTP/1.1\r\n\r\n", peer.received.items);
    try peer.send("HTTP/1.1 200 OK\r\n\r\n");
    var line: [32]u8 = undefined;
    const n = try session.reader().readSliceShort(line[0..19]);
    try expect.equalSlices(u8, "HTTP/1.1 200 OK\r\n\r\n", line[0..n]);
    try peer.closeNotify();
    try expect.equal(@as(usize, 0), try session.reader().readSliceShort(&line));
    try session.finish();
    try std.testing.expect(peer.close_notify);
}

test "session seals the slices of one write together, and a repeated byte in whole buffers" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    // Without a write buffer, with one shorter than what a write gathers in, and with a longer one.
    var write_buffer: [2048]u8 = undefined;
    for ([_]usize{ 0, 256, 2048 }) |buffered| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [64]u8 = undefined;
        try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, write_buffer[0..buffered], options(snapshot));
        defer session.deinit();
        const before = session.conn.tx.?.records();
        try session.writer().splatByteAll('x', 4096);
        var slices: [100][]const u8 = @splat("0123456789abcdefghijklmnopqrstuvwxyz");
        try session.writer().writeVecAll(&slices);
        // A slice longer than any buffer here, after a short one, and a pattern repeated.
        const long: [5000]u8 = @splat('y');
        var mixed = [_][]const u8{ "head", &long, "ab" };
        try session.writer().writeSplatAll(&mixed, 1000);
        try session.writer().flush();
        try std.testing.expect(session.conn.tx.?.records() - before <= 24);
        const got = peer.received.items;
        try expect.equal(@as(usize, 4096 + 3600 + 4 + 5000 + 2000), got.len);
        for (got[0..4096]) |byte| try expect.equal(@as(u8, 'x'), byte);
        for (0..100) |i| try expect.equalSlices(u8, slices[0], got[4096 + i * 36 ..][0..36]);
        try expect.equalSlices(u8, "head", got[7696..7700]);
        try expect.equalSlices(u8, &long, got[7700..12700]);
        for (0..1000) |i| try expect.equalSlices(u8, "ab", got[12700 + i * 2 ..][0..2]);
    }
}

test "session reads the records already in the transport's buffer into one buffer of its own" {
    const shakedown = @import("shakedown");
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{ .tickets = 0 });
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [16 * 1024]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var count = shakedown.alloc.Counting.init(gpa);
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try session.open(count.allocator(), std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, options(snapshot));
    defer session.deinit();
    // 64 records, which one read of the transport brings.
    const sent: [100]u8 = @splat('r');
    for (0..64) |_| try peer.send(&sent);
    const allocations = count.allocations;
    var got: [100]u8 = undefined;
    for (0..64) |_| {
        try session.reader().readSliceAll(&got);
        try expect.equalSlices(u8, &sent, &got);
    }
    try expect.equal(@as(usize, 0), transport.reader.bufferedLen());
    try expect.equal(allocations + 1, count.allocations);
    // Before a read that waits, the buffer goes back.
    const frees = count.frees;
    try peer.send(&sent);
    try session.reader().readSliceAll(&got);
    try expect.equal(frees + 1, count.frees);
    try expect.equal(allocations + 2, count.allocations);
}

test "session seals small writes in whole buffers" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [4096]u8 = undefined;
    try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, options(snapshot));
    defer session.deinit();
    const before = session.conn.tx.?.records();
    var piece: [100]u8 = undefined;
    for (0..1000) |i| {
        @memset(&piece, @truncate(i));
        try session.writer().writeAll(&piece);
    }
    try session.writer().flush();
    // 100,000 bytes: 24 buffers of 4096 and what is left.
    try expect.equal(@as(u64, 25), session.conn.tx.?.records() - before);
    try expect.equal(@as(usize, 1000 * piece.len), peer.received.items.len);
    for (peer.received.items, 0..) |byte, i| try expect.equal(@as(u8, @truncate(i / piece.len)), byte);
}

test "session allocates its output once for a write of many records" {
    const shakedown = @import("shakedown");
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var count = shakedown.alloc.Counting.init(gpa);
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try session.open(count.allocator(), std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, options(snapshot));
    defer session.deinit();
    const body = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(body);
    for (body, 0..) |*byte, i| byte.* = @truncate(i / 7);
    // Each flush gives the buffer back, so each write starts with none.
    try session.writer().flush();
    for (0..2) |_| {
        const allocations = count.allocations;
        const live = count.live_bytes;
        count.resetPeak();
        peer.received.clearRetainingCapacity();
        try session.writer().writeAll(body);
        try session.writer().flush();
        try expect.equal(allocations + 1, count.allocations);
        // Seven records' worth, and no more of the output's bound than that.
        try std.testing.expect(count.peak_bytes - live <= body.len + 7 * 32);
        try expect.equalSlices(u8, body, peer.received.items);
    }
}

test "session takes a fully qualified name's trailing dot as the same host" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    var settings = options(snapshot);
    settings.identity = .{ .dns = "example.com." };
    try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings);
    defer session.deinit();
    try std.testing.expect(session.info().?.peer_authenticated);
}

test "session treats a bare transport end as truncation unless allowed" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    inline for (.{ Session.Eof.strict, Session.Eof.allow }) |eof| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var settings = options(snapshot);
        settings.eof = eof;
        var read_buffer: [64]u8 = undefined;
        try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, settings);
        defer session.deinit();
        var line: [8]u8 = undefined;
        if (eof == .strict) {
            try expect.failure(error.ReadFailed, session.reader().readSliceShort(&line));
            try expect.equal(error.Truncated, session.failure().?);
            // What the handshake proved of the peer is still told; its secrets are gone.
            try std.testing.expect(session.info().?.peer_authenticated);
            var material: [32]u8 = undefined;
            try expect.failure(error.WrongPhase, session.exportKeyingMaterial(&material, "EXPORTER-test", ""));
        } else {
            try expect.equal(@as(usize, 0), try session.reader().readSliceShort(&line));
            // The end came without close_notify, and the caller can tell.
            try std.testing.expect(!session.closeNotified());
        }
    }
}

const Server = @import("handshake/Server.zig");
const client_module = @import("../testing/ClientPeer.zig");

fn signWithFixtures(_: *Session.Signer, _: std.Io, request: Session.SignRequest, out: []u8) Session.SignError!usize {
    if (request.scheme != .ecdsa_p256_sha256 or request.prehashed) return error.SigningFailed;
    const content = request.content;
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const secret = Ecdsa.SecretKey.fromBytes(pki.p256_secret[0..32].*) catch return error.SigningFailed;
    const kp = Ecdsa.KeyPair.fromSecretKey(secret) catch return error.SigningFailed;
    var der: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
    const sig = (kp.sign(content, null) catch return error.SigningFailed).toDer(&der);
    @memcpy(out[0..sig.len], sig);
    return sig.len;
}

test "session accepts over std.Io, serves a request and closes cleanly" {
    const gpa = std.testing.allocator;
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const identity = try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{ .alpn = &.{ "h2", "http/1.1" } }, 5);
    defer peer.deinit();
    try peer.start();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, .{
        .credentials = &credentials,
        .alpn = &.{ "http/1.1", "h2" },
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    });
    defer session.deinit();
    try expect.equalSlices(u8, "http/1.1", session.info().?.alpn);
    try std.testing.expect(!session.info().?.peer_authenticated);
    try std.testing.expect(peer.certificate_verify_ok and peer.server_finished_ok);
    try peer.send("GET / HTTP/1.1\r\n\r\n");
    var line: [32]u8 = undefined;
    const n = try session.reader().readSliceShort(line[0..18]);
    try expect.equalSlices(u8, "GET / HTTP/1.1\r\n\r\n", line[0..n]);
    try session.writer().writeAll("HTTP/1.1 200 OK\r\n\r\n");
    try session.writer().flush();
    try expect.equalSlices(u8, "HTTP/1.1 200 OK\r\n\r\n", peer.received.items);
    try peer.closeNotify();
    try expect.equal(@as(usize, 0), try session.reader().readSliceShort(&line));
    try session.finish();
    try std.testing.expect(peer.close_notify);
}

test "session sends the alert for a failed handshake before it returns" {
    const gpa = std.testing.allocator;
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const identity = try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    // The client offers an application protocol the server does not serve.
    var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{ .alpn = &.{"h3"} }, 5);
    defer peer.deinit();
    try peer.start();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [64]u8 = undefined;
    var report: Session.Diagnostics = .{};
    try expect.failure(error.NoApplicationProtocol, session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
        .credentials = &credentials,
        .alpn = &.{"h2"},
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
        .diagnostics = &report,
    }));
    try expect.equal(@as(?u8, 120), peer.plain_alert);
    // The session is gone, and the report says what it saw.
    try expect.equal(@as(?Alert, .no_application_protocol), report.alert_sent);
    try expect.equal(@as(?Alert, null), report.alert_received);
    try expect.equal(@as(?Connection.Error, error.NoApplicationProtocol), report.reason);
    try std.testing.expect(!report.certificate_requested);
}

test "session accept needs a signer for an identity without a key, and uses it" {
    const gpa = std.testing.allocator;
    const identity = try certificates.Identity.initExternal(gpa, &.{ pki.p256, pki.ca }, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{}, 5);
    defer peer.deinit();
    try peer.start();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [64]u8 = undefined;
    try expect.failure(error.SignerRequired, session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
        .credentials = &credentials,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    }));
    var signer: Session.Signer = .{ .sign = signWithFixtures };
    try session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
        .credentials = &credentials,
        .signer = &signer,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    });
    defer session.deinit();
    try std.testing.expect(peer.certificate_verify_ok and peer.server_finished_ok);
}

/// A signer that holds a `PrivateKey` and signs with it in the buffer the session gives, or
/// answers with `claims`, a length of its own.
const KeySigner = struct {
    key: certificates.PrivateKey,
    claims: ?usize = null,
    signer: Session.Signer = .{ .sign = sign },

    fn sign(signer: *Session.Signer, _: std.Io, request: Session.SignRequest, out: []u8) Session.SignError!usize {
        const self: *KeySigner = @fieldParentPtr("signer", signer);
        if (self.claims) |len| return len;
        const noise: [certificates.PrivateKey.max_noise]u8 = @splat(7);
        const signature = try request.signWith(self.key, noise[0..self.key.noiseLength()], out[0..certificates.PrivateKey.max_signature]);
        return signature.len;
    }
};

test "session accept takes any scheme's signature from a signer, and refuses a length past the longest" {
    const gpa = std.testing.allocator;
    const cases = [_]struct { chain: []const []const u8, pem: []const u8, schemes: []const u16 }{
        .{ .chain = &.{ pki.p256, pki.ca }, .pem = pki.p256_pem, .schemes = &.{0x0403} },
        .{ .chain = &.{ pki.mldsa65, pki.mldsa_ca }, .pem = pki.mldsa65_pem, .schemes = &.{ 0x0904, 0x0905, 0x0906 } },
    };
    for (cases) |case| for ([_]?usize{ null, certificates.PrivateKey.max_signature + 1 }) |claims| {
        const key = try certificates.PrivateKey.parse(gpa, case.pem, .{});
        defer key.deinit();
        const identity = try certificates.Identity.initExternal(gpa, case.chain, .{});
        defer identity.deinit();
        const credentials = [_]Server.Credential{.{ .identity = identity }};
        var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{ .schemes = case.schemes }, 5);
        defer peer.deinit();
        try peer.start();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [64]u8 = undefined;
        var elsewhere: KeySigner = .{ .key = key, .claims = claims };
        const accepted = session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
            .credentials = &credentials,
            .signer = &elsewhere.signer,
            .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
        });
        if (claims != null) {
            try expect.failure(error.SigningFailed, accepted);
            continue;
        }
        try accepted;
        defer session.deinit();
        try std.testing.expect(peer.certificate_verify_ok and peer.server_finished_ok);
    };
}

test "session accept needs no signer for a credential that signs only through its delegated credential" {
    // RFC 9345's server that does not hold the certificate's key: its identity is the chain alone.
    const gpa = std.testing.allocator;
    const Delegation = @import("handshake/Delegation.zig");
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const owner = try certificates.Identity.init(gpa, &.{ pki.dc_p256, pki.dc_ca }, key, .{});
    defer owner.deinit();
    const dc_key = try certificates.PrivateKey.parse(gpa, pki.p384_pem, .{});
    defer dc_key.deinit();
    var noise: [certificates.PrivateKey.max_noise]u8 = @splat(7);
    const bytes = try Delegation.issue(gpa, owner, .{
        .role = .server,
        .spki = (try certificates.certificate.parse(pki.p384, .{})).spki,
        .scheme = .ecdsa_p384_sha384,
        .algorithm = .ecdsa_p256_sha256,
        .expires = certificates.types.RealSeconds.fromRaw(pki.time + 24 * 60 * 60).toTimestamp(),
    }, noise[0..owner.noiseLength().?]);
    defer gpa.free(bytes);
    const identity = try certificates.Identity.initExternal(gpa, &.{ pki.dc_p256, pki.dc_ca }, .{});
    defer identity.deinit();
    const delegated = try Delegation.Credential.init(gpa, identity, bytes, dc_key, .server);
    defer delegated.deinit();
    var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{}, 5);
    defer peer.deinit();
    try peer.start();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [64]u8 = undefined;
    // A key held elsewhere without one needs a signer; this one signs only through its credential,
    // so the session starts, and a client that does not take delegated credentials finds no
    // credential to answer it.
    try expect.failure(error.SignerRequired, session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
        .credentials = &.{.{ .identity = identity, .delegated = delegated }},
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    }));
    try expect.failure(error.NoSignatureScheme, session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
        .credentials = &.{.{ .identity = identity, .delegated = delegated, .delegated_only = true }},
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    }));
}

test "session accept reports a signer that fails as a failed handshake" {
    const gpa = std.testing.allocator;
    const identity = try certificates.Identity.initExternal(gpa, &.{ pki.p256, pki.ca }, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{}, 5);
    defer peer.deinit();
    try peer.start();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [64]u8 = undefined;
    const failing = struct {
        fn sign(_: *Session.Signer, _: std.Io, _: Session.SignRequest, _: []u8) Session.SignError!usize {
            return error.SigningFailed;
        }
    };
    var signer: Session.Signer = .{ .sign = failing.sign };
    try expect.failure(error.SigningFailed, session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
        .credentials = &credentials,
        .signer = &signer,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    }));
    try std.testing.expect(!peer.server_finished_ok);
}

test "a signer that is canceled cancels the accept, and sends the peer nothing" {
    const gpa = std.testing.allocator;
    const identity = try certificates.Identity.initExternal(gpa, &.{ pki.p256, pki.ca }, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{}, 5);
    defer peer.deinit();
    try peer.start();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [64]u8 = undefined;
    // A remote signer (an HSM, a KMS) whose wait was canceled.
    const canceled = struct {
        fn sign(_: *Session.Signer, _: std.Io, _: Session.SignRequest, _: []u8) Session.SignError!usize {
            return error.Canceled;
        }
    };
    var signer: Session.Signer = .{ .sign = canceled.sign };
    try expect.failure(error.Canceled, session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
        .credentials = &credentials,
        .signer = &signer,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    }));
    try std.testing.expect(!peer.server_finished_ok);
}

/// A store of one host's credential, that signs through a signer of its own.
const Store = struct {
    chooser: Session.Chooser = .{ .choose = choose },
    credentials: [1]Server.Credential,
    signer: ?*Session.Signer = null,
    answer: enum { credential, refusal, invalid, canceled } = .credential,
    asked: usize = 0,

    fn choose(chooser: *Session.Chooser, _: std.Io, offer: *const Session.Chooser.Offer) std.Io.Cancelable!Session.Chooser.Choice {
        const store: *Store = @fieldParentPtr("chooser", chooser);
        store.asked += 1;
        if (!offer.asksFor("example.com")) return .{ .refused = .unrecognized_name };
        return switch (store.answer) {
            .credential => .{ .settings = .{ .credentials = &store.credentials, .signer = store.signer, .alpn = &.{"h2"} } },
            .refusal => .{ .refused = .access_denied },
            // A pinned leaf key has no chain a transparency policy could judge.
            .invalid => .{ .settings = .{ .client = .{ .auth = .required, .trust = .{ .leaf_keys = &.{@splat(1)} }, .policy = .{ .transparency = &no_logs } } } },
            .canceled => error.Canceled,
        };
    }

    const no_logs: certificates.types.TransparencyPolicy = .{ .logs = &.{} };
};

test "session accept answers with the credential, signer and protocol its chooser gives" {
    const gpa = std.testing.allocator;
    const identity = try certificates.Identity.initExternal(gpa, &.{ pki.p256, pki.ca }, .{});
    defer identity.deinit();
    var signer: Session.Signer = .{ .sign = signWithFixtures };
    for ([_]?*Session.Signer{ &signer, null }) |held| {
        var store: Store = .{ .credentials = .{.{ .identity = identity }}, .signer = held };
        var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{ .alpn = &.{ "http/1.1", "h2" } }, 5);
        defer peer.deinit();
        try peer.start();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [64]u8 = undefined;
        const accepted = session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
            .credentials = &.{},
            .chooser = &store.chooser,
            .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
        });
        try expect.equal(@as(usize, 1), store.asked);
        // A key held elsewhere needs its signer, given with the credential or in the options.
        if (held == null) {
            try expect.failure(error.SigningFailed, accepted);
            continue;
        }
        try accepted;
        defer session.deinit();
        try expect.equalSlices(u8, "h2", session.info().?.alpn);
        try std.testing.expect(peer.certificate_verify_ok and peer.server_finished_ok);
    }
}

test "session accept sends a chooser's refusal as its alert, its mistake as this end's, and nothing when it is canceled" {
    const gpa = std.testing.allocator;
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const identity = try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
    defer identity.deinit();
    const Case = struct { answer: @FieldType(Store, "answer"), err: Session.OpenError, alert: ?Alert };
    for ([_]Case{
        .{ .answer = .refusal, .err = error.ChoiceRefused, .alert = .access_denied },
        .{ .answer = .invalid, .err = error.InvalidChoice, .alert = .internal_error },
        .{ .answer = .canceled, .err = error.Canceled, .alert = null },
    }) |case| {
        var store: Store = .{ .credentials = .{.{ .identity = identity }}, .answer = case.answer };
        var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{}, 5);
        defer peer.deinit();
        try peer.start();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [64]u8 = undefined;
        var report: Session.Diagnostics = .{};
        try expect.failure(case.err, session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, .{
            .credentials = &store.credentials,
            .chooser = &store.chooser,
            .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
            .diagnostics = &report,
        }));
        try expect.equal(case.alert, report.alert_sent);
        try expect.equal(@as(?u8, if (case.alert) |alert| @backingInt(alert) else null), peer.plain_alert);
    }
}

test "a custom verifier that is canceled cancels the open, and sends the peer no alert" {
    const gpa = std.testing.allocator;
    var verifier: Custom = .{ .refusal = error.Canceled };
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    var report: Session.Diagnostics = .{};
    const settings: Session.Options = .{ .identity = .{ .dns = "example.com" }, .trust = .{ .custom = &verifier.custom }, .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) }, .diagnostics = &report };
    try expect.failure(error.Canceled, session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings));
    try expect.equal(@as(?Alert, null), report.alert_sent);
}

test "session checks a snapshot of the system's policy with the system, and its own roots besides" {
    if (@import("builtin").target.os.tag != .macos and @import("builtin").target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addSystem(std.testing.io, .{});
    const system_only = try trust.freeze();
    defer system_only.deinit();
    try trust.addSystem(std.testing.io, .{});
    try trust.addDer(pki.ca, .{});
    const besides = try trust.freeze();
    defer besides.deinit();
    for ([_]certificates.Trust.Snapshot{ system_only, besides }, [_]bool{ false, true }) |snapshot, trusted| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        var report: Session.Diagnostics = .{};
        var settings = options(snapshot);
        settings.diagnostics = &report;
        if (!trusted) {
            // The system does not know the test root.
            try expect.failure(error.VerificationRejected, session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings));
            try expect.equal(@as(?Alert, .unknown_ca), report.alert_sent);
            continue;
        }
        try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings);
        defer session.deinit();
        try std.testing.expect(session.info().?.peer_authenticated);
    }
}

test "session reports a rejected server chain as the alert it sent" {
    const gpa = std.testing.allocator;
    // Trust a root that did not sign the server's chain.
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.p384, .{});
    const stranger = try trust.freeze();
    defer stranger.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [64]u8 = undefined;
    var report: Session.Diagnostics = .{};
    var settings = options(stranger);
    settings.diagnostics = &report;
    try expect.failure(error.VerificationRejected, session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, settings));
    try expect.equal(@as(?Alert, .unknown_ca), report.alert_sent);
    try expect.equal(@as(?Connection.Error, error.VerificationRejected), report.reason);
    try expect.equal(@as(?Session.VerifyError, error.NoTrustedPath), report.verification);
}

/// A caller's verifier with a policy of its own: it takes every chain, or refuses each with
/// `refusal`.
const Custom = struct {
    refusal: ?Session.VerifyError = null,
    calls: usize = 0,
    custom: Session.Custom = .{ .generation = .fromRaw(1), .verify = verify },

    fn verify(custom: *Session.Custom, _: std.Io, gpa: std.mem.Allocator, request: certificates.types.Request) Session.VerifyError!certificates.types.Verification {
        const self: *Custom = @fieldParentPtr("custom", custom);
        self.calls += 1;
        if (self.refusal) |err| return err;
        return certificates.types.Verification.init(gpa, request, request.chain, true, .{ .nanoseconds = request.time.nanoseconds + std.time.ns_per_s });
    }
};

test "session takes a custom verifier's verdict, and reports a refusal by the alert of its reason" {
    // RFC 8446 section 6.2: a verifier's own refusal names no defect of the certificate
    // (certificate_unknown); a revoked one is certificate_revoked, and unacceptable revocation
    // evidence bad_certificate_status_response (RFC 6066 section 8, F153).
    const gpa = std.testing.allocator;
    const cases = [_]struct { refusal: ?Session.VerifyError, alert: ?Alert }{
        .{ .refusal = null, .alert = null },
        .{ .refusal = error.Failed, .alert = .certificate_unknown },
        .{ .refusal = error.Revoked, .alert = .certificate_revoked },
        .{ .refusal = error.StaleRevocation, .alert = .bad_certificate_status_response },
        .{ .refusal = error.MissingRevocation, .alert = .bad_certificate_status_response },
    };
    for (cases) |case| {
        const accept = case.refusal == null;
        var verifier: Custom = .{ .refusal = case.refusal };
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        var report: Session.Diagnostics = .{};
        const settings: Session.Options = .{ .identity = .{ .dns = "example.com" }, .trust = .{ .custom = &verifier.custom }, .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) }, .diagnostics = &report };
        if (accept) {
            try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings);
            defer session.deinit();
            try std.testing.expect(session.info().?.peer_authenticated);
        } else {
            try expect.failure(error.VerificationRejected, session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings));
            try expect.equal(case.alert, report.alert_sent);
            try expect.equal(case.refusal, report.verification);
        }
        try expect.equal(@as(usize, 1), verifier.calls);
    }
}

/// A key log that counts the lines it is given with an `Io` and without one.
const KeyLogIo = struct {
    with_io: usize = 0,
    without_io: usize = 0,
    key_log: Connection.KeyLog = .{ .write = write },

    fn write(log: *Connection.KeyLog, io: ?std.Io, line: []const u8) void {
        const self: *KeyLogIo = @fieldParentPtr("key_log", log);
        std.debug.assert(line.len != 0);
        if (io != null) self.with_io += 1 else self.without_io += 1;
    }
};

test "a session hands its key log the session's own Io with every line" {
    const gpa = std.testing.allocator;
    var verifier: Custom = .{};
    var lines: KeyLogIo = .{};
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    const settings: Session.Options = .{ .identity = .{ .dns = "example.com" }, .trust = .{ .custom = &verifier.custom }, .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) }, .key_log = &lines.key_log };
    try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings);
    defer session.deinit();
    try std.testing.expect(lines.with_io > 0);
    try expect.equal(@as(usize, 0), lines.without_io);
}

test "session keeps the verifier's reason for a refused chain: Certificate Transparency" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const logs = [_]certificates.types.TransparencyLog{
        .{ .key = pki.ct_logs[0], .operator = "alpha" },
        .{ .key = pki.ct_logs[1], .operator = "beta" },
    };
    const required: certificates.types.TransparencyPolicy = .{ .logs = &logs };
    // The server's certificate has no SCTs and delivers none.
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [64]u8 = undefined;
    var report: Session.Diagnostics = .{};
    var settings = options(snapshot);
    settings.policy.transparency = &required;
    settings.diagnostics = &report;
    try expect.failure(error.VerificationRejected, session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &.{}, settings));
    try expect.equal(@as(?Alert, .bad_certificate), report.alert_sent);
    try expect.equal(@as(?Session.VerifyError, error.MissingTransparency), report.verification);
}

test "session answers a post-handshake CertificateRequest from the reading task" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const key = try certificates.PrivateKey.parse(gpa, pki.client_pem, .{});
    defer key.deinit();
    const auth = try certificates.ClientAuth.init(gpa, &.{pki.client}, key, .{});
    defer auth.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    var settings = options(snapshot);
    settings.credentials = &.{.{ .auth = auth }};
    settings.post_handshake_auth = true;
    try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings);
    defer session.deinit();
    try expect.equal(Connection.PostAuthOutcome{ .generation = 0, .authenticated = false }, session.postAuthentication().?);
    try peer.requestCertificate("session");
    try peer.send("after");
    var line: [8]u8 = undefined;
    try expect.equalSlices(u8, "after", line[0..try session.reader().readSliceShort(line[0..5])]);
    try std.testing.expect(peer.post_finished_ok and peer.post_signature_ok and peer.alert == null);
    try expect.equal(Connection.PostAuthOutcome{ .generation = 1, .authenticated = true }, session.postAuthentication().?);
}

/// A client signer whose first call returns `first`, as a canceled or refused remote call does,
/// and whose later ones sign.
const SecondCallSigner = struct {
    first: Session.SignError,
    calls: usize = 0,
    signer: Session.Signer = .{ .sign = sign },

    fn sign(signer: *Session.Signer, _: std.Io, request: Session.SignRequest, out: []u8) Session.SignError!usize {
        const self: *SecondCallSigner = @fieldParentPtr("signer", signer);
        self.calls += 1;
        if (self.calls == 1) return self.first;
        const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
        const secret = Ecdsa.SecretKey.fromBytes(pki.client_secret[0..32].*) catch return error.SigningFailed;
        const kp = Ecdsa.KeyPair.fromSecretKey(secret) catch return error.SigningFailed;
        var der: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        const sig = (kp.sign(request.content, null) catch return error.SigningFailed).toDer(&der);
        @memcpy(out[0..sig.len], sig);
        return sig.len;
    }
};

test "session answers on its next read the CertificateRequest a canceled signer left, and a signer's failure is told to the peer" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const auth = try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{});
    defer auth.deinit();
    for ([_]Session.SignError{ error.Canceled, error.SigningFailed }) |first| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        var remote: SecondCallSigner = .{ .first = first };
        var settings = options(snapshot);
        settings.credentials = &.{.{ .auth = auth }};
        settings.signer = &remote.signer;
        settings.post_handshake_auth = true;
        try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings);
        defer session.deinit();
        try peer.requestCertificate("session");
        var line: [8]u8 = undefined;
        try expect.failure(error.ReadFailed, session.reader().readSliceShort(line[0..5]));
        try expect.equal(@as(?anyerror, first), session.failure());
        if (first == error.SigningFailed) {
            // internal_error, sent by the read that failed.
            try expect.equal(@as(?u8, 80), peer.alert);
            continue;
        }
        // Nothing went out, and the peer sends no more until it has its answer.
        try std.testing.expect(!peer.post_finished_ok and peer.alert == null);
        try expect.equal(Connection.PostAuthOutcome{ .generation = 1, .authenticated = true }, try session.awaitCertificate(1));
        try std.testing.expect(peer.post_finished_ok and peer.post_signature_ok and peer.alert == null);
        try expect.equal(@as(usize, 2), remote.calls);
        try peer.send("after");
        try expect.equalSlices(u8, "after", line[0..try session.reader().readSliceShort(line[0..5])]);
    }
}

/// A transport whose reads fail the way a cancelled `std.Io` read does: `ReadFailed`, with the
/// cause kept by the transport.
const CancelledTransport = struct {
    buffer: [64]u8 = undefined,
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
    writer: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    err: ?anyerror = null,
    fn stream(r: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *CancelledTransport = @fieldParentPtr("reader", r);
        self.err = error.Canceled;
        return error.ReadFailed;
    }
    fn drain(_: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |slice| n += slice.len;
        return n + data[data.len - 1].len * splat;
    }
    /// The read end, its cause the transport's own record.
    fn readEnd(self: *CancelledTransport) aegis.io.ReadEnd {
        return .init(&self.reader, self, cause);
    }
    fn cause(context: *const anyopaque) ?anyerror {
        const self: *const CancelledTransport = @ptrCast(@alignCast(context));
        return self.err;
    }
};

test "a cancelled transport read ends open with Canceled, sends the peer nothing, and releases the connection" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var transport: CancelledTransport = .{};
    transport.reader.buffer = &transport.buffer;
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    var report: Session.Diagnostics = .{};
    var settings = options(snapshot);
    settings.diagnostics = &report;
    try expect.failure(error.Canceled, session.open(gpa, std.testing.io, transport.readEnd(), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings));
    try expect.equal(@as(?anyerror, error.Canceled), transport.err);
    try expect.equal(@as(?Alert, null), report.alert_sent);
    // A transport that records no cause: the failure stays ReadFailed.
    var plain: CancelledTransport = .{};
    plain.reader.buffer = &plain.buffer;
    try expect.failure(error.ReadFailed, session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&plain.reader), aegis.io.WriteEnd.causeless(&plain.writer), &read_buffer, &write_buffer, options(snapshot)));
    // The testing allocator reports anything open left behind.
}

test "session accept asks for a client certificate after the handshake and gates on its answer" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const identity = try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    var peer = client_module.ClientPeer(.aes_128_gcm_sha256).init(gpa, .{ .post_handshake_auth = true }, 5);
    defer peer.deinit();
    try peer.start();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try session.accept(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, .{
        .credentials = &credentials,
        .client_trust = .{ .snapshot = snapshot },
        .post_handshake_auth = true,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    });
    defer session.deinit();
    // The client sends its request; the server asks for a certificate before it answers, and
    // the client sends nothing more until then.
    try peer.send("GET /admin");
    var line: [16]u8 = undefined;
    try expect.equalSlices(u8, "GET /admin", line[0..try session.reader().readSliceShort(line[0..10])]);
    const number = try session.requestCertificate();
    try expect.equal(@as(usize, 1), peer.requests.items.len);
    try peer.answer(.{});
    const outcome = try session.awaitCertificate(number);
    try std.testing.expect(outcome.generation == number and outcome.authenticated);
    // Plaintext ahead of the next answer waits in the reader's buffer.
    const next = try session.requestCertificate();
    try peer.send("early");
    try peer.answer(.{ .present = false });
    try expect.equal(Connection.PostAuthOutcome{ .generation = 2, .authenticated = false }, try session.awaitCertificate(next));
    try expect.equalSlices(u8, "early", line[0..try session.reader().readSliceShort(line[0..5])]);
    try session.writer().writeAll("HTTP/1.1 200 OK\r\n\r\n");
    try session.writer().flush();
    try expect.equalSlices(u8, "HTTP/1.1 200 OK\r\n\r\n", peer.received.items);
}

/// A `Loopback` one of whose writes is canceled, as a task's timeout cancels it, after the
/// transport took some bytes; writes after it would go through.
fn FailingWrite(comptime PeerType: type) type {
    return struct {
        const Self = @This();

        inner: Loopback(PeerType) = undefined,
        writer: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
        /// Bytes still taken before the write that fails; null when none does.
        takes: ?usize = null,
        /// What it fails of.
        fails: anyerror = error.Canceled,
        err: ?anyerror = null,

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const self: *Self = @fieldParentPtr("writer", w);
            const left = self.takes orelse return self.inner.writer.vtable.drain(&self.inner.writer, data, splat);
            if (left == 0) {
                self.takes = null;
                self.err = self.fails;
                return error.WriteFailed;
            }
            const n = @min(left, data[0].len);
            self.inner.peer.feed(data[0][0..n]) catch return error.WriteFailed;
            self.takes = left - n;
            return n;
        }

        fn writeEnd(self: *Self) aegis.io.WriteEnd {
            return .init(&self.writer, self, cause);
        }

        fn cause(context: *const anyopaque) ?anyerror {
            const self: *const Self = @ptrCast(@alignCast(context));
            return self.err;
        }
    };
}

/// A `Loopback` whose next reads fail, one for each of `fails`; reads after them go through.
fn FailingRead(comptime PeerType: type) type {
    return struct {
        const Self = @This();

        inner: Loopback(PeerType) = undefined,
        reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
        fails: []const anyerror = &.{},
        err: ?anyerror = null,

        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *Self = @fieldParentPtr("reader", r);
            if (self.fails.len == 0) return self.inner.reader.vtable.stream(&self.inner.reader, w, limit);
            self.err = self.fails[0];
            self.fails = self.fails[1..];
            return error.ReadFailed;
        }

        fn readEnd(self: *Self) aegis.io.ReadEnd {
            return .init(&self.reader, self, cause);
        }

        fn cause(context: *const anyopaque) ?anyerror {
            const self: *const Self = @ptrCast(@alignCast(context));
            return self.err;
        }
    };
}

test "a canceled read is the session's failure until another is: the transport's, or a record that does not open" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    for ([_]anyerror{ error.ConnectionResetByPeer, error.BadRecord }) |fails| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: FailingRead(@TypeOf(peer)) = .{};
        transport.inner.init(&peer, &.{}, &.{});
        var transport_read: [4096]u8 = undefined;
        transport.reader.buffer = &transport_read;
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        try session.open(gpa, std.testing.io, transport.readEnd(), aegis.io.WriteEnd.causeless(&transport.inner.writer), &read_buffer, &write_buffer, options(snapshot));
        defer session.deinit();
        var line: [8]u8 = undefined;
        transport.fails = &.{error.Canceled};
        try expect.failure(error.ReadFailed, session.reader().readSliceShort(line[0..5]));
        try expect.equal(@as(?anyerror, error.Canceled), session.failure());
        try expect.equal(@as(?anyerror, error.Canceled), session.readEnd().failure());
        // The next read goes on.
        try peer.send("whole");
        try expect.equalSlices(u8, "whole", line[0..try session.reader().readSliceShort(line[0..5])]);
        if (fails == error.BadRecord) {
            try peer.send("damaged");
            peer.out.items[peer.out.items.len - 1] ^= 1;
        } else transport.fails = &.{error.ConnectionResetByPeer};
        try expect.failure(error.ReadFailed, session.reader().readSliceShort(&line));
        try expect.equal(@as(?anyerror, fails), session.failure());
        try expect.equal(@as(?anyerror, fails), session.readEnd().failure());
        // A cancel later on does not take its place.
        transport.fails = &.{error.Canceled};
        try expect.failure(error.ReadFailed, session.reader().readSliceShort(&line));
        try expect.equal(@as(?anyerror, fails), session.failure());
    }
}

test "a canceled transport write stays the writing's cause, and the reading states its own" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
    defer peer.deinit();
    var transport: FailingWrite(@TypeOf(peer)) = .{};
    var transport_read: [4096]u8 = undefined;
    transport.inner.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.inner.reader), transport.writeEnd(), &read_buffer, &write_buffer, options(snapshot));
    defer session.deinit();
    try session.writer().writeAll("PAY 100");
    transport.takes = 0;
    try expect.failure(error.WriteFailed, session.writer().flush());
    try expect.equal(@as(?anyerror, error.Canceled), session.writeEnd().failure());
    try peer.send("damaged");
    peer.out.items[peer.out.items.len - 1] ^= 1;
    var line: [8]u8 = undefined;
    try expect.failure(error.ReadFailed, session.reader().readSliceShort(&line));
    try expect.equal(@as(?anyerror, error.BadRecord), session.readEnd().failure());
    try expect.failure(error.WriteFailed, session.writer().flush());
    try expect.equal(@as(?anyerror, error.Canceled), session.writeEnd().failure());
    try expect.equal(@as(?anyerror, error.Canceled), session.failure());
}

test "a transport write that is canceled is the session's last, and the peer's data can still be read" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    // The transport takes nothing of the record, or its first bytes.
    for ([_]usize{ 0, 10 }) |takes| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: FailingWrite(@TypeOf(peer)) = .{};
        var transport_read: [4096]u8 = undefined;
        transport.inner.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        var settings = options(snapshot);
        settings.post_handshake_auth = true;
        try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.inner.reader), transport.writeEnd(), &read_buffer, &write_buffer, settings);
        defer session.deinit();
        try session.writer().writeAll("PAY 100");
        transport.takes = takes;
        try expect.failure(error.WriteFailed, session.writer().flush());
        try expect.equal(@as(?anyerror, error.Canceled), session.failure());
        // The transport would take more, and the session gives it none: nothing is sealed twice.
        try expect.failure(error.WriteFailed, session.writer().flush());
        try expect.failure(error.WriteFailed, session.writer().writeAll(&@as([300]u8, @splat('x'))));
        try expect.failure(error.WriteFailed, session.keyUpdate(false));
        try expect.failure(error.WriteFailed, session.finish());
        try expect.equalSlices(u8, "", peer.received.items);
        try expect.equal(takes, peer.input.items.len);
        try std.testing.expect(!peer.close_notify and peer.alert == null);
        // A request for a certificate comes first: its answer can go nowhere, and the read goes on.
        try peer.requestCertificate("session");
        try peer.send("receipt");
        var line: [8]u8 = undefined;
        try expect.equalSlices(u8, "receipt", line[0..try session.reader().readSliceShort(line[0..7])]);
    }
}

test "a read whose own answer is the first the transport refuses still gives the peer's data" {
    // The peer asks for a certificate, sends its data and is gone: the answer meets a broken pipe.
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    for ([_]anyerror{ error.BrokenPipe, error.Canceled }) |fails| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{});
        defer peer.deinit();
        var transport: FailingWrite(@TypeOf(peer)) = .{ .fails = fails };
        var transport_read: [4096]u8 = undefined;
        transport.inner.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        var settings = options(snapshot);
        settings.post_handshake_auth = true;
        try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.inner.reader), transport.writeEnd(), &read_buffer, &write_buffer, settings);
        defer session.deinit();
        transport.takes = 0;
        try peer.requestCertificate("session");
        try peer.send("receipt");
        try peer.closeNotify();
        var line: [8]u8 = undefined;
        // A cancel is the reading task's to hear; its next read goes on.
        if (fails == error.Canceled) try expect.failure(error.ReadFailed, session.reader().readSliceShort(&line));
        try expect.equalSlices(u8, "receipt", line[0..try session.reader().readSliceShort(&line)]);
        try expect.equal(@as(?anyerror, fails), session.failure());
        try expect.failure(error.WriteFailed, session.finish());
    }
}

test "the alert of a session that fails reaches the peer, though the task that finds the lock held left it to a write" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    // The next call seals a record of its own first: a write past the buffer, or a flush of it.
    for ([_]bool{ false, true }) |buffered| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{ .alpn = "h2" });
        defer peer.deinit();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        try session.open(gpa, io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, options(snapshot));
        defer session.deinit();
        if (buffered) try session.writer().writeAll("late");
        try peer.send("damaged");
        peer.out.items[peer.out.items.len - 1] ^= 1;
        {
            // A write in progress, as another task's: the read that fails cannot send its alert.
            var writing = session.writing.tryAcquire().?;
            defer writing.deinit(io);
            var line: [8]u8 = undefined;
            try expect.failure(error.ReadFailed, session.reader().readSliceShort(&line));
        }
        try std.testing.expect(peer.alert == null);
        try expect.failure(error.WriteFailed, if (buffered) session.writer().flush() else session.writer().writeAll(&@as([300]u8, @splat('x'))));
        try expect.equal(@as(?u8, @backingInt(Alert.bad_record_mac)), peer.alert);
        try expect.equal(@as(?Alert, .bad_record_mac), session.diagnostics().alert_sent);
        try expect.equal(@as(?anyerror, error.BadRecord), session.failure());
    }
}

/// `std.testing.io` whose first `refused` draws are all ones, which no curve's scalar is.
const PoorDraws = struct {
    var refused: usize = 0;
    var vtable: std.Io.VTable = undefined;

    fn io(count: usize) std.Io {
        refused = count;
        vtable = std.testing.io.vtable.*;
        vtable.randomSecure = &randomSecure;
        return .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    }

    fn randomSecure(userdata: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
        if (refused == 0) return std.testing.io.vtable.randomSecure(userdata, buffer);
        refused -= 1;
        @memset(buffer, 0xff);
    }
};

test "a session draws again when a curve refuses the draw, and gives up on a source that gives no other" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    for ([_]usize{ 1, 7, 8 }) |refused| {
        var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{ .group = .p256 });
        defer peer.deinit();
        var transport: Loopback(@TypeOf(peer)) = undefined;
        var transport_read: [4096]u8 = undefined;
        transport.init(&peer, &transport_read, &.{});
        var session: Session = undefined;
        var read_buffer: [256]u8 = undefined;
        var write_buffer: [256]u8 = undefined;
        var settings = options(snapshot);
        settings.groups = &.{.p256};
        const opened = session.open(gpa, PoorDraws.io(refused), aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, settings);
        if (refused == 8) {
            try expect.failure(error.InvalidEntropy, opened);
            continue;
        }
        try opened;
        defer session.deinit();
        try expect.equal(.p256, session.info().?.group);
    }
}

/// A transport that keeps what is written to it and ends its reads.
const RecordingTransport = struct {
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
    writer: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    written: usize = 0,
    fn stream(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        return error.EndOfStream;
    }
    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *RecordingTransport = @fieldParentPtr("writer", w);
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |slice| n += slice.len;
        n += data[data.len - 1].len * splat;
        self.written += n;
        return n;
    }
};

test "a handshake whose entropy draw is cancelled ends open with Canceled and sends the peer nothing" {
    const shakedown = @import("shakedown");
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const fault = try shakedown.FaultIo.init(gpa, std.testing.io, .{ .plan = &.{.{ .at = .{ .nth = .{ .call = .randomSecure, .n = 1 } }, .fault = .cancel }} });
    defer fault.deinit();
    var transport: RecordingTransport = .{};
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try expect.failure(error.Canceled, session.open(gpa, fault.io(), aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, options(snapshot)));
    // No alert, no ClientHello: the cancel is the caller's, not a failure owed to the peer.
    try expect.equal(@as(usize, 0), transport.written);
}

test "awaitCertificate cancelled waiting for the read lock is Canceled" {
    const shakedown = @import("shakedown");
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var peer = peer_module.Peer(.aes_128_gcm_sha256).init(gpa, .{ .alpn = "h2" });
    defer peer.deinit();
    var transport: Loopback(@TypeOf(peer)) = undefined;
    var transport_read: [4096]u8 = undefined;
    transport.init(&peer, &transport_read, &.{});
    var session: Session = undefined;
    var read_buffer: [256]u8 = undefined;
    var write_buffer: [256]u8 = undefined;
    try session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&transport.reader), aegis.io.WriteEnd.causeless(&transport.writer), &read_buffer, &write_buffer, options(snapshot));
    defer session.deinit();
    const fault = try shakedown.FaultIo.init(gpa, std.testing.io, .{ .plan = &.{.{ .at = .{ .nth = .{ .call = .futexWait, .n = 1 } }, .fault = .cancel }} });
    defer fault.deinit();
    session.rebind(fault.io());
    defer session.rebind(std.testing.io);
    // Another reader holds the lock: the wait for it is cancelled.
    var other = session.reading.tryAcquire().?;
    defer other.deinit(std.testing.io);
    try expect.failure(error.Canceled, session.awaitCertificate(1));
    try expect.equal(@as(?anyerror, null), session.failure());
}

/// A client session over a `Loopback` whose reader's buffer is filled by hand, as a caller that
/// looked at a socket fills it.
const Idle = struct {
    const Scripted = peer_module.Peer(.aes_128_gcm_sha256);

    peer: Scripted,
    transport: Loopback(Scripted),
    transport_read: [4096]u8,
    session: Session,
    read_buffer: [256]u8,
    write_buffer: [256]u8,

    fn open(idle: *Idle, tickets: usize, settings: Session.Options) !void {
        const gpa = std.testing.allocator;
        idle.peer = .init(gpa, .{ .tickets = tickets });
        errdefer idle.peer.deinit();
        idle.transport.init(&idle.peer, &idle.transport_read, &.{});
        try idle.session.open(gpa, std.testing.io, aegis.io.ReadEnd.causeless(&idle.transport.reader), aegis.io.WriteEnd.causeless(&idle.transport.writer), &idle.read_buffer, &idle.write_buffer, settings);
    }

    fn deinit(idle: *Idle) void {
        idle.session.deinit();
        idle.peer.deinit();
    }

    /// Everything the peer has sent, read into the transport reader's buffer.
    fn arrive(idle: *Idle) !void {
        while (idle.peer.pending().len != 0) try idle.transport.reader.fillMore();
    }

    /// The session still carries data both ways.
    fn expectWorks(idle: *Idle) !void {
        const before = idle.peer.received.items.len;
        try idle.session.writer().writeAll("ping");
        try idle.session.writer().flush();
        try expect.equalSlices(u8, "ping", idle.peer.received.items[before..]);
        try idle.peer.send("pong");
        var line: [4]u8 = undefined;
        try idle.session.reader().readSliceAll(&line);
        try expect.equalSlices(u8, "pong", &line);
    }
};

test "takeArrived takes in every kind of record that waits, and says how it leaves the session" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const Sent = enum { nothing, ticket, key_update, key_update_asked, warning, plaintext, plaintext_then_close, close, ticket_then_close, fatal_alert, damaged };
    for (std.enums.values(Sent)) |sent| {
        errdefer std.debug.print("with {t} waiting\n", .{sent});
        var idle: Idle = undefined;
        try idle.open(switch (sent) {
            .ticket, .ticket_then_close => 2,
            else => 0,
        }, options(snapshot));
        defer idle.deinit();
        // What the handshake's last read left is no part of this.
        if (sent != .ticket and sent != .ticket_then_close) try expect.equal(Session.Arrived.open, try idle.session.takeArrived());
        switch (sent) {
            .nothing, .ticket => {},
            .key_update => try idle.peer.keyUpdate(false),
            .key_update_asked => try idle.peer.keyUpdate(true),
            // user_canceled, which ends nothing in TLS 1.3 (RFC 8446 section 6.1).
            .warning => try idle.peer.sealOne(.alert, &.{ 1, 90 }),
            .plaintext => try idle.peer.send("unasked"),
            .plaintext_then_close => {
                try idle.peer.send("unasked");
                try idle.peer.closeNotify();
            },
            .close, .ticket_then_close => try idle.peer.closeNotify(),
            .fatal_alert => try idle.peer.sealOne(.alert, &.{ 2, 40 }),
            .damaged => {
                try idle.peer.send("unasked");
                idle.peer.out.items[idle.peer.out.items.len - 1] ^= 1;
            },
        }
        try idle.arrive();
        const expected: Session.Arrived = switch (sent) {
            .nothing, .ticket, .key_update, .key_update_asked, .warning => .open,
            .plaintext, .plaintext_then_close => .plaintext,
            .close, .ticket_then_close => .closed,
            .fatal_alert, .damaged => .failed,
        };
        // Asked again, it says the same.
        for (0..2) |_| try expect.equal(expected, try idle.session.takeArrived());
        // Nothing was written: no alert, no answer to a key update.
        try std.testing.expect(idle.peer.alert == null and idle.peer.key_updates_seen == 0);
        var line: [16]u8 = undefined;
        switch (sent) {
            .nothing, .ticket, .key_update, .warning => try idle.expectWorks(),
            .key_update_asked => {
                try idle.expectWorks();
                try expect.equal(@as(usize, 1), idle.peer.key_updates_seen);
            },
            .plaintext => {
                try idle.session.reader().readSliceAll(line[0..7]);
                try expect.equalSlices(u8, "unasked", line[0..7]);
                try expect.equal(Session.Arrived.open, try idle.session.takeArrived());
                try idle.expectWorks();
            },
            .plaintext_then_close => {
                // Read in two parts: what the reader still holds is plaintext too.
                try idle.session.reader().readSliceAll(line[0..3]);
                try expect.equal(Session.Arrived.plaintext, try idle.session.takeArrived());
                try idle.session.reader().readSliceAll(line[3..7]);
                try expect.equalSlices(u8, "unasked", line[0..7]);
                try expect.equal(Session.Arrived.closed, try idle.session.takeArrived());
                try expect.equal(@as(usize, 0), try idle.session.reader().readSliceShort(&line));
            },
            .close, .ticket_then_close => {
                try std.testing.expect(idle.session.closeNotified());
                try expect.equal(null, idle.session.failure());
                try expect.equal(@as(usize, 0), try idle.session.reader().readSliceShort(&line));
            },
            .fatal_alert => {
                try expect.equal(@as(?anyerror, error.PeerAlert), idle.session.failure());
                try expect.equal(@as(?Alert, .handshake_failure), idle.session.diagnostics().alert_received);
            },
            .damaged => try expect.equal(@as(?anyerror, error.BadRecord), idle.session.failure()),
        }
    }
}

test "takeArrived keeps the part of a record that came for the rest, wherever it is cut" {
    const gpa = std.testing.allocator;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    var cut: usize = 1;
    while (true) : (cut += 1) {
        errdefer std.debug.print("cut after {d} bytes\n", .{cut});
        var idle: Idle = undefined;
        try idle.open(0, options(snapshot));
        defer idle.deinit();
        try idle.peer.closeNotify();
        if (cut == idle.peer.pending().len) break;
        idle.transport.deliver_limit = idle.transport.delivered + cut;
        try idle.transport.reader.fillMore();
        for (0..2) |_| try expect.equal(Session.Arrived.open, try idle.session.takeArrived());
        idle.transport.deliver_limit = std.math.maxInt(usize);
        // The rest by a take, or by the read that follows.
        if (cut % 2 == 0) {
            try idle.arrive();
            try expect.equal(Session.Arrived.closed, try idle.session.takeArrived());
        }
        var line: [4]u8 = undefined;
        try expect.equal(@as(usize, 0), try idle.session.reader().readSliceShort(&line));
        try std.testing.expect(idle.session.closeNotified());
    }
    try std.testing.expect(cut > 5);
}

test "takeArrived neither reads the transport nor waits for a writer, a reader or a signer" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const auth = try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{});
    defer auth.deinit();
    // Past its first call, which would fail: every one from here signs.
    var remote: SecondCallSigner = .{ .first = error.SigningFailed, .calls = 1 };
    var settings = options(snapshot);
    settings.credentials = &.{.{ .auth = auth }};
    settings.signer = &remote.signer;
    settings.post_handshake_auth = true;
    var idle: Idle = undefined;
    try idle.open(0, settings);
    defer idle.deinit();
    // On the transport, and not in its reader's buffer.
    try idle.peer.keyUpdate(true);
    const delivered = idle.transport.delivered;
    try expect.equal(Session.Arrived.open, try idle.session.takeArrived());
    try expect.equal(delivered, idle.transport.delivered);
    try idle.arrive();
    {
        // A task reads: what is there is its to take.
        var reading = idle.session.reading.acquireUncancelable(io);
        defer reading.deinit(io);
        const waiting = idle.transport.reader.bufferedLen();
        try expect.equal(Session.Arrived.open, try idle.session.takeArrived());
        try expect.equal(waiting, idle.transport.reader.bufferedLen());
    }
    {
        // A task writes, held up by the peer: the answer owed is left to it.
        var writing = idle.session.writing.acquireUncancelable(io);
        defer writing.deinit(io);
        try expect.equal(Session.Arrived.open, try idle.session.takeArrived());
        try expect.equal(@as(usize, 0), idle.transport.reader.bufferedLen());
    }
    // A signature may take a remote call: the next read asks for it.
    try idle.peer.requestCertificate("session");
    try idle.arrive();
    for (0..2) |_| try expect.equal(Session.Arrived.open, try idle.session.takeArrived());
    try expect.equal(@as(usize, 1), remote.calls);
    try expect.equal(Connection.PostAuthOutcome{ .generation = 1, .authenticated = true }, try idle.session.awaitCertificate(1));
    try expect.equal(@as(usize, 2), remote.calls);
    try std.testing.expect(idle.peer.post_finished_ok and idle.peer.post_signature_ok);
    try idle.expectWorks();
}
