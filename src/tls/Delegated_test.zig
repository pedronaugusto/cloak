//! Delegated credentials (RFC 9345) end to end, cloak client against cloak server: the server's,
//! the client's, the fallback to the certificate's key, and resumption bounded by the credential.
const std = @import("std");
const expect = @import("shakedown").expect;
const certificates = @import("../certificates.zig");
const Duo = @import("../testing/Duo.zig");
const SessionCache = @import("resumption/SessionCache.zig");
const TicketKeys = @import("resumption/TicketKeys.zig");
const ClientHello = @import("handshake/ClientHello.zig");
const Scheme = @import("handshake/Hello.zig").SignatureScheme;
const pki = Duo.pki;
const gpa = std.testing.allocator;

fn connect(options: Duo.Options) !*Duo {
    const duo = try Duo.init(gpa, options);
    errdefer duo.deinit();
    try duo.handshake();
    return duo;
}

fn exportsMatch(duo: *Duo) !void {
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    try duo.client.exportKeyingMaterial(&a, "cloak dc", "");
    try duo.server.exportKeyingMaterial(&b, "cloak dc", "");
    try expect.equalSlices(u8, &a, &b);
}

test "delegated credentials: a server proves possession with its credential's key" {
    const duo = try connect(.{ .server_delegated = true, .client_accept_delegated = true });
    defer duo.deinit();
    const info = duo.client.info().?;
    try std.testing.expect(info.peer_authenticated and info.delegated_credential);
    try expect.equal(.tls13, info.version);
    try exportsMatch(duo);
    var out: [8]u8 = undefined;
    try expect.equalSlices(u8, "dc", try duo.echo(&duo.client, &duo.server, "dc", &out));
}

test "delegated credentials: the certificate's key signs for a client that does not take one, or once it is not valid" {
    inline for (.{
        Duo.Options{ .server_delegated = true },
        // Expired, or more than seven days left to run: the server keeps it back.
        Duo.Options{ .server_delegated = true, .client_accept_delegated = true, .delegated_issued = pki.time - 4 * 24 * 60 * 60 },
        Duo.Options{ .server_delegated = true, .client_accept_delegated = true, .delegated_lifetime = 8 * 24 * 60 * 60 },
        // TLS 1.2 has none (RFC 9345 section 4.1.1).
        Duo.Options{ .server_delegated = true, .client_max = .tls12 },
    }) |options| {
        const duo = try connect(options);
        defer duo.deinit();
        const info = duo.client.info().?;
        try std.testing.expect(info.peer_authenticated and !info.delegated_credential);
    }
}

test "delegated credentials: a client authenticates with its credential, both ends delegating" {
    for ([_]@import("handshake/Server.zig").Auth{ .required, .optional }) |auth| {
        const duo = try connect(.{ .client_auth = auth, .client_cert = true, .client_delegated = true, .server_accept_delegated = true, .server_delegated = true, .client_accept_delegated = true });
        defer duo.deinit();
        const server = duo.server.info().?;
        try std.testing.expect(server.peer_authenticated and server.delegated_credential);
        try std.testing.expect(duo.client.info().?.delegated_credential);
        try exportsMatch(duo);
    }
    // A server that does not take one gets the certificate's own signature.
    const duo = try connect(.{ .client_auth = .required, .client_cert = true, .client_delegated = true });
    defer duo.deinit();
    const server = duo.server.info().?;
    try std.testing.expect(server.peer_authenticated and !server.delegated_credential);
}

test "delegated credentials: options that cannot hold one are refused" {
    // Taking one needs full verification and TLS 1.3.
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .client_accept_delegated = true, .client_verify_none = true }));
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .client_accept_delegated = true, .client_max = .tls12 }));
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .server_accept_delegated = true }));
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .server_accept_delegated = true, .client_auth = .required, .server_max = .tls12 }));
    // The schemes taken from the peer name one a credential's key may use.
    const rsae: []const Scheme = &.{.rsa_pss_rsae_sha256};
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .client_accept_delegated = true, .client_peer_schemes = rsae }));
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .server_accept_delegated = true, .client_auth = .required, .server_peer_schemes = rsae }));
    // A client's own needs its certificate and full verification of the server.
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .client_cert = true, .client_delegated = true, .client_verify_none = true }));
}

test "delegated credentials: the schemes an end takes from its peer are the ones it lists for credentials" {
    // Each end's credential key signs ecdsa_p384_sha384, its certificate's ecdsa_p256_sha256.
    const Case = struct { peer: []const Scheme, listed: []const u8, delegated: bool };
    for ([_]Case{
        .{ .peer = &.{ .ed25519, .rsa_pss_rsae_sha256, .ecdsa_p256_sha256 }, .listed = "\x08\x07\x04\x03", .delegated = false },
        .{ .peer = &.{ .ecdsa_p256_sha256, .ecdsa_p384_sha384 }, .listed = "\x04\x03\x05\x03", .delegated = true },
    }) |case| {
        const duo = try Duo.init(gpa, .{ .client_auth = .required, .client_cert = true, .client_delegated = true, .server_accept_delegated = true, .server_peer_schemes = case.peer, .server_delegated = true, .client_accept_delegated = true, .client_peer_schemes = case.peer });
        defer duo.deinit();
        try duo.serveClient();
        const record = duo.client.output();
        const hello = try ClientHello.parse(record[5..][0..std.mem.readInt(u16, record[3..5], .big)], .stream);
        try expect.equalSlices(u8, case.listed, hello.delegated.?);
        try duo.handshake();
        try expect.equal(case.delegated, duo.client.info().?.delegated_credential);
        try expect.equal(case.delegated, duo.server.info().?.delegated_credential);
    }
}

test "delegated credentials: a credential is checked by the schemes this end takes from its peer" {
    // One list leaves out the credential key's scheme, the other the delegation's. The peer has
    // already been offered both.
    for ([_][]const Scheme{ &.{.ecdsa_p256_sha256}, &.{.ecdsa_p384_sha384} }) |taken| {
        {
            const duo = try Duo.init(gpa, .{ .server_delegated = true, .client_accept_delegated = true });
            defer duo.deinit();
            try duo.serveClient();
            duo.client.hs.state.client.options.hello.peer_schemes = taken;
            try expect.failure(error.IllegalParameter, duo.handshake());
        }
        {
            const duo = try Duo.init(gpa, .{ .client_auth = .required, .client_cert = true, .client_delegated = true, .server_accept_delegated = true });
            defer duo.deinit();
            try duo.handshakeUntilServerFlight();
            duo.server.hs.state.server.options.peer_schemes = taken;
            try expect.failure(error.IllegalParameter, duo.handshake());
        }
    }
}

test "F89 catalogue_delegated_parent_expiry_and_raw_key_namespace (delegation: resumption ends with the credential)" {
    const hour = 60 * 60;
    // The server's credential bounds the client's tickets; the client's bounds the server's.
    const cases = [_]Duo.Options{
        .{ .server_delegated = true, .client_accept_delegated = true, .delegated_lifetime = 2 * hour },
        .{ .client_auth = .required, .client_cert = true, .client_delegated = true, .server_accept_delegated = true, .delegated_lifetime = 2 * hour },
    };
    for (cases) |case| {
        var cache = try SessionCache.init(gpa, .{});
        defer cache.deinit();
        var ring = try TicketKeys.init(gpa, .{});
        defer ring.deinit();
        try ring.rotate(&@as([32]u8, @splat(0x77)), certificates.types.RealSeconds.fromRaw(pki.time).toTimestamp());
        var options = case;
        options.cache = &cache;
        options.tickets = &ring;
        {
            const duo = try connect(options);
            defer duo.deinit();
            try std.testing.expect(duo.client.info().?.delegated_credential or duo.server.info().?.delegated_credential);
        }
        {
            // Within the credential's life a ticket resumes.
            var later = options;
            later.time = pki.time + hour;
            const duo = try connect(later);
            defer duo.deinit();
            try std.testing.expect(duo.client.info().?.resumed and duo.server.info().?.resumed);
        }
        {
            // Past it none does, though the certificates and the tickets would still run.
            var later = options;
            later.time = pki.time + 3 * hour;
            later.delegated_issued = pki.time + 3 * hour - 60;
            const duo = try connect(later);
            defer duo.deinit();
            try std.testing.expect(!duo.client.info().?.resumed and !duo.server.info().?.resumed);
        }
    }
}

test "delegated credentials: a credential that signs only through its delegated credential is offered only to a client that takes it" {
    // RFC 9345's server that never holds the certificate's key: without a delegated credential
    // the client can take, the credential is passed over for the next.
    {
        const duo = try connect(.{ .server_delegated = true, .server_delegated_only = true, .client_accept_delegated = true, .server_also = &.{.p256} });
        defer duo.deinit();
        try std.testing.expect(duo.client.info().?.delegated_credential);
        try expect.equal(@as(?u8, 0), duo.server.info().?.credential);
    }
    for ([_]Duo.Options{
        .{ .server_delegated = true, .server_delegated_only = true, .server_also = &.{.p256} },
        .{ .server_delegated = true, .server_delegated_only = true, .client_accept_delegated = true, .server_max = .tls12, .server_also = &.{.p256} },
    }) |options| {
        const duo = try connect(options);
        defer duo.deinit();
        try std.testing.expect(!duo.client.info().?.delegated_credential);
        try expect.equal(@as(?u8, 1), duo.server.info().?.credential);
    }
    // Alone, it answers no such client: the handshake fails rather than sign with the certificate's key.
    const alone = try Duo.init(gpa, .{ .server_delegated = true, .server_delegated_only = true });
    defer alone.deinit();
    try expect.failure(error.NoSignatureScheme, alone.handshake());
    // A credential with no delegated credential to sign with is refused.
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .server_delegated_only = true }));
}
