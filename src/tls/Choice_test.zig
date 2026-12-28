//! `ServerOptions.choose`: a server that reads a client's offer before it says what it answers
//! with, over a stream of either version, DTLS and QUIC.
const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const certificates = @import("../certificates.zig");
const types = certificates.types;
const Alert = @import("wire/Alert.zig").Alert;
const DatagramPair = @import("../testing/DatagramPair.zig");
const Duo = @import("../testing/Duo.zig");
const EchKeys = @import("../testing/EchKeys.zig");
const QuicLoop = @import("../testing/QuicLoop.zig").QuicLoop;
const Server = @import("handshake/Server.zig");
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

/// The second of the harness's credentials (the RSA one, where a test lists it) for example.com.
fn byName(duo: *Duo, offer: *const Server.Offer) anyerror!Server.Choice {
    try expect.equalSlices(u8, "example.com", offer.server_name);
    if (!offer.asksFor("EXAMPLE.com")) return .{ .refused = .unrecognized_name };
    return .{ .settings = .{ .credentials = duo.credentials()[1..2] } };
}

test "a server presents the certificate chosen by the name its client asks for, both versions" {
    for ([_]Version{ .tls13, .tls12 }) |version| for ([_]bool{ false, true }) |unmade| for ([_]usize{ 1 << 20, 1 }) |chunk| {
        const duo = try connect(.{ .server_also = &.{.rsa}, .server_choose = byName, .server_unmade = unmade, .client_max = version, .keep_peer_leaf = true, .chunk = chunk });
        defer duo.deinit();
        try expect.equalSlices(u8, pki.rsa, duo.client.peerLeaf().?);
        // `Info.credential` counts in the table that was chosen.
        try expect.equal(@as(?u8, 0), duo.server.info().?.credential);
        try expect.equal(version, duo.server.info().?.version);
        try expect.equal(@as(usize, 1), duo.choices);
        var out: [8]u8 = undefined;
        try expect.equalSlices(u8, "ping", try duo.echo(&duo.client, &duo.server, "ping", &out));
    };
}

/// Checks that the offer is the client's options, and stays with the server's own.
fn asOffered(duo: *Duo, offer: *const Server.Offer) anyerror!Server.Choice {
    try std.testing.expect(offer.protocols.contains("h2") and offer.protocols.contains("http/1.1"));
    try std.testing.expect(!offer.protocols.contains("h3"));
    try std.testing.expect(offer.schemes.contains(.ecdsa_p256_sha256));
    try std.testing.expect(offer.groups.contains(.p256) and !offer.groups.contains(.p384));
    const tls13 = duo.options.client_max == .tls13;
    try expect.equal(tls13, offer.tls13);
    try std.testing.expect(offer.tls12);
    try expect.equal(tls13, offer.suites.contains(.aes_128_gcm_sha256));
    var protocols = offer.protocols;
    try expect.equalSlices(u8, "h2", protocols.next().?);
    return .as_made;
}

test "a choice reads what the client offers, and may leave the server as it was made" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        const duo = try connect(.{ .server_choose = asOffered, .client_max = version, .client_alpn = &.{ "h2", "http/1.1" }, .client_groups = &.{ .x25519, .p256 }, .server_alpn = &.{"http/1.1"} });
        defer duo.deinit();
        try expect.equalSlices(u8, "http/1.1", duo.client.info().?.alpn);
        try std.testing.expect(!duo.server.info().?.peer_authenticated);
    }
}

fn clientCertificates(duo: *Duo, _: *const Server.Offer) anyerror!Server.Choice {
    return .{ .settings = .{
        .alpn = &.{"h2"},
        .client = .{ .auth = .required, .verify = .{ .full = .{ .trust_generation = duo.snapshot.generation() } } },
    } };
}

test "a choice sets the protocols and asks for a client certificate the options did not" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        const duo = try connect(.{ .server_choose = clientCertificates, .client_max = version, .client_cert = true, .client_alpn = &.{ "http/1.1", "h2" }, .server_alpn = &.{"http/1.1"} });
        defer duo.deinit();
        try expect.equalSlices(u8, "h2", duo.client.info().?.alpn);
        try std.testing.expect(duo.server.info().?.peer_authenticated);
        try std.testing.expect(duo.server.certificateRequested());
        // A client without one is refused, as under options that ask.
        const bare = try Duo.init(gpa, .{ .server_choose = clientCertificates, .client_max = version, .client_alpn = &.{"h2"} });
        defer bare.deinit();
        try std.testing.expect(std.meta.isError(bare.handshake()));
        try std.testing.expect(bare.server.info() == null);
    }
}

fn refusing(comptime why: Server.Choice.Refusal) *const fn (*Duo, *const Server.Offer) anyerror!Server.Choice {
    return struct {
        fn choose(_: *Duo, _: *const Server.Offer) anyerror!Server.Choice {
            return .{ .refused = why };
        }
    }.choose;
}

test "a refused client is sent the alert that says why, and nothing of a handshake" {
    const Case = struct { choose: *const fn (*Duo, *const Server.Offer) anyerror!Server.Choice, alert: Alert };
    for ([_]Case{
        .{ .choose = refusing(.unrecognized_name), .alert = .unrecognized_name },
        .{ .choose = refusing(.handshake_failure), .alert = .handshake_failure },
        .{ .choose = refusing(.no_application_protocol), .alert = .no_application_protocol },
        .{ .choose = refusing(.access_denied), .alert = .access_denied },
        .{ .choose = refusing(.internal_error), .alert = .internal_error },
    }) |case| for ([_]Version{ .tls13, .tls12 }) |version| {
        const duo = try Duo.init(gpa, .{ .server_choose = case.choose, .client_max = version });
        defer duo.deinit();
        try expect.failure(error.ChoiceRefused, duo.handshake());
        try expect.equal(@as(?Alert, case.alert), duo.server.diagnostics().alert_sent);
        // One plaintext alert record: seven bytes.
        try expect.equal(@as(usize, 7), duo.server.output().len);
        try expect.failure(error.PeerAlert, duo.deliverServer());
        try expect.equal(@as(?Alert, case.alert), duo.client.diagnostics().alert_received);
    };
}

fn nothing(_: *Duo, _: *const Server.Offer) anyerror!Server.Choice {
    return .as_made;
}
fn emptied(_: *Duo, _: *const Server.Offer) anyerror!Server.Choice {
    return .{ .settings = .{ .credentials = &.{} } };
}
fn pinsUnasked(_: *Duo, _: *const Server.Offer) anyerror!Server.Choice {
    return .{ .settings = .{ .client = .{ .auth = .none, .verify = .{ .raw_key = .{ .pins = &.{@splat(1)} } } } } };
}
fn emptyProtocol(_: *Duo, _: *const Server.Offer) anyerror!Server.Choice {
    return .{ .settings = .{ .alpn = &.{""} } };
}

test "settings no server could be made with end the handshake as this end's fault" {
    const Case = struct { choose: *const fn (*Duo, *const Server.Offer) anyerror!Server.Choice, unmade: bool = false };
    for ([_]Case{ .{ .choose = nothing, .unmade = true }, .{ .choose = emptied }, .{ .choose = pinsUnasked }, .{ .choose = emptyProtocol } }) |case| {
        const duo = try Duo.init(gpa, .{ .server_choose = case.choose, .server_unmade = case.unmade });
        defer duo.deinit();
        try expect.failure(error.InvalidChoice, duo.handshake());
        try expect.equal(@as(?Alert, .internal_error), duo.server.diagnostics().alert_sent);
    }
    // Without a choice to come, a server needs its credentials when it is made.
    try expect.failure(error.InvalidOptions, Duo.init(gpa, .{ .server_unmade = true }));
}

test "a choice is asked once: a hello after a retry request is answered by it" {
    const duo = try connect(.{ .server_also = &.{.rsa}, .server_choose = byName, .server_groups = &.{.p384}, .keep_peer_leaf = true });
    defer duo.deinit();
    try expect.equal(@as(usize, 1), duo.choices);
    try expect.equal(.p384, duo.server.info().?.group.?);
    try expect.equalSlices(u8, pki.rsa, duo.client.peerLeaf().?);
}

test "a choice reads the inner name of an Encrypted Client Hello" {
    var keys: EchKeys = undefined;
    try keys.init(7, 1, "public.example");
    defer keys.deinit();
    for ([_][]const @import("crypto/Group.zig").Group{ &.{.x25519}, &.{.p384} }) |groups| {
        const duo = try connect(.{ .server_also = &.{.rsa}, .server_choose = byName, .server_groups = groups, .client_ech = .{ .config_list = keys.list }, .server_ech = &.{keys.key()} });
        defer duo.deinit();
        try std.testing.expect(duo.server.info().?.ech_accepted);
        try expect.equal(@as(usize, 1), duo.choices);
    }
}

test "a session resumes under the same choice, and not under another client policy" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        var cache = try SessionCache.init(gpa, .{});
        defer cache.deinit();
        var keys = try TicketKeys.init(gpa, .{});
        defer keys.deinit();
        try keys.rotate(&@as([32]u8, @splat(0x11)), types.RealSeconds.fromRaw(pki.time).toTimestamp());
        var options: Duo.Options = .{ .cache = &cache, .tickets = &keys, .server_also = &.{.rsa}, .server_choose = byName, .client_max = version, .client_tls12_tickets = true, .server_tls12_tickets = true, .client_cert = true, .client_alpn = &.{"h2"}, .server_alpn = &.{"h2"} };
        const first = try connect(options);
        try std.testing.expect(!first.server.info().?.resumed);
        first.deinit();
        options.seed = 2;
        const second = try connect(options);
        try std.testing.expect(second.server.info().?.resumed);
        try expect.equal(@as(usize, 1), second.choices);
        second.deinit();
        // The next ticket was issued to a client no certificate was asked of.
        options.seed = 3;
        options.server_choose = clientCertificates;
        const third = try connect(options);
        defer third.deinit();
        try std.testing.expect(!third.server.info().?.resumed);
        try std.testing.expect(third.server.info().?.peer_authenticated);
    }
}

test "DTLS asks for a choice once, behind a cookie check or not, and sends a refusal's alert" {
    for ([_]Version{ .tls13, .tls12 }) |version| {
        for ([_]@FieldType(DatagramPair.Options, "admission"){ .cookies, .validated }) |admission| {
            const pair = try DatagramPair.init(gpa, .{ .client_max = version, .admission = admission, .loss = 100, .server_choice = .as_made });
            defer pair.deinit();
            try pair.run();
            try expect.equal(@as(usize, 1), pair.choices);
            try pair.exchange(&pair.client, "chosen");
        }
        const pair = try DatagramPair.init(gpa, .{ .client_max = version, .server_choice = .{ .refused = .access_denied } });
        defer pair.deinit();
        try expect.failure(error.ChoiceRefused, pair.run());
    }
}

test "QUIC takes a choice of protocols, and gives a refusal as its alert" {
    const Loop = QuicLoop(.aes_128_gcm_sha256);
    {
        const loop = try Loop.init(gpa, .{ .server_alpn = &.{"hq"}, .server_choice = .{ .settings = .{ .alpn = &.{"h3"} } } });
        defer loop.deinit();
        try loop.run();
        try std.testing.expect(loop.client.authenticated and loop.server.authenticated);
        try expect.equalSlices(u8, "h3", loop.server.hs.info().?.alpn);
    }
    const loop = try Loop.init(gpa, .{ .server_choice = .{ .refused = .unrecognized_name } });
    defer loop.deinit();
    try expect.failure(error.ChoiceRefused, loop.run());
}

test "a choice releases what it held, whichever allocation fails" {
    var no_resize = shakedown.alloc.NoResize.init(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), chosenHandshake, .{});
}

fn chosenHandshake(allocator: std.mem.Allocator) !void {
    const duo = try Duo.init(gpa, .{ .server_gpa = allocator, .server_also = &.{.rsa}, .server_choose = byName, .server_unmade = true });
    defer duo.deinit();
    return duo.handshake();
}
