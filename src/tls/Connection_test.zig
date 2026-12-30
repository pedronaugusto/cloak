const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const inputs = @import("../testing/inputs.zig");
const certificates = @import("../certificates.zig");
const Connection = @import("Connection.zig");
const Suite13 = @import("crypto/Suite.zig").Suite13;
const Group = @import("crypto/Group.zig").Group;
const Alert = @import("wire/Alert.zig").Alert;
const pair_module = @import("../testing/Pair.zig");
const Pair = pair_module.Pair;
const Options = pair_module.Options;
const peer_module = @import("../testing/Peer.zig");
const pki = peer_module.pki;

fn run(comptime suite: Suite13, config: peer_module.Config, options: Options) !void {
    const P = Pair(suite);
    const pair = try P.init(std.testing.allocator, config, options);
    defer pair.deinit();
    try pair.handshake();
    try expect.equal(Connection.Phase.connected, pair.conn.phase());
    const info = pair.conn.info().?;
    try expect.equal(@backingInt(suite), @backingInt(info.suite));
    try expect.equal(config.group, info.group);
    try std.testing.expect(info.peer_authenticated);
    try std.testing.expect(pair.peer.client_finished_ok);
    // Application data both ways, then an orderly close.
    try expect.equal(@as(usize, 5), try pair.conn.send("hello"));
    try pair.flush();
    try expect.equalSlices(u8, "hello", pair.peer.received.items);
    try pair.peer.send("world!");
    var buf: [16]u8 = undefined;
    try expect.equalSlices(u8, "world!", buf[0..try pair.read(&buf)]);
    // Exporters agree with the peer's independent derivation.
    var ours: [24]u8 = undefined;
    var theirs: [24]u8 = undefined;
    try pair.conn.exportKeyingMaterial(&ours, "EXPERIMENTAL cloak", "ctx");
    try pair.peer.exportKey(&theirs, "EXPERIMENTAL cloak", "ctx");
    try expect.equalSlices(u8, &theirs, &ours);
    try pair.peer.closeNotify();
    try expect.equal(@as(usize, 0), try pair.read(&buf));
    try std.testing.expect(pair.conn.readClosed());
    try pair.conn.finish();
    try pair.flush();
    try std.testing.expect(pair.peer.close_notify);
    try expect.equal(Connection.Phase.closed, pair.conn.phase());
}

fn retrying(group: Group) ?Group {
    return if (group == .p256 or group == .p384) group else null;
}

test "connection completes a full handshake for every suite and group" {
    inline for (std.enums.values(Suite13)) |suite| {
        inline for (.{ Group.x25519, Group.x25519_mlkem768, Group.p256, Group.p384 }) |group| {
            try run(suite, .{ .group = group, .retry = retrying(group) }, .{});
        }
    }
}

test "connection authenticates every certificate type" {
    inline for (.{ peer_module.Cert.p256, .p384, .ed25519 }) |cert| {
        try run(.aes_128_gcm_sha256, .{ .cert = cert }, .{});
    }
}

test "connection survives every record layout and one-byte delivery" {
    const layouts = [_]peer_module.Layout{ .coalesced, .separate, .{ .fragments = 1 }, .{ .fragments = 7 }, .{ .fragments = 100 } };
    for (layouts) |layout| {
        for ([_]usize{ 1, 3, 1 << 20 }) |chunk| {
            try run(.aes_128_gcm_sha256, .{ .layout = layout }, .{ .chunk = chunk });
            try run(.chacha20_poly1305_sha256, .{ .layout = layout, .group = .p256, .retry = .p256 }, .{ .chunk = chunk });
        }
    }
}

/// The handshake must fail with `expected`, send `alert`, and leave nothing authenticated.
fn fails(comptime suite: Suite13, config: peer_module.Config, options: Options, expected: anyerror, alert: ?Alert) !void {
    return failsWith(suite, config, options, expected, alert, .nobody);
}

/// `fails`, once the server was authenticated: who it was still answers.
fn failsAfter(comptime suite: Suite13, config: peer_module.Config, options: Options, expected: anyerror, alert: ?Alert) !void {
    return failsWith(suite, config, options, expected, alert, .server);
}

fn failsWith(comptime suite: Suite13, config: peer_module.Config, options: Options, expected: anyerror, alert: ?Alert, known: enum { nobody, server }) !void {
    const pair = try Pair(suite).init(std.testing.allocator, config, options);
    defer pair.deinit();
    try expect.failure(expected, pair.handshake());
    try expect.equal(Connection.Phase.failed, pair.conn.phase());
    try expect.equal(known == .server, pair.conn.info() != null);
    try expect.equal(@as(usize, 0), pair.conn.readable().len);
    try expect.equal(alert, pair.conn.diagnostics().alert_sent);
    if (alert != null) {
        var sent = pair.conn.output();
        // A compatibility-mode client's change_cipher_spec comes before its first protected
        // record once it has the server's hello (F116).
        if (sent.len > 6 and sent[0] == 20) sent = sent[6..];
        try std.testing.expect(sent.len >= 7 and (sent[0] == 21 or sent[0] == 23));
    }
    // A failed connection is terminal: no further progress, no new service work.
    try expect.failure(error.Closed, pair.conn.receive("\x16\x03\x03\x00\x01x"));
    try expect.failure(error.Closed, pair.conn.send("x"));
    try std.testing.expect(pair.conn.request() == null);
}

test "F28 catalogue_possession_verification_cannot_be_skipped" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .missing_certificate_verify }, .{}, error.UnexpectedMessage, .unexpected_message);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .bad_signature }, .{}, error.BadSignature, .decrypt_error);
    try fails(.aes_128_gcm_sha256, .{ .cert = .ed25519, .tamper = .bad_signature }, .{}, error.BadSignature, .decrypt_error);
    try fails(.aes_256_gcm_sha384, .{ .cert = .p384, .tamper = .bad_signature }, .{}, error.BadSignature, .decrypt_error);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .bad_finished }, .{}, error.BadFinished, .decrypt_error);
    // The chain is verified first; with verification disabled possession is still proven.
    try fails(.aes_128_gcm_sha256, .{ .tamper = .bad_signature }, .{ .verify_none = true }, error.BadSignature, .decrypt_error);
}

test "F28 catalogue_possession_verification_cannot_be_skipped (CertificateVerify uses a scheme the client offered, matching the key's curve)" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .scheme_not_offered }, .{}, error.UnofferedScheme, .illegal_parameter);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .scheme_curve_mismatch }, .{}, error.SchemeKeyMismatch, .illegal_parameter);
    try fails(.aes_128_gcm_sha256, .{ .cert = .p384, .tamper = .scheme_curve_mismatch }, .{}, error.SchemeKeyMismatch, .illegal_parameter);
}

test "F29 catalogue_smack_authentication_skip_edges" {
    // A CertificateRequest after the Certificate, and application bytes before Finished.
    try fails(.aes_128_gcm_sha256, .{ .request_client_cert = true, .tamper = .certificate_request_late }, .{}, error.UnexpectedMessage, .unexpected_message);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .application_before_finished }, .{}, error.UnexpectedRecord, .unexpected_message);
}

test "F30 catalogue_key_change_record_alignment" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .encrypted_extensions_in_hello_record }, .{}, error.RecordAlignment, .unexpected_message);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .plaintext_encrypted_extensions }, .{}, error.UnexpectedRecord, .unexpected_message);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .finished_not_at_record_end }, .{}, error.RecordAlignment, .unexpected_message);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .finished_not_at_record_end, .layout = .{ .fragments = 5 } }, .{}, error.RecordAlignment, .unexpected_message);
}

test "F32 catalogue_extension_uniqueness_and_negotiation_allowlist" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .duplicate_extension_in_encrypted }, .{}, error.DuplicateExtension, .illegal_parameter);
    try fails(.aes_128_gcm_sha256, .{ .alpn = "h2", .tamper = .unoffered_alpn }, .{ .alpn = &.{ "h2", "http/1.1" } }, error.UnofferedSelection, .illegal_parameter);
    // An entry extension block where the client solicited none (revocation off: no status_request)
    // is unsolicited, well formed or not; where it solicited one, a malformed block is malformed.
    try fails(.aes_128_gcm_sha256, .{ .tamper = .extension_in_certificate_entry }, .{ .revocation_off = true }, error.UnsolicitedExtension, .unsupported_extension);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .extension_in_certificate_entry }, .{}, error.InvalidLength, .decode_error);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .unoffered_group }, .{}, error.InvalidHello, .illegal_parameter);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .wrong_session_id }, .{}, error.InvalidHello, .illegal_parameter);
}

test "a server choosing a suite the client did not offer is refused" {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{ .offer = &.{.chacha20_poly1305_sha256} });
    defer pair.deinit();
    try expect.failure(error.UnofferedSelection, pair.handshake());
    try expect.equal(@as(?Alert, .illegal_parameter), pair.conn.diagnostics().alert_sent);
}

test "a server answering with an older version is refused, and a downgrade sentinel is named" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .legacy_server_hello }, .{}, error.UnsupportedVersion, .protocol_version);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .downgrade_sentinel }, .{}, error.Downgrade, .illegal_parameter);
}

test "F29 catalogue_smack_authentication_skip_edges (an empty certificate list or a nonempty request context is refused)" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .empty_certificate_list }, .{}, error.EmptyCertificate, .decode_error);
    try fails(.aes_128_gcm_sha256, .{ .tamper = .nonempty_certificate_context }, .{}, error.IllegalParameter, .illegal_parameter);
}

test "F33 catalogue_ecdh_invalid_curve_and_noncontributory_share" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .zero_key_share }, .{}, error.WeakKey, .illegal_parameter);
}

test "F35 catalogue_record_outer_type_and_wire_aad" {
    try fails(.aes_128_gcm_sha256, .{ .tamper = .bad_tag }, .{}, error.BadRecord, .bad_record_mac);
}

test "F31 catalogue_hrr_illegal_group_ch2_and_reallocation" {
    // A retry for a group already shared is invalid, a second retry is illegal.
    try fails(.aes_128_gcm_sha256, .{ .retry = .x25519 }, .{}, error.InvalidHello, .illegal_parameter);
    try fails(.aes_128_gcm_sha256, .{ .retry = .p256, .group = .p256, .tamper = .second_retry }, .{}, error.UnexpectedMessage, .unexpected_message);
    // A retry for a group the client never offered.
    try fails(.aes_128_gcm_sha256, .{ .retry = .p384, .group = .p384 }, .{ .groups = &.{ .x25519, .p256 } }, error.UnofferedSelection, .illegal_parameter);
}

test "F122 catalogue_second_retry_unexpected_first (a second retry request is unexpected_message before what it asks is judged)" {
    // RFC 8446 section 4.1.4: whatever the second retry asks, here the group the second hello
    // already shared, it is unexpected_message.
    try fails(.aes_128_gcm_sha256, .{ .retry = .p256, .group = .p256, .tamper = .second_retry_same }, .{}, error.UnexpectedMessage, .unexpected_message);
}

test "hello retry request carries a cookie and the second hello repeats the first" {
    const P = Pair(.aes_128_gcm_sha256);
    // A cookie with a group change: fresh share for the requested group only.
    {
        const pair = try P.init(std.testing.allocator, .{ .group = .p256, .retry = .p256, .cookie = "opaque-cookie" }, .{});
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(@as(usize, 2), pair.peer.seen.hellos);
        try expect.equal(@as(usize, "opaque-cookie".len), pair.peer.seen.cookie_len);
        try std.testing.expect(pair.peer.seen.sharedGroup(.p256) and !pair.peer.seen.sharedGroup(.x25519));
        try expect.equal(@as(u16, 0x0303), pair.peer.seen.legacy_version);
        try expect.equal(@as(usize, 1), pair.peer.seen.ccs);
    }
    // A cookie-only retry keeps the original shares and echoes the cookie.
    {
        const pair = try P.init(std.testing.allocator, .{ .group = .x25519, .retry = .x25519, .cookie = "opaque-cookie", .cookie_only = true }, .{});
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(@as(usize, 2), pair.peer.seen.hellos);
        try expect.equal(@as(usize, "opaque-cookie".len), pair.peer.seen.cookie_len);
        try std.testing.expect(pair.peer.seen.sharedGroup(.x25519) and pair.peer.seen.sharedGroup(.x25519_mlkem768));
    }
}

test "client hello offers TLS 1.3 only with hybrid and X25519 shares and no resumption or early data" {
    const P = Pair(.aes_128_gcm_sha256);
    const pair = try P.init(std.testing.allocator, .{ .alpn = "h2" }, .{ .alpn = &.{ "h2", "http/1.1" } });
    defer pair.deinit();
    try pair.handshake();
    const seen = &pair.peer.seen;
    try std.testing.expect(seen.versions_only_13);
    try expect.equal(@as(u16, 0x0303), seen.legacy_version);
    try expect.equal(@as(u16, 0x0301), seen.first_hello_record_version);
    try expect.equal(@as(usize, 32), seen.session_id_len);
    try expect.equal(@as(u16, 4588), seen.shares[0]);
    try std.testing.expect(seen.sharedGroup(.x25519_mlkem768) and seen.sharedGroup(.x25519));
    try expect.equal(@as(usize, 2), seen.share_count);
    try std.testing.expect(seen.offeredGroup(.p256) and seen.offeredGroup(.p384));
    try std.testing.expect(!seen.has_psk and !seen.has_early_data);
    try expect.equalSlices(u8, "example.com", seen.sni[0..seen.sni_len]);
    try std.testing.expect(seen.offeredAlpn("h2") and seen.offeredAlpn("http/1.1"));
    // One suite configured, one ChangeCipherSpec sent.
    try expect.equal(@as(usize, 1), seen.suite_count);
    try expect.equal(@as(usize, 1), seen.ccs);
}

test "client hello without compatibility mode sends no session id and no change_cipher_spec" {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{ .compat = false });
    defer pair.deinit();
    try pair.handshake();
    try expect.equal(@as(usize, 0), pair.peer.seen.session_id_len);
    try expect.equal(@as(usize, 0), pair.peer.seen.ccs);
}

test "F116 catalogue_compat_ccs_before_first_protected_record (a compatibility-mode client's alert under its handshake keys follows its change_cipher_spec)" {
    // RFC 8446 appendix D.4: the dummy change_cipher_spec precedes the client's protected
    // records, so a middlebox sees it before any; an alert refusing the server's flight is the
    // first of them when it comes before the second flight.
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tamper = .bad_signature }, .{});
    defer pair.deinit();
    try expect.failure(error.BadSignature, pair.handshake());
    try expect.equal(Alert.decrypt_error, pair.conn.diagnostics().alert_sent.?);
    const sent = pair.conn.output();
    try std.testing.expect(sent.len > 6 + 5);
    try expect.equalSlices(u8, &.{ 20, 3, 3, 0, 1, 1 }, sent[0..6]);
    try expect.equal(@as(u8, 23), sent[6]);
    // Without compatibility mode there is no change_cipher_spec at all.
    const plain = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tamper = .bad_signature }, .{ .compat = false });
    defer plain.deinit();
    try expect.failure(error.BadSignature, plain.handshake());
    try expect.equal(@as(u8, 23), plain.conn.output()[0]);
}

test "F105 catalogue_ccs_without_compatibility_mode (a client without a session id drops the server's one change_cipher_spec)" {
    // RFC 8446 section 5: dropped after the first ClientHello and before the peer's Finished.
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tamper = .ccs_without_session }, .{ .compat = false });
    defer pair.deinit();
    try pair.handshake();
    try expect.equal(@as(usize, 0), pair.peer.seen.session_id_len);
}

test "F18 catalogue_reference_identity_required_and_separate (the reference identity is required for certificate authentication and apart from the server name)" {
    const P = Pair(.aes_128_gcm_sha256);
    // Full verification without a reference identity is refused before any state exists.
    try expect.failure(error.InvalidOptions, Connection.client(std.testing.allocator, .{ .identity = .none, .verify = .{ .full = .{ .trust_generation = .fromRaw(1) } } }));
    // The certificate is checked against the reference identity, never the name the hello
    // carries: a hello naming a host the certificate covers does not stand in for it.
    try fails(.aes_128_gcm_sha256, .{}, .{ .identity = .{ .dns = "other.test" }, .server_name = .{ .name = "www.example.org" } }, error.VerificationRejected, .bad_certificate);
    {
        const pair = try P.init(std.testing.allocator, .{}, .{ .server_name = .{ .name = "other.test" } });
        defer pair.deinit();
        try pair.handshake();
        try expect.equalSlices(u8, "other.test", pair.peer.seen.sni[0..pair.peer.seen.sni_len]);
    }
    // An IP reference identity sends no SNI and matches the certificate's address entry.
    {
        const pair = try P.init(std.testing.allocator, .{}, .{ .identity = .{ .ipv4 = .{ 192, 0, 2, 7 } } });
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(@as(usize, 0), pair.peer.seen.sni_len);
    }
    // A wildcard entry does not authenticate the bare domain or a deeper name.
    try fails(.aes_128_gcm_sha256, .{}, .{ .identity = .{ .dns = "example.org" } }, error.VerificationRejected, .bad_certificate);
    try fails(.aes_128_gcm_sha256, .{}, .{ .identity = .{ .dns = "a.b.example.org" } }, error.VerificationRejected, .bad_certificate);
    {
        const pair = try P.init(std.testing.allocator, .{}, .{ .identity = .{ .dns = "www.example.org" } });
        defer pair.deinit();
        try pair.handshake();
    }
    // A different name in the certificate than the one asked for is a failure.
    try fails(.aes_128_gcm_sha256, .{}, .{ .identity = .{ .dns = "other.test" } }, error.VerificationRejected, .bad_certificate);
}

test "verification failures map to alerts and never authenticate" {
    // Expired and not-yet-valid certificates.
    try fails(.aes_128_gcm_sha256, .{}, .{ .time = pki.time + 100 * 365 * 24 * 3600 }, error.VerificationRejected, .certificate_expired);
    try fails(.aes_128_gcm_sha256, .{}, .{ .time = 1_000_000_000 }, error.VerificationRejected, .certificate_expired);
    // An untrusted root.
    try fails(.aes_128_gcm_sha256, .{}, .{ .trusted_root = pki.client }, error.VerificationRejected, .unknown_ca);
}

fn spkiPin(der: []const u8) ![32]u8 {
    const cert = try certificates.certificate.parse(der, .{});
    var pin: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cert.spki, &pin, .{});
    return pin;
}

test "pins are additional to full verification" {
    const P = Pair(.aes_128_gcm_sha256);
    const good = try spkiPin(pki.p256);
    {
        const pair = try P.init(std.testing.allocator, .{}, .{ .pins = &.{good} });
        defer pair.deinit();
        try pair.handshake();
        try std.testing.expect(pair.conn.info().?.peer_authenticated);
    }
    const other = try spkiPin(pki.p384);
    try fails(.aes_128_gcm_sha256, .{}, .{ .pins = &.{other} }, error.VerificationRejected, .bad_certificate);
}

test "explicit no-verification yields an unauthenticated connection" {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{ .verify_none = true, .identity = .none });
    defer pair.deinit();
    try pair.handshake();
    try std.testing.expect(!pair.conn.info().?.peer_authenticated);
    try expect.equal(@as(usize, 0), pair.verified);
    try expect.equal(@as(usize, 0), pair.peer.seen.sni_len);
}

test "F41 catalogue_alpaca_protocol_and_port_binding" {
    const P = Pair(.aes_128_gcm_sha256);
    {
        const pair = try P.init(std.testing.allocator, .{ .alpn = "http/1.1" }, .{ .alpn = &.{ "h2", "http/1.1" }, .require_alpn = true });
        defer pair.deinit();
        try pair.handshake();
        try expect.equalSlices(u8, "http/1.1", pair.conn.info().?.alpn);
    }
    // Required ALPN with no selection fails with its own alert; optional ALPN stays visible.
    try fails(.aes_128_gcm_sha256, .{}, .{ .alpn = &.{"h2"}, .require_alpn = true }, error.NoApplicationProtocol, .no_application_protocol);
    {
        const pair = try P.init(std.testing.allocator, .{}, .{ .alpn = &.{"h2"} });
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(@as(usize, 0), pair.conn.info().?.alpn.len);
    }
}

test "F43 catalogue_hybrid_share_order_and_implicit_rejection (require_hybrid refuses a classical selection)" {
    // Under require_hybrid the client shares the hybrid alone, so a server wanting X25519 asks
    // for it with a retry request, which the policy refuses (a ServerHello selecting it is
    // refused alike: Hello_test).
    try fails(.aes_128_gcm_sha256, .{ .group = .x25519, .retry = .x25519 }, .{ .require_hybrid = true }, error.HybridRequired, .insufficient_security);
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .group = .x25519_mlkem768 }, .{ .require_hybrid = true });
    defer pair.deinit();
    try pair.handshake();
}

test "client certificate response: signed, empty, or refused by an unsuitable key" {
    const gpa = std.testing.allocator;
    const P = Pair(.aes_128_gcm_sha256);
    {
        const key = try certificates.PrivateKey.parse(gpa, pki.client_pem, .{});
        defer key.deinit();
        const auth = try certificates.ClientAuth.init(gpa, &.{pki.client}, key, .{});
        defer auth.deinit();
        const pair = try P.init(gpa, .{ .request_client_cert = true }, .{ .client_auth = auth });
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(@as(usize, 1), pair.peer.client_certificates);
        try std.testing.expect(pair.peer.client_signature_ok);
        try expect.equalSlices(u8, pki.client, pair.peer.client_chain.items);
        try std.testing.expect(pair.peer.client_finished_ok);
    }
    {
        // The server asked and the client has no identity: an empty Certificate, no CertificateVerify.
        const pair = try P.init(gpa, .{ .request_client_cert = true }, .{});
        defer pair.deinit();
        try pair.handshake();
        try std.testing.expect(pair.conn.certificateRequested());
        try expect.equal(@as(usize, 0), pair.peer.client_certificates);
        try std.testing.expect(!pair.peer.client_signature_ok);
        try std.testing.expect(pair.peer.client_finished_ok);
    }
    {
        // An Ed25519 key is not among the signature algorithms the server listed: empty response.
        const key = try certificates.PrivateKey.parse(gpa, pki.client_ed25519_pem, .{});
        defer key.deinit();
        const auth = try certificates.ClientAuth.init(gpa, &.{pki.client_ed25519}, key, .{});
        defer auth.deinit();
        const pair = try P.init(gpa, .{ .request_client_cert = true }, .{ .client_auth = auth, .sign_with = .ed25519 });
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(@as(usize, 0), pair.peer.client_certificates);
    }
    {
        // Without a request the identity is never sent.
        const key = try certificates.PrivateKey.parse(gpa, pki.client_pem, .{});
        defer key.deinit();
        const auth = try certificates.ClientAuth.init(gpa, &.{pki.client}, key, .{});
        defer auth.deinit();
        const pair = try P.init(gpa, .{}, .{ .client_auth = auth });
        defer pair.deinit();
        try pair.handshake();
        try std.testing.expect(!pair.conn.certificateRequested());
        try expect.equal(@as(usize, 0), pair.peer.client_certificates);
    }
}

test "the client draws signature noise up front for a key it holds, and asks to sign for a key held elsewhere" {
    const gpa = std.testing.allocator;
    const key = try certificates.PrivateKey.parse(gpa, pki.client_pem, .{});
    defer key.deinit();
    const held = try certificates.ClientAuth.init(gpa, &.{pki.client}, key, .{});
    defer held.deinit();
    const elsewhere = try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{});
    defer elsewhere.deinit();
    var lengths: [3]usize = undefined;
    for ([_]?certificates.ClientAuth{ null, held, elsewhere }, &lengths) |auth, *length| {
        const table: []const Connection.ClientCredential = if (auth) |a| &.{.{ .auth = a }} else &.{};
        var conn = try Connection.client(gpa, .{ .identity = .{ .dns = "example.com" }, .verify = .none, .credentials = table });
        defer conn.deinit();
        length.* = conn.request().?.service.entropy;
    }
    // No identity and a key held elsewhere draw the same; a held P-256 key adds its 32 noise bytes.
    try expect.equal(lengths[0], lengths[2]);
    try expect.equal(lengths[0] + 32, lengths[1]);
}

test "a bad client signature from the signer never reaches the wire" {
    const gpa = std.testing.allocator;
    const auth = try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{});
    defer auth.deinit();
    const pair = try Pair(.aes_128_gcm_sha256).init(gpa, .{ .request_client_cert = true }, .{ .client_auth = auth, .hold_sign = true });
    defer pair.deinit();
    // Drive until the signature is requested, then answer with garbage.
    var rounds: usize = 0;
    while (rounds < 50) : (rounds += 1) {
        if (pair.conn.request()) |request| {
            if (request.service == .sign) {
                try expect.failure(error.BadSignature, pair.conn.provide(request.token, .{ .signature = "not a signature" }));
                break;
            }
        }
        _ = try pair.step();
    } else return error.NeverAskedForSignature;
    try expect.equal(Connection.Phase.failed, pair.conn.phase());
    try pair.flush();
    // The peer never saw a client Finished.
    try std.testing.expect(!pair.peer.client_finished_ok);
}

test "F126 catalogue_update_requests_one_answer (requests received while silent get one KeyUpdate, before the next application data: RFC 8446 4.6.3)" {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{});
    defer pair.deinit();
    try pair.handshake();
    for (0..5) |_| try pair.peer.keyUpdate(true);
    try pair.peer.send("after five");
    var buf: [32]u8 = undefined;
    try expect.equalSlices(u8, "after five", buf[0..try pair.read(&buf)]);
    // While the client is silent nothing is owed: no answer goes out yet.
    try std.testing.expect(!pair.conn.owes());
    try pair.flush();
    try expect.equal(@as(usize, 0), pair.peer.key_updates_seen);
    // Its next application data goes after one KeyUpdate, under the next keys.
    _ = try pair.conn.send("reply");
    try pair.flush();
    try expect.equal(@as(usize, 1), pair.peer.key_updates_seen);
    try expect.equalSlices(u8, "reply", pair.peer.received.items);
}

test "key updates in both directions keep data flowing under fresh keys" {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{});
    defer pair.deinit();
    try pair.handshake();
    var buf: [32]u8 = undefined;
    // The peer updates and asks for a reply: the client updates its read keys and answers.
    try pair.peer.keyUpdate(true);
    try pair.peer.send("after peer update");
    try expect.equalSlices(u8, "after peer update", buf[0..try pair.read(&buf)]);
    // The answer waits for the client's next application data (RFC 8446 section 4.6.3).
    try pair.flush();
    try expect.equal(@as(usize, 0), pair.peer.key_updates_seen);
    // The client's reply moved its write keys; data under them still opens at the peer.
    _ = try pair.conn.send("client data");
    try pair.flush();
    try expect.equal(@as(usize, 1), pair.peer.key_updates_seen);
    try expect.equalSlices(u8, "client data", pair.peer.received.items);
    // A client-initiated update asking for a reply.
    try pair.conn.keyUpdate(true);
    _ = try pair.conn.send("again");
    try pair.flush();
    try expect.equalSlices(u8, "client dataagain", pair.peer.received.items);
    try expect.equal(@as(usize, 2), pair.peer.key_updates_seen);
    try pair.peer.send("reply after request");
    try expect.equalSlices(u8, "reply after request", buf[0..try pair.read(&buf)]);
}

test "F34 catalogue_nonce_uniqueness_partial_retry_and_wrap" {
    // A tiny record budget forces the client to update its write keys before it can wrap.
    const pair = try Pair(.chacha20_poly1305_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{ .limits = .{ .records = 16 } });
    defer pair.deinit();
    try pair.handshake();
    var sent: usize = 0;
    var line: [5]u8 = undefined;
    for (0..64) |i| {
        line = .{ 'r', 'e', 'c', @intCast('0' + i / 10), @intCast('0' + i % 10) };
        try expect.equal(@as(usize, 5), try pair.conn.send(&line));
        sent += 5;
        // Partial acknowledgement: the committed ciphertext is retained byte for byte.
        const out = pair.conn.output();
        const before = try std.testing.allocator.dupe(u8, out);
        defer std.testing.allocator.free(before);
        pair.conn.acknowledge(1);
        try expect.equalSlices(u8, before[1..], pair.conn.output());
        try pair.peer.feed(before[0..1]);
        try pair.peer.feed(before[1..]);
        pair.conn.acknowledge(pair.conn.output().len);
    }
    try expect.equal(sent, pair.peer.received.items.len);
    try std.testing.expect(pair.peer.key_updates_seen >= 3);
    try expect.equalSlices(u8, "rec00rec01rec02", pair.peer.received.items[0..15]);
    try std.testing.expect(pair.conn.phase() == .connected);
}

test "the peer exhausting its record budget is asked to update" {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{ .limits = .{ .records = 4096 } });
    defer pair.deinit();
    try pair.handshake();
    // A small budget makes the client ask for the peer's next write keys.
    var count: usize = 0;
    var buf: [8]u8 = undefined;
    while (count < 4200) : (count += 1) {
        try pair.peer.send("x");
        _ = try pair.read(&buf);
        if (pair.conn.output().len != 0) try pair.flush();
        if (pair.peer.key_updates_seen != 0) break;
    }
    try std.testing.expect(pair.peer.key_updates_seen >= 1);
    try std.testing.expect(count < 4096);
}

test "F37 catalogue_keyupdate_flood_and_step_budget" {
    try failsAfter(.aes_128_gcm_sha256, .{ .tamper = .ticket_flood }, .{}, error.ControlFlood, .unexpected_message);
    try failsAfter(.aes_128_gcm_sha256, .{ .tamper = .key_update_flood }, .{}, error.ControlFlood, .unexpected_message);
}

test "empty application records are taken, and count with the control messages between data" {
    const P = Pair(.aes_128_gcm_sha256);
    var buf: [1]u8 = undefined;
    {
        const pair = try P.init(std.testing.allocator, .{ .tickets = 0 }, .{ .limits = .{ .control = 4 } });
        defer pair.deinit();
        try pair.handshake();
        // Up to the limit between data, however often.
        for (0..3) |_| {
            for (0..4) |_| try pair.peer.send("");
            try pair.peer.send("x");
            try expect.equal(@as(usize, 1), try pair.read(&buf));
        }
        for (0..5) |_| try pair.peer.send("");
        try expect.failure(error.ControlFlood, pair.read(&buf));
        try expect.equal(@as(?Alert, .unexpected_message), pair.conn.diagnostics().alert_sent);
    }
    const pair = try P.init(std.testing.allocator, .{ .tickets = 0 }, .{ .limits = .{ .control = 4 } });
    defer pair.deinit();
    try pair.handshake();
    for (0..5) |_| {
        try pair.peer.keyUpdate(false);
        try pair.peer.send("");
    }
    try expect.failure(error.ControlFlood, pair.read(&buf));
}

test "compatibility change_cipher_spec is tolerated once and nowhere else" {
    try failsAfter(.aes_128_gcm_sha256, .{ .tamper = .ccs_after_finished }, .{}, error.UnexpectedRecord, .unexpected_message);
}

test "F38 catalogue_eof_at_every_record_and_application_boundary" {
    // Truncate the server flight at many points: the client never connects and EOF is Truncated.
    const P = Pair(.aes_128_gcm_sha256);
    const probe = try P.init(std.testing.allocator, .{}, .{});
    var total: usize = 0;
    {
        defer probe.deinit();
        _ = try probe.service();
        try probe.flush();
        total = probe.peer.pending().len;
    }
    var cut: usize = 0;
    while (cut < total) : (cut += 13) {
        const pair = try P.init(std.testing.allocator, .{}, .{});
        defer pair.deinit();
        _ = try pair.service();
        try pair.flush();
        const wire = try std.testing.allocator.dupe(u8, pair.peer.pending());
        defer std.testing.allocator.free(wire);
        var fed: usize = 0;
        while (fed < cut) {
            const n = try pair.conn.receive(wire[fed..cut]);
            fed += n;
            if (try pair.service()) continue;
            if (n == 0) break;
        }
        try std.testing.expect(pair.conn.phase() != .connected);
        try expect.failure(error.Truncated, pair.conn.receiveEof());
        try expect.equal(Connection.Phase.failed, pair.conn.phase());
    }
}

test "transport end after the handshake is truncation unless close_notify arrived" {
    {
        const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
        defer pair.deinit();
        try pair.handshake();
        try expect.failure(error.Truncated, pair.conn.receiveEof());
    }
    {
        const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
        defer pair.deinit();
        try pair.handshake();
        try pair.peer.closeNotify();
        var buf: [4]u8 = undefined;
        try expect.equal(@as(usize, 0), try pair.read(&buf));
        try pair.conn.receiveEof();
        try expect.failure(error.Closed, pair.conn.receive("x"));
    }
}

test "F39 catalogue_clienthello_close_notify_no_spin" {
    // A clear alert instead of a ServerHello is a failure, and repeated calls then stay inert.
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
    defer pair.deinit();
    _ = try pair.service();
    try expect.failure(error.PeerAlert, pair.conn.receive("\x15\x03\x03\x00\x02\x01\x00"));
    try expect.equal(Connection.Phase.failed, pair.conn.phase());
    for (0..8) |_| {
        try expect.failure(error.Closed, pair.conn.receive("\x15\x03\x03\x00\x02\x01\x00"));
        try expect.failure(error.Closed, pair.conn.send("x"));
        try std.testing.expect(pair.conn.request() == null);
    }
    try expect.equal(@as(?Alert, .close_notify), pair.conn.diagnostics().alert_received);
    // A fatal alert from the server is surfaced as such.
    const fatal = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
    defer fatal.deinit();
    _ = try fatal.service();
    try expect.failure(error.PeerAlert, fatal.conn.receive("\x15\x03\x03\x00\x02\x02\x28"));
    try expect.equal(@as(?Alert, .handshake_failure), fatal.conn.diagnostics().alert_received);
    try expect.equal(@as(?Alert, null), fatal.conn.diagnostics().alert_sent);
}

test "F129 catalogue_alert_any_level_error_alert (an alert whose level is not warning is the peer's error alert: the connection closes unanswered)" {
    // RFC 8446 section 6.2: alerts are error alerts when received regardless of their level, and
    // upon receipt of one the connection closes at once; a level TLS 1.2 does not define (RFC
    // 5246 section 7.2) warns of nothing either.
    const clear = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
    defer clear.deinit();
    _ = try clear.service();
    try expect.failure(error.PeerAlert, clear.conn.receive("\x15\x03\x03\x00\x02\x42\x0a"));
    try expect.equal(@as(?Alert, .unexpected_message), clear.conn.diagnostics().alert_received);
    try expect.equal(@as(?Alert, null), clear.conn.diagnostics().alert_sent);
    // Protected, after the handshake.
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{});
    defer pair.deinit();
    try pair.handshake();
    try pair.peer.sealOne(.alert, "\x42\x0a");
    var buf: [8]u8 = undefined;
    try expect.failure(error.PeerAlert, pair.read(&buf));
    try expect.equal(@as(?Alert, .unexpected_message), pair.conn.diagnostics().alert_received);
    try expect.equal(@as(?Alert, null), pair.conn.diagnostics().alert_sent);
}

test "a handshake message to a connected client is unexpected_message, whatever its type" {
    // ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished and
    // CompressedCertificate: only tickets, requests and key updates follow the handshake.
    for ([_]u8{ 2, 8, 11, 15, 20, 25 }) |kind| {
        const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{});
        defer pair.deinit();
        try pair.handshake();
        try pair.peer.sealOne(.handshake, &.{ kind, 0, 0, 0 });
        var buf: [8]u8 = undefined;
        try expect.failure(error.UnexpectedMessage, pair.read(&buf));
        try expect.equal(@as(?Alert, .unexpected_message), pair.conn.diagnostics().alert_sent);
    }
}

test "F133 catalogue_warning_flood_refused_here (past the warnings passed over, the next is a flood this end refuses, not the peer's alert)" {
    // A warning ends nothing (RFC 5246 section 7.2): the bound on how many are passed over is
    // this end's, so the one past it is answered unexpected_message as ControlFlood, the
    // peer's alert kept in the diagnostics.
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{});
    defer pair.deinit();
    try pair.handshake();
    for (0..4) |_| try pair.peer.sealOne(.alert, "\x01\x5a");
    try pair.peer.sealOne(.application, "ok");
    var buf: [8]u8 = undefined;
    try expect.equal(@as(usize, 2), try pair.read(&buf));
    try pair.peer.sealOne(.alert, "\x01\x5a");
    try expect.failure(error.ControlFlood, pair.read(&buf));
    try expect.equal(@as(?Alert, .user_canceled), pair.conn.diagnostics().alert_received);
    try expect.equal(@as(?Alert, .unexpected_message), pair.conn.diagnostics().alert_sent);
}

test "a user_canceled warning comes between handshake messages, never inside one" {
    const ticket = [_]u8{ 4, 0, 0, 18, 0, 0, 0x1c, 0x20, 0x12, 0x34, 0x56, 0x78, 1, 7, 0, 4, 't', 'k', 't', '!', 0, 0 };
    var buf: [8]u8 = undefined;
    // Inside the message's header, then inside its body.
    for ([_]usize{ 2, 10 }) |cut| {
        const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{});
        defer pair.deinit();
        try pair.handshake();
        try pair.peer.sealOne(.handshake, ticket[0..cut]);
        try pair.peer.sealOne(.alert, "\x01\x5a");
        try pair.peer.sealOne(.handshake, ticket[cut..]);
        try expect.failure(error.UnexpectedRecord, pair.read(&buf));
        try expect.equal(@as(?Alert, .unexpected_message), pair.conn.diagnostics().alert_sent);
    }
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .tickets = 0 }, .{});
    defer pair.deinit();
    try pair.handshake();
    try pair.peer.sealOne(.handshake, &ticket);
    try pair.peer.sealOne(.alert, "\x01\x5a");
    try pair.peer.sealOne(.handshake, &ticket);
    try pair.peer.sealOne(.application, "ok");
    try expect.equal(@as(usize, 2), try pair.read(&buf));
}

test "F137 catalogue_empty_plaintext_record_unexpected (a plaintext change_cipher_spec, alert or handshake record of no bytes is unexpected_message)" {
    // RFC 8446 section 5: a change_cipher_spec other than the single byte 0x01 is
    // unexpected_message; section 5.1 and RFC 5246 section 6.2.1: handshake and alert fragments
    // are never empty, as F97 has them under protection. Not record_overflow: nothing overflows.
    for ([_][]const u8{ "\x14\x03\x03\x00\x00", "\x15\x03\x03\x00\x00", "\x16\x03\x03\x00\x00" }) |record| {
        const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
        defer pair.deinit();
        _ = try pair.service();
        try expect.failure(error.UnexpectedRecord, pair.conn.receive(record));
        try expect.equal(@as(?Alert, .unexpected_message), pair.conn.diagnostics().alert_sent);
    }
}

test "F45 catalogue_finished_entropy_failure_is_never_success" {
    const P = Pair(.aes_128_gcm_sha256);
    // Entropy failing at the first request ends the connection before a hello is sent.
    {
        const pair = try P.init(std.testing.allocator, .{}, .{});
        defer pair.deinit();
        const request = pair.conn.request().?;
        try expect.failure(error.EntropyUnavailable, pair.conn.provide(request.token, .entropy_failed));
        try expect.equal(Connection.Phase.failed, pair.conn.phase());
        try std.testing.expect(pair.conn.info() == null);
        try std.testing.expect(pair.conn.output().len == 0 or pair.conn.output()[0] == 21);
    }
    // A stale or wrong token is refused without progress.
    {
        const pair = try P.init(std.testing.allocator, .{}, .{});
        defer pair.deinit();
        const request = pair.conn.request().?;
        var stale = request.token;
        stale.id = try stale.id.successor();
        try expect.failure(error.StaleToken, pair.conn.provide(stale, .{ .entropy = &@as([96]u8, @splat(1)) }));
        stale = request.token;
        stale.generation = try stale.generation.successor();
        try expect.failure(error.StaleToken, pair.conn.provide(stale, .{ .entropy = &@as([96]u8, @splat(1)) }));
        try expect.equal(@as(usize, 0), pair.conn.output().len);
        // The wrong answer kind ends the connection: the engine asked for something else.
        try expect.failure(error.UnexpectedService, pair.conn.provide(request.token, .{ .time = .fromNanoseconds(5 * std.time.ns_per_s) }));
        try expect.equal(Connection.Phase.failed, pair.conn.phase());
    }
}

test "late and repeated service answers are refused" {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
    defer pair.deinit();
    const first = pair.conn.request().?;
    var bytes: [512]u8 = undefined;
    pair.rng.random().bytes(&bytes);
    try pair.conn.provide(first.token, .{ .entropy = bytes[0..first.service.entropy] });
    // The same token cannot answer again.
    try expect.failure(error.NoRequest, pair.conn.provide(first.token, .{ .entropy = bytes[0..first.service.entropy] }));
}

test "key log lines carry each traffic secret" {
    const Sink = struct {
        const Self = @This();
        lines: std.ArrayList(u8) = .empty,
        key_log: Connection.KeyLog = .{ .write = write },
        fn write(log: *Connection.KeyLog, _: ?std.Io, line: []const u8) void {
            const self: *Self = @fieldParentPtr("key_log", log);
            self.lines.appendSlice(std.testing.allocator, line) catch unreachable;
        }
    };
    var sink: Sink = .{};
    defer sink.lines.deinit(std.testing.allocator);
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{ .key_log = &sink.key_log });
    defer pair.deinit();
    try pair.handshake();
    const log = sink.lines.items;
    var random_hex: [64]u8 = undefined;
    _ = std.mem.print(&random_hex, "{x}", .{&pair.peer.seen.random}) catch unreachable;
    for ([_][]const u8{ "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET" }) |label| {
        try std.testing.expect(std.mem.find(u8, log, label) != null);
    }
    var expected: [256]u8 = undefined;
    const line = try std.mem.print(&expected, "CLIENT_HANDSHAKE_TRAFFIC_SECRET {s} {x}\n", .{ &random_hex, &pair.peer.client_hs });
    try std.testing.expect(std.mem.find(u8, log, line) != null);
    const server_app = try std.mem.print(&expected, "SERVER_TRAFFIC_SECRET_0 {s} {x}\n", .{ &random_hex, &pair.peer.server_app });
    try std.testing.expect(std.mem.find(u8, log, server_app) != null);
}

test "handshake allocation failures leave nothing behind" {
    var no_resize = shakedown.alloc.NoResize.init(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), allocationLifetime, .{});
}

fn allocationLifetime(gpa: std.mem.Allocator) !void {
    const pair = try Pair(.aes_128_gcm_sha256).init(gpa, .{ .group = .x25519 }, .{});
    defer pair.deinit();
    try pair.handshake();
    _ = try pair.conn.send("data");
    try pair.flush();
}

test "a server that completes a handshake names what its client asked for, whichever allocation fails" {
    const Duo = @import("../testing/Duo.zig");
    const gpa = std.testing.allocator;
    for ([_]@import("crypto/Suite.zig").Version{ .tls13, .tls12 }) |version| {
        var at: usize = 0;
        while (true) : (at += 1) {
            // Fails that allocation and every one after it.
            var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = at });
            const duo = Duo.init(gpa, .{ .server_gpa = failing.allocator(), .client_max = version }) catch |err| {
                if (err != error.OutOfMemory) return err;
                continue;
            };
            defer duo.deinit();
            duo.handshake() catch |err| {
                if (!failing.has_induced_failure) return err;
                continue;
            };
            const info = duo.server.info().?;
            try expect.equal(version, info.version);
            try std.testing.expectEqualStrings("example.com", info.server_name);
            if (!failing.has_induced_failure) break;
        }
        try std.testing.expect(at != 0);
    }
}

test "the handshake limits hold a server's flight, raised past their defaults or not" {
    const filler = 150 * 1024;
    const raised: Connection.Limits = .{ .handshake = .{ .message = 256 * 1024, .handshake = 512 * 1024, .chain_bytes = 200 * 1024 } };
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .chain_filler = filler }, .{ .verify_none = true, .limits = raised });
    defer pair.deinit();
    try pair.handshake();
    try expect.equal(Connection.Phase.connected, pair.conn.phase());
    // The default limit on one message.
    const default = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .chain_filler = filler }, .{ .verify_none = true });
    defer default.deinit();
    try expect.failure(error.HandshakeLimit, default.handshake());
}

const receive_examples = [_][]const u8{ "\x16\x03\x03\x00\x01\x00", "\x15\x03\x03\x00\x02\x02\x28", "\x17\x03\x03\x00\x20xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "\x14\x03\x03\x00\x01\x01\x16\x03\x03\xff\xff" };

test "connection takes odd records after a hello without connecting or surfacing plaintext" {
    for (receive_examples) |input| try receiveGarbage(input);
}

test "fuzz connection random bytes after a hello never connect or surface plaintext" {
    try shakedown.check(std.testing.allocator, {}, fuzzReceive, .{ .cases = 64 });
}

fn fuzzReceive(_: void, case: *shakedown.Case) !void {
    var bytes: [4096]u8 = undefined;
    try receiveGarbage(inputs.draw(case, &bytes, &receive_examples, 48));
}

fn receiveGarbage(input: []const u8) !void {
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{}, .{});
    defer pair.deinit();
    _ = try pair.service();
    var fed: usize = 0;
    var steps: usize = 0;
    while (fed < input.len and steps < 10_000) : (steps += 1) {
        const n = pair.conn.receive(input[fed..]) catch break;
        fed += n;
        _ = pair.service() catch break;
        if (n == 0 and pair.conn.request() == null) break;
    }
    // Unauthenticated input never yields a connection, plaintext or negotiated parameters.
    try std.testing.expect(pair.conn.phase() != .connected);
    try expect.equal(@as(usize, 0), pair.conn.readable().len);
    try std.testing.expect(pair.conn.info() == null);
}

test "property: any chunking of a valid server flight yields the same connection" {
    try shakedown.check(std.testing.allocator, {}, chunking, .{ .cases = 32, .seed = 0xc2c0 });
}

fn chunking(_: void, case: *shakedown.Case) !void {
    const layout: peer_module.Layout = switch (shakedown.gen.intRange(case.source, u8, 0, 3)) {
        0 => .coalesced,
        1 => .separate,
        else => .{ .fragments = shakedown.gen.intRange(case.source, usize, 1, 300) },
    };
    const chunk = shakedown.gen.intRange(case.source, usize, 1, 700);
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .layout = layout }, .{ .chunk = chunk, .seed = shakedown.gen.int(case.source, u32) });
    defer pair.deinit();
    try pair.handshake();
    try std.testing.expect(pair.conn.info().?.peer_authenticated);
    try std.testing.expect(pair.peer.client_finished_ok);
}

const Counting = shakedown.alloc.Counting;

test "connection memory: handshake peak and idle residue are measured and bounded" {
    inline for (.{ Group.x25519, Group.x25519_mlkem768 }) |group| {
        var count = Counting.init(std.testing.allocator);
        const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .group = group }, .{ .client_gpa = count.allocator() });
        defer pair.deinit();
        try pair.handshake();
        const peak = count.peak_bytes;
        // Handshake scratch is freed once established; flush then trim leaves only the struct
        // allocation of the handshake core, its exporter and state.
        try pair.flush();
        pair.conn.trim();
        pair.conn.trimOutput();
        const idle = count.live_bytes;
        std.debug.print("\nmemory group={s} handshake peak={d} bytes idle heap={d} bytes connection struct={d} bytes\n", .{ @tagName(group), peak, idle, @sizeOf(Connection) });
        // The design's ceiling is 64 KiB (docs/design.md, Rivals and targets); this guards the measured ~52 KiB
        // (53,259 bytes with the hello options' extension permutation key), two key shares of
        // the largest group (SecP384r1MLKEM1024, 1,665 bytes) among it.
        try std.testing.expect(peak <= 53 * 1024);
        // Idle state is the struct plus its one small heap block: two traffic directions,
        // sequences, suite and policy references, exporter state.
        try std.testing.expect(idle + @sizeOf(Connection) <= 2048);
        // Data keeps flowing after a trim: buffers come back on demand.
        try pair.peer.send("after trim");
        var buf: [16]u8 = undefined;
        try expect.equalSlices(u8, "after trim", buf[0..try pair.read(&buf)]);
    }
}

const flight_examples = [_][]const u8{
    "\x08\x00\x00\x02\x00\x00",
    "\x08\x00\x00\x02\x00\x00\x0b\x00\x00\x04\x00\x00\x00\x00",
    "\x08\x00\x00\x02\x00\x00\x0d\x00\x00\x0b\x00\x00\x08\x00\x0d\x00\x04\x00\x02\x04\x03",
    "\x08\x00\x00\x02\x00\x00\x0b\x00\x00\x0c\x00\x00\x00\x08\x00\x00\x01a\x00\x00\x0f\x00\x00\x04\x04\x03\x00\x00",
};

test "connection takes odd encrypted server flights without authenticating" {
    for (flight_examples) |flight| try runFlight(flight);
}

test "fuzz connection arbitrary encrypted server flights never authenticate" {
    try shakedown.check(std.testing.allocator, {}, fuzzFlight, .{ .cases = 64 });
}

fn fuzzFlight(_: void, case: *shakedown.Case) !void {
    var bytes: [3000]u8 = undefined;
    try runFlight(inputs.draw(case, &bytes, &flight_examples, 48));
}

fn runFlight(flight: []const u8) !void {
    if (flight.len == 0) return;
    const pair = try Pair(.aes_128_gcm_sha256).init(std.testing.allocator, .{ .raw_flight = flight }, .{});
    defer pair.deinit();
    var rounds: usize = 0;
    while (rounds < 64) : (rounds += 1) {
        const moved = pair.step() catch break;
        if (!moved) break;
    }
    try std.testing.expect(pair.conn.phase() != .connected);
    try std.testing.expect(pair.conn.info() == null);
    try expect.equal(@as(usize, 0), pair.conn.readable().len);
}

/// Drives `pair` until the client asks for a signature, and returns that request.
fn untilSign(pair: anytype) !Connection.Request {
    for (0..64) |_| {
        if (pair.conn.request()) |request| if (request.service == .sign) return request;
        if (!try pair.step()) return error.NeverAskedForSignature;
    }
    return error.NeverAskedForSignature;
}

fn clientSignature(content: []const u8, out: *[std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.der_encoded_length_max]u8) ![]const u8 {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const kp = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(pki.client_secret[0..32].*));
    return (try kp.sign(content, null)).toDer(out);
}

test "a client that fails while its signature is made elsewhere holds no traffic secret afterwards" {
    const gpa = std.testing.allocator;
    const auth = try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{});
    defer auth.deinit();
    const pair = try Pair(.aes_128_gcm_sha256).init(gpa, .{ .request_client_cert = true }, .{ .client_auth = auth, .hold_sign = true });
    defer pair.deinit();
    const sign = try untilSign(pair);
    // The server's Finished made the client's application write secret, which waits for the flight
    // the signature belongs to.
    const hs = pair.conn.hs.state.client;
    try std.testing.expect(hs.app_write != null);
    try expect.failure(error.SigningFailed, pair.conn.provide(sign.token, .signing_failed));
    try std.testing.expect(hs.app_write == null and hs.keys == null and hs.tls12 == null);
}

test "F40 catalogue_partial_output_identity_swap_and_late_sign (the caller's identity released mid-handshake, partial output kept exact, stale and late sign answers refused)" {
    const gpa = std.testing.allocator;
    {
        var auth: ?certificates.ClientAuth = try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{});
        defer if (auth) |held| held.deinit();
        const pair = try Pair(.aes_128_gcm_sha256).init(gpa, .{ .request_client_cert = true }, .{ .client_auth = auth.?, .hold_sign = true });
        defer pair.deinit();
        const sign = try untilSign(pair);
        var der: [std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
        const signature = try clientSignature(sign.service.sign.content, &der);
        // An answer under another request's token, or another generation's, is refused and
        // leaves the request open.
        var stale = sign.token;
        stale.id = try stale.id.successor();
        try expect.failure(error.StaleToken, pair.conn.provide(stale, .{ .signature = signature }));
        stale = sign.token;
        stale.generation = try stale.generation.successor();
        try expect.failure(error.StaleToken, pair.conn.provide(stale, .{ .signature = signature }));
        try std.testing.expect(pair.conn.request().?.service == .sign);
        // The caller releases its identity while the signature is owed: the connection holds its own.
        auth.?.deinit();
        auth = null;
        try pair.conn.provide(sign.token, .{ .signature = signature });
        // A late second answer to the same request is refused.
        try expect.failure(error.NoRequest, pair.conn.provide(sign.token, .{ .signature = signature }));
        // The flight leaves a byte at a time: what is left is always exactly the rest.
        const flight = try gpa.dupe(u8, pair.conn.output());
        defer gpa.free(flight);
        try std.testing.expect(flight.len > 2);
        for (0..flight.len) |sent| {
            try expect.equalSlices(u8, flight[sent..], pair.conn.output());
            try pair.peer.feed(flight[sent..][0..1]);
            pair.conn.acknowledge(1);
        }
        try pair.handshake();
        try std.testing.expect(pair.peer.client_finished_ok and pair.peer.client_signature_ok);
        try expect.equalSlices(u8, pki.client, pair.peer.client_chain.items);
    }
    // A sign answer after the connection failed is refused, and nothing more is sent.
    {
        const auth = try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{});
        defer auth.deinit();
        const pair = try Pair(.aes_128_gcm_sha256).init(gpa, .{ .request_client_cert = true }, .{ .client_auth = auth, .hold_sign = true });
        defer pair.deinit();
        const sign = try untilSign(pair);
        var der: [std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.der_encoded_length_max]u8 = undefined;
        const signature = try clientSignature(sign.service.sign.content, &der);
        try expect.failure(error.SigningFailed, pair.conn.provide(sign.token, .signing_failed));
        try expect.equal(Connection.Phase.failed, pair.conn.phase());
        const left = pair.conn.output().len;
        try expect.failure(error.Closed, pair.conn.provide(sign.token, .{ .signature = signature }));
        try expect.equal(left, pair.conn.output().len);
        try pair.flush();
        try std.testing.expect(!pair.peer.client_finished_ok);
    }
}
