//! The README's examples of files, choices, QUIC packets and kept sessions, compiled and run against the public
//! surface alone.
const std = @import("std");
const cloak = @import("cloak");

// --- README:credentials ---
/// What a server presents, from the two PEM files it is configured with: its chain, the leaf first,
/// and its key.
pub fn loadIdentity(gpa: std.mem.Allocator, chain_pem: []const u8, key_pem: []const u8) !cloak.Identity {
    @setRuntimeSafety(true);
    const key = try cloak.PrivateKey.parse(gpa, key_pem, .{});
    defer key.deinit();
    var chain = try cloak.certificates.pem.all(gpa, chain_pem, .certificate, .{});
    defer chain.deinit();
    return cloak.Identity.init(gpa, chain.items, key, .{});
}
// --- README:credentials ---

test "documented credentials: a chain and a key in PEM are a server's identity, and another key is refused" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    const chain = @import("testdata").file("credentials/testdata/p256.cert.pem");
    const identity = try loadIdentity(gpa, chain, @import("testdata").file("credentials/testdata/p256.pkcs8.pem"));
    defer identity.deinit();
    const credentials = [_]cloak.tls.Credential{.{ .identity = identity, .names = &.{"example.com"} }};
    try std.testing.expectEqual(@as(usize, 1), credentials[0].identity.chain().len);
    try std.testing.expectError(error.KeyMismatch, loadIdentity(gpa, chain, @import("testdata").file("credentials/testdata/ed25519.pkcs8.pem")));
}

// --- README:choose ---
/// A server of several hosts: each one's credential, chosen by the name a client asks for.
pub const Hosts = struct {
    chooser: Chooser = .{ .choose = choose },
    credentials: []const cloak.tls.Credential,

    const Chooser = cloak.tls.Session.Chooser;

    /// Called once the client's hello is read. A store or an authority is asked here, through `io`.
    fn choose(chooser: *Chooser, _: std.Io, offer: *const Chooser.Offer) std.Io.Cancelable!Chooser.Choice {
        @setRuntimeSafety(true);
        const hosts: *Hosts = @fieldParentPtr("chooser", chooser);
        for (hosts.credentials, 0..) |credential, i| for (credential.names) |name| {
            if (offer.asksFor(name)) return .{ .settings = .{ .credentials = hosts.credentials[i..][0..1] } };
        };
        return .{ .refused = .unrecognized_name };
    }
};
// --- README:choose ---

test "documented choice: the name a client asks for picks the host's credential, and another is refused" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    const testdata = @import("testdata");
    const first = try loadIdentity(gpa, testdata.file("credentials/testdata/p256.cert.pem"), testdata.file("credentials/testdata/p256.pkcs8.pem"));
    defer first.deinit();
    const second = try loadIdentity(gpa, testdata.file("credentials/testdata/ed25519.cert.pem"), testdata.file("credentials/testdata/ed25519.pkcs8.pem"));
    defer second.deinit();
    var hosts: Hosts = .{ .credentials = &.{ .{ .identity = first, .names = &.{"a.example"} }, .{ .identity = second, .names = &.{ "b.example", "*.b.example" } } } };
    var offer: cloak.tls.ClientOffer = .{ .server_name = "www.B.example", .protocols = .{ .rest = "" }, .schemes = .{ .rest = "" }, .suites = .{ .rest = "" }, .groups = .{ .rest = "" }, .tls13 = true, .tls12 = false };
    const choice = try hosts.chooser.choose(&hosts.chooser, std.testing.io, &offer);
    try std.testing.expectEqual(hosts.credentials.ptr + 1, choice.settings.credentials.?.ptr);
    offer.server_name = "c.example";
    try std.testing.expectEqual(cloak.tls.Session.Chooser.Refusal.unrecognized_name, (try hosts.chooser.choose(&hosts.chooser, std.testing.io, &offer)).refused);
}

// --- README:packets ---
/// Seals one QUIC packet where it lies and hides its header. `packet` is the header, which ends in a
/// packet number of four bytes, then the payload, then 16 bytes of room for the tag. `number` is the
/// whole packet number, and never one these keys sealed before.
pub fn sealPacket(keys: *const cloak.tls.quic.Keys, number: u62, packet: []u8, header_len: usize) void {
    @setRuntimeSafety(true);
    const payload_end = packet.len - 16;
    keys.seal(.{
        .number = number,
        .header = packet[0..header_len],
        .payload = packet[header_len..payload_end],
        .tag = packet[payload_end..][0..16],
    });
    // The sample starts four bytes after the packet number does: here, right behind it.
    const mask = keys.mask(packet[header_len..][0..16]);
    const hidden: u8 = if (packet[0] & 0x80 != 0) 0x0f else 0x1f;
    packet[0] ^= mask[0] & hidden;
    for (packet[header_len - 4 ..][0..4], mask[1..]) |*byte, m| byte.* ^= m;
}
// --- README:packets ---

test "documented packets: a packet sealed and hidden is uncovered and opened under its own number alone" {
    @setRuntimeSafety(true);
    var keys: cloak.tls.quic.Keys = undefined;
    try keys.initInitial(.v1, .client, "\x83\x94\xc8\xf0\x3e\x51\x57\x08");
    defer keys.deinit();
    const header = "\xc3\x00\x00\x00\x01\x08\x83\x94\xc8\xf0\x3e\x51\x57\x08\x00\x00\x44\x9e\x00\x00\x00\x02";
    var packet: [1200]u8 = @splat(0);
    packet[0..header.len].* = header.*;
    sealPacket(&keys, 2, &packet, header.len);
    const mask = keys.mask(packet[header.len..][0..16]);
    packet[0] ^= mask[0] & 0x0f;
    for (packet[header.len - 4 ..][0..4], mask[1..]) |*byte, m| byte.* ^= m;
    try std.testing.expectEqualStrings(header, packet[0..header.len]);
    const payload = try keys.open(.{ .number = 2, .header = packet[0..header.len], .sealed = packet[header.len..] });
    try std.testing.expect(std.mem.allEqual(u8, payload, 0));
    try std.testing.expectError(error.AuthenticationFailed, keys.open(.{ .number = 3, .header = packet[0..header.len], .sealed = packet[header.len..] }));
}

// --- README:sessions ---
/// Takes back the sessions of the last run. Bytes that are damaged, old or another version's cost a
/// full handshake and nothing else. Load them once: a session is for one use.
pub fn restoreSessions(cache: *cloak.tls.SessionCache, saved: []const u8, now: std.Io.Timestamp) !void {
    @setRuntimeSafety(true);
    cache.load(saved, now, .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidSessions, error.StaleSessions, error.UnsupportedVersion => {},
    };
}

/// Hands this run's sessions to `file`, which only its user may read: they hold secrets, as a
/// private key does.
pub fn keepSessions(gpa: std.mem.Allocator, cache: *cloak.tls.SessionCache, file: *std.Io.Writer, now: std.Io.Timestamp) !void {
    @setRuntimeSafety(true);
    var saved = try cache.save(gpa, now);
    defer saved.deinit(gpa);
    try file.writeAll(saved.expose());
    try file.flush();
}
// --- README:sessions ---

test "documented sessions: a cache kept is found again, and damaged bytes leave it empty" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    const now: std.Io.Timestamp = .fromNanoseconds(1000 * std.time.ns_per_s);
    var first = try cloak.tls.SessionCache.init(gpa, .{});
    defer first.deinit();
    const key: [32]u8 = @splat(1);
    const secret: [32]u8 = @splat(2);
    try std.testing.expect(first.store(.{ .key = &key, .ticket = "ticket", .suite = .aes_128_gcm_sha256, .secret = &secret, .age_add = 0, .received_ms = 0, .expires = 2000, .origin = 0, .auth_expires = 2000, .authenticated = true, .lasting = true }));
    var stored: [512]u8 = undefined;
    var file: std.Io.Writer = .fixed(&stored);
    try keepSessions(gpa, &first, &file, now);
    var second = try cloak.tls.SessionCache.init(gpa, .{});
    defer second.deinit();
    stored[30] ^= 1;
    try restoreSessions(&second, file.buffered(), now);
    try std.testing.expectEqual(@as(usize, 0), second.count());
    stored[30] ^= 1;
    try restoreSessions(&second, file.buffered(), now);
    try std.testing.expectEqual(@as(usize, 1), second.count());
}
