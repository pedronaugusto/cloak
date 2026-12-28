//! The README's examples of files, choices and kept sessions, compiled and run against the public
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
