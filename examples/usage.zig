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
