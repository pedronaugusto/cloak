const std = @import("std");
const expect = @import("shakedown").expect;
const Offer = @import("Offer.zig");
const Hello = @import("Hello.zig");

test "an offer's lists are read in order, unknown code points among them" {
    // GREASE (RFC 8701), ecdsa_secp256r1_sha256, ed25519.
    var schemes: Offer.List(Hello.SignatureScheme) = .{ .rest = "\x0a\x0a\x04\x03\x08\x07" };
    try std.testing.expect(schemes.contains(.ed25519));
    try std.testing.expect(!schemes.contains(.ecdsa_p384_sha384));
    try expect.equal(@as(u16, 0x0a0a), @backingInt(schemes.next().?));
    try expect.equal(Hello.SignatureScheme.ecdsa_p256_sha256, schemes.next().?);
    // What was read is not looked at again.
    try std.testing.expect(!schemes.contains(.ecdsa_p256_sha256));
    try expect.equal(Hello.SignatureScheme.ed25519, schemes.next().?);
    try std.testing.expect(schemes.next() == null);
}

test "an offer's protocols are read in order, and compared whole" {
    var protocols: Offer.Protocols = .{ .rest = "\x02h2\x08http/1.1" };
    try std.testing.expect(protocols.contains("http/1.1"));
    try std.testing.expect(!protocols.contains("http/1"));
    try expect.equalSlices(u8, "h2", protocols.next().?);
    try expect.equalSlices(u8, "http/1.1", protocols.next().?);
    try std.testing.expect(protocols.next() == null);
}
