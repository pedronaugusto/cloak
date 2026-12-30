//! What the versions of QUIC differ by in protecting packets: the salt of the Initial keys, the
//! labels keys are derived under, and a Retry packet's key and nonce. RFC 9001 gives them for
//! version 1 and RFC 9369 section 3.3 for version 2, which takes all else from version 1.

/// A version of QUIC, for the keys of its packets. Reading a packet's version field, whose values
/// these are not, and agreeing on a version are the caller's.
pub const Version = enum {
    /// RFC 9000 and RFC 9001.
    v1,
    /// RFC 9369.
    v2,
};

/// One version's values. All of them are printed in its RFC: none is a secret.
pub const Constants = struct {
    initial_salt: [20]u8,
    /// The labels HKDF-Expand-Label derives a packet key, its IV, a header protection key and the
    /// next key phase's secret under.
    key: []const u8,
    iv: []const u8,
    header: []const u8,
    update: []const u8,
    retry_key: [16]u8,
    retry_nonce: [12]u8,
};

pub fn constants(version: Version) *const Constants {
    return switch (version) {
        .v1 => &v1,
        .v2 => &v2,
    };
}

/// RFC 9001 sections 5.1, 5.2, 5.8 and 6.1.
const v1: Constants = .{
    .initial_salt = .{ 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a },
    .key = "quic key",
    .iv = "quic iv",
    .header = "quic hp",
    .update = "quic ku",
    .retry_key = .{ 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e },
    .retry_nonce = .{ 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb },
};

/// RFC 9369 sections 3.3.1 to 3.3.3.
const v2: Constants = .{
    .initial_salt = .{ 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9 },
    .key = "quicv2 key",
    .iv = "quicv2 iv",
    .header = "quicv2 hp",
    .update = "quicv2 ku",
    .retry_key = .{ 0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92 },
    .retry_nonce = .{ 0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a },
};
