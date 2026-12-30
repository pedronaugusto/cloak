const std = @import("std");
const expect = @import("shakedown").expect;
const Labels = @import("../crypto/Labels.zig");
const Keyed = @import("../crypto/Keyed.zig");
const Version = @import("version.zig").Version;
const retry = @import("retry.zig");

/// A Retry packet, its token "token" and its tag, in answer to the Initial packet of the same
/// appendix, which carries `sample_id`: RFC 9001 appendix A.4, and RFC 9369 appendix A.4.
fn sampleOf(version: Version) *const [36]u8 {
    return switch (version) {
        .v1 => "\xff\x00\x00\x00\x01\x00\x08\xf0\x67\xa5\x50\x2a\x42\x62\xb5token" ++
            "\x04\xa2\x65\xba\x2e\xff\x4d\x82\x90\x58\xfb\x3f\x0f\x24\x96\xba",
        .v2 => "\xcf\x6b\x33\x43\xcf\x00\x08\xf0\x67\xa5\x50\x2a\x42\x62\xb5token" ++
            "\xc8\x64\x6c\xe8\xbf\xe3\x39\x52\xd9\x55\x54\x36\x65\xdc\xc7\xb6",
    };
}
const sample_id = "\x83\x94\xc8\xf0\x3e\x51\x57\x08";

test "RFC 9001 A.4 and RFC 9369 A.4: a Retry packet's tag, made and checked" {
    for (std.enums.values(Version)) |version| {
        const sample = sampleOf(version);
        const length = sample.len - 16;
        try expect.equalSlices(u8, sample[length..], &try retry.tag(version, sample_id, sample[0..length]));
        try retry.check(version, sample_id, sample);
    }
}

test "each bit of a Retry packet and of the connection id it answers counts" {
    for (std.enums.values(Version)) |version| {
        const sample = sampleOf(version);
        for (0..8 * sample.len) |bit| {
            var bad = sample.*;
            bad[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            try expect.failure(error.AuthenticationFailed, retry.check(version, sample_id, &bad));
        }
        for (0..8 * sample_id.len) |bit| {
            var bad = sample_id.*;
            bad[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            try expect.failure(error.AuthenticationFailed, retry.check(version, &bad, sample));
        }
        try expect.failure(error.AuthenticationFailed, retry.check(version, sample_id[0..7], sample));
        for (0..sample.len) |length| try expect.failure(error.AuthenticationFailed, retry.check(version, sample_id, sample[0..length]));
    }
}

test "one version's Retry tag is not the other's" {
    try expect.failure(error.AuthenticationFailed, retry.check(.v2, sample_id, sampleOf(.v1)));
    try expect.failure(error.AuthenticationFailed, retry.check(.v1, sample_id, sampleOf(.v2)));
}

test "a Retry tag covers the connection id's length, takes every id QUIC has and refuses a longer one" {
    const id: [21]u8 = @splat(0x1d);
    for (std.enums.values(Version)) |version| {
        for (0..21) |length| {
            var packet: [64]u8 = @splat(0xf0);
            packet[48..].* = try retry.tag(version, id[0..length], packet[0..48]);
            try retry.check(version, id[0..length], &packet);
        }
        try expect.failure(error.InvalidConnectionId, retry.tag(version, &id, sampleOf(version)));
        try expect.failure(error.InvalidConnectionId, retry.check(version, &id, sampleOf(version)));
        // A byte moved from the id to the packet is another packet.
        const one = try retry.tag(version, "ab", "cd");
        const other = try retry.tag(version, "a", "bcd");
        try std.testing.expect(!std.mem.eql(u8, &one, &other));
    }
}

/// The secret RFC 9001 section 5.8 gives, and the one RFC 9369 section 3.3.3 does.
fn secretOf(version: Version) *const [32]u8 {
    return switch (version) {
        .v1 => &.{
            0xd9, 0xc9, 0x94, 0x3e, 0x61, 0x01, 0xfd, 0x20, 0x00, 0x21, 0x50, 0x6b, 0xcc, 0x02, 0x81, 0x4c,
            0x73, 0x03, 0x0f, 0x25, 0xc7, 0x9d, 0x71, 0xce, 0x87, 0x6e, 0xca, 0x87, 0x6e, 0x6f, 0xca, 0x8e,
        },
        .v2 => &.{
            0xc4, 0xdd, 0x24, 0x84, 0xd6, 0x81, 0xae, 0xfa, 0x4f, 0xf4, 0xd6, 0x9c, 0x2c, 0x20, 0x29, 0x99,
            0x84, 0xa7, 0x65, 0xa5, 0xd3, 0xc3, 0x19, 0x82, 0xf3, 0x8f, 0xc7, 0x41, 0x62, 0x15, 0x5e, 0x9f,
        },
    };
}

fn labelsOf(version: Version) [2][]const u8 {
    return switch (version) {
        .v1 => .{ "quic key", "quic iv" },
        .v2 => .{ "quicv2 key", "quicv2 iv" },
    };
}

test "each version's Retry key and nonce are what the secret its RFC gives makes" {
    const Hash = std.crypto.hash.sha2.Sha256;
    for (std.enums.values(Version)) |version| {
        const labels = labelsOf(version);
        var key: [16]u8 = undefined;
        Labels.derive(Hash, .tls13, &key, secretOf(version), labels[0], "");
        var nonce: [12]u8 = undefined;
        Labels.derive(Hash, .tls13, &nonce, secretOf(version), labels[1], "");
        var kept: Keyed.Aes128Gcm.Key = undefined;
        Keyed.Aes128Gcm.expand(&kept, &key);
        var wanted: [16]u8 = undefined;
        Keyed.Aes128Gcm.seal(&kept, &.{}, &wanted, "", "\x02ab" ++ "cd", nonce);
        try expect.equalSlices(u8, &wanted, &try retry.tag(version, "ab", "cd"));
    }
}
