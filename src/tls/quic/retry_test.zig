const std = @import("std");
const expect = @import("shakedown").expect;
const Labels = @import("../crypto/Labels.zig");
const Keyed = @import("../crypto/Keyed.zig");
const retry = @import("retry.zig");

/// RFC 9001 appendix A.4: a Retry packet, its token "token" and its tag, in answer to the Initial
/// packet of appendix A.2.
const sample = "\xff\x00\x00\x00\x01\x00\x08\xf0\x67\xa5\x50\x2a\x42\x62\xb5token" ++
    "\x04\xa2\x65\xba\x2e\xff\x4d\x82\x90\x58\xfb\x3f\x0f\x24\x96\xba";
const sample_id = "\x83\x94\xc8\xf0\x3e\x51\x57\x08";

test "RFC 9001 A.4: a Retry packet's tag, made and checked" {
    const length = sample.len - 16;
    try expect.equalSlices(u8, sample[length..], &try retry.tag(sample_id, sample[0..length]));
    try retry.check(sample_id, sample);
}

test "each bit of a Retry packet and of the connection id it answers counts" {
    for (0..8 * sample.len) |bit| {
        var bad = sample.*;
        bad[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try expect.failure(error.AuthenticationFailed, retry.check(sample_id, &bad));
    }
    for (0..8 * sample_id.len) |bit| {
        var bad = sample_id.*;
        bad[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try expect.failure(error.AuthenticationFailed, retry.check(&bad, sample));
    }
    try expect.failure(error.AuthenticationFailed, retry.check(sample_id[0..7], sample));
    for (0..sample.len) |length| try expect.failure(error.AuthenticationFailed, retry.check(sample_id, sample[0..length]));
}

test "a Retry tag covers the connection id's length, takes every id of QUIC version 1 and refuses a longer one" {
    const id: [21]u8 = @splat(0x1d);
    for (0..21) |length| {
        var packet: [64]u8 = @splat(0xf0);
        packet[48..].* = try retry.tag(id[0..length], packet[0..48]);
        try retry.check(id[0..length], &packet);
    }
    try expect.failure(error.InvalidConnectionId, retry.tag(&id, sample));
    try expect.failure(error.InvalidConnectionId, retry.check(&id, sample));
    // A byte moved from the id to the packet is another packet.
    const one = try retry.tag("ab", "cd");
    const other = try retry.tag("a", "bcd");
    try std.testing.expect(!std.mem.eql(u8, &one, &other));
}

test "the Retry key and nonce are what the secret of RFC 9001 section 5.8 makes" {
    const secret = [32]u8{
        0xd9, 0xc9, 0x94, 0x3e, 0x61, 0x01, 0xfd, 0x20, 0x00, 0x21, 0x50, 0x6b, 0xcc, 0x02, 0x81, 0x4c,
        0x73, 0x03, 0x0f, 0x25, 0xc7, 0x9d, 0x71, 0xce, 0x87, 0x6e, 0xca, 0x87, 0x6e, 0x6f, 0xca, 0x8e,
    };
    const Hash = std.crypto.hash.sha2.Sha256;
    var key: [16]u8 = undefined;
    Labels.derive(Hash, .tls13, &key, &secret, "quic key", "");
    var nonce: [12]u8 = undefined;
    Labels.derive(Hash, .tls13, &nonce, &secret, "quic iv", "");
    var kept: Keyed.Aes128Gcm.Key = undefined;
    Keyed.Aes128Gcm.expand(&kept, &key);
    var wanted: [16]u8 = undefined;
    Keyed.Aes128Gcm.seal(&kept, &.{}, &wanted, "", "\x02ab" ++ "cd", nonce);
    try expect.equalSlices(u8, &wanted, &try retry.tag("ab", "cd"));
}
