const std = @import("std");
const expect = @import("shakedown").expect;
const suites = @import("Suite.zig");

/// Around every edge GCM and its GHASH have: no block, part of one, whole ones, and the 22, 84 and
/// 328 blocks from which std's GHASH takes 4, 8 and 16 at a time.
const lengths = [_]usize{ 0, 1, 15, 16, 17, 63, 128, 129, 351, 352, 353, 1200, 1343, 1344, 1345, 5247, 5248, 5249, 16384 };
const ad_lengths = [_]usize{ 0, 1, 13, 16, 20, 47, 1400 };

test "an AEAD under a kept key is the AEAD: one key seals and opens every length as a key given each time does" {
    const gpa = std.testing.allocator;
    var random: std.Random.DefaultPrng = .init(0x9001);
    const plain = try gpa.alloc(u8, lengths[lengths.len - 1]);
    defer gpa.free(plain);
    random.random().bytes(plain);
    var ad: [ad_lengths[ad_lengths.len - 1]]u8 = undefined;
    random.random().bytes(&ad);
    const wanted = try gpa.alloc(u8, plain.len);
    defer gpa.free(wanted);
    const sealed = try gpa.alloc(u8, plain.len);
    defer gpa.free(sealed);
    inline for (comptime std.enums.values(suites.Suite13)) |suite| {
        const A = suites.Aead(suite);
        const K = suites.Keyed(suite);
        var key: [A.key_length]u8 = undefined;
        random.random().bytes(&key);
        var kept: K.Key = undefined;
        K.expand(&kept, &key);
        for (lengths) |length| for (ad_lengths) |ad_length| {
            var nonce: [A.nonce_length]u8 = undefined;
            random.random().bytes(&nonce);
            var wanted_tag: [A.tag_length]u8 = undefined;
            A.encrypt(wanted[0..length], &wanted_tag, plain[0..length], ad[0..ad_length], nonce, key);
            var tag: [K.tag_length]u8 = undefined;
            @memcpy(sealed[0..length], plain[0..length]);
            K.seal(&kept, sealed[0..length], &tag, sealed[0..length], ad[0..ad_length], nonce);
            try expect.equalSlices(u8, wanted[0..length], sealed[0..length]);
            try expect.equalSlices(u8, &wanted_tag, &tag);
            try K.open(&kept, sealed[0..length], sealed[0..length], &tag, ad[0..ad_length], nonce);
            try expect.equalSlices(u8, plain[0..length], sealed[0..length]);
        };
    }
}

test "additional data in parts is authenticated as one string" {
    const K = suites.Keyed(.aes_128_gcm_sha256);
    var kept: K.Key = undefined;
    K.expand(&kept, &@splat(0x42));
    const nonce: [K.nonce_length]u8 = @splat(0x24);
    const whole = "a string of forty-one bytes, cut in parts";
    var wanted: [K.tag_length]u8 = undefined;
    K.seal(&kept, &.{}, &wanted, "", whole, nonce);
    for (0..whole.len + 1) |first| for (first..whole.len + 1) |second| {
        var tag: [K.tag_length]u8 = undefined;
        K.authenticate(&kept, &tag, &.{ whole[0..first], whole[first..second], whole[second..] }, "", nonce);
        try expect.equalSlices(u8, &wanted, &tag);
    };
}
