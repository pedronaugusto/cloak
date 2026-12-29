const std = @import("std");
const expect = @import("shakedown").expect;
const Secret = @import("aegis").Secret;
const Base64 = @import("Base64.zig");
const shakedown = @import("shakedown");

test "F06 catalogue_key_import_failure_and_kdf_budget (Base64: every character matches the standard decoder)" {
    @setRuntimeSafety(true);
    var source: [4]u8 = @splat('A');
    for (0..4) |position| {
        for (0..256) |byte| {
            source = @splat('A');
            source[position] = @intCast(byte); // exhaustive byte loop is below 256
            try compare(&source);
        }
    }
    for ([_][]const u8{ "", "AA==", "AAA=", "AAAA", "AB==", "AAB=", "A===", "====", "AA=A", "AA==AAAA", "AAAAAA==", "AAAAAAA=", "A", "AA", "AAA" }) |source_text| try compare(source_text);
}
fn compare(source: []const u8) !void {
    @setRuntimeSafety(true);
    var standard: [12]u8 = @splat(0);
    var owned: [12]u8 = @splat(0xa5);
    const a_size = std.base64.standard.Decoder.calcSizeForSlice(source) catch {
        try expect.failure(error.InvalidBase64, Base64.size(source));
        return;
    };
    const b_size = try Base64.size(source);
    try expect.equal(a_size, b_size);
    if (std.base64.standard.Decoder.decode(standard[0..a_size], source)) |_| {
        try Base64.decode(owned[0..b_size], source);
        try std.testing.expect(std.mem.eql(u8, standard[0..a_size], owned[0..b_size]));
    } else |_| {
        try expect.failure(error.InvalidBase64, Base64.decode(owned[0..b_size], source));
        try std.testing.expect(std.mem.allEqual(u8, owned[0..b_size], 0));
    }
}

test "F06 catalogue_key_import_failure_and_kdf_budget (Base64: byte round trip and erasure)" {
    @setRuntimeSafety(true);
    var input: [256]u8 = undefined;
    for (&input, 0..) |*byte, i| byte.* = @intCast(i); // array positions cover exactly the byte range
    var encoded: [344]u8 = undefined;
    var output: [256]u8 = undefined;
    for (0..input.len + 1) |len| {
        const text = std.base64.standard.Encoder.encode(&encoded, input[0..len]);
        try expect.equal(len, try Base64.size(text));
        try Base64.decode(output[0..len], text);
        try std.testing.expect(std.mem.eql(u8, input[0..len], output[0..len]));
    }
    // A refused decode leaves its output to the caller's owner, which erases it.
    var owner: Secret([256]u8) = .init(@splat(0xa5));
    try expect.failure(error.InvalidBase64, Base64.decode(owner.exposeMut(), "AA=="));
    owner.deinit();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&owner), 0));
}

test "Base64 is written as RFC 4648 says, and as the standard encoder writes it" {
    @setRuntimeSafety(true);
    var ours: [88]u8 = undefined;
    // Section 10's vectors.
    for ([_][2][]const u8{ .{ "", "" }, .{ "f", "Zg==" }, .{ "fo", "Zm8=" }, .{ "foo", "Zm9v" }, .{ "foob", "Zm9vYg==" }, .{ "fooba", "Zm9vYmE=" }, .{ "foobar", "Zm9vYmFy" } }) |vector| {
        try std.testing.expectEqualStrings(vector[1], Base64.encode(&ours, vector[0]));
    }
    // Every sextet in each of a group's four places: section 4's alphabet, in its order.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (alphabet, 0..) |wanted, i| {
        const value: u24 = @intCast(i); // the alphabet has 64 characters
        var group: [3]u8 = undefined;
        std.mem.writeInt(u24, &group, value * 0x041041, .big);
        try std.testing.expect(std.mem.allEqual(u8, Base64.encode(&ours, &group), wanted));
    }
    // Every length to past a line's 48 bytes, each byte value among them.
    var input: [64]u8 = undefined;
    var theirs: [88]u8 = undefined;
    for (0..4) |quarter| {
        for (&input, 0..) |*byte, i| byte.* = @intCast(quarter * input.len + i); // below 256
        for (0..input.len + 1) |len| {
            try std.testing.expectEqualStrings(std.base64.standard.Encoder.encode(&theirs, input[0..len]), Base64.encode(&ours, input[0..len]));
        }
    }
}

test "F06 catalogue_key_import_failure_and_kdf_budget (Base64: generated round trip)" {
    @setRuntimeSafety(true);
    try shakedown.check(std.testing.allocator, {}, roundtrip, .{ .cases = 1024, .seed = 0xc1b640 });
}
fn roundtrip(_: void, case: *shakedown.Case) !void {
    @setRuntimeSafety(true);
    var input: [1024]u8 = undefined;
    const len = shakedown.gen.intRange(case.source, usize, 0, input.len);
    for (input[0..len]) |*byte| byte.* = shakedown.gen.int(case.source, u8);
    var encoded: [1368]u8 = undefined;
    var output: [1024]u8 = undefined;
    const text = std.base64.standard.Encoder.encode(&encoded, input[0..len]);
    try Base64.decode(output[0..len], text);
    try std.testing.expect(std.mem.eql(u8, input[0..len], output[0..len]));
}
