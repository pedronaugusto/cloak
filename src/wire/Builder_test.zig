const std = @import("std");
const expect = @import("shakedown").expect;
const Builder = @import("Builder.zig");
const Der = @import("Der.zig");

test "DER builder writes short and long lengths, minimal integers and named bits" {
    const gpa = std.testing.allocator;
    var b = Builder.init(gpa);
    defer b.deinit();
    const outer = try b.open(0x30);
    try b.small(0);
    try b.small(127);
    try b.small(128);
    try b.unsigned(&.{ 0, 0, 0x80, 1 });
    try b.boolean(true);
    try b.namedBits((1 << 0) | (1 << 5)); // digitalSignature, keyCertSign
    try b.namedBits(1 << 0);
    try b.namedBits(1 << 8);
    const long = try b.open(0x04);
    for (0..300) |_| try b.raw("x");
    try b.close(long);
    try b.close(outer);
    const der = try b.toOwnedSlice();
    defer gpa.free(der);
    var r = (try Der.single(der, 0x30)).reader();
    try expect.equalSlices(u8, "\x02\x01\x00", (try r.next()).encoded);
    try expect.equalSlices(u8, "\x02\x01\x7f", (try r.next()).encoded);
    try expect.equalSlices(u8, "\x02\x02\x00\x80", (try r.next()).encoded);
    try expect.equalSlices(u8, "\x02\x03\x00\x80\x01", (try r.next()).encoded);
    try expect.equalSlices(u8, "\x01\x01\xff", (try r.next()).encoded);
    try expect.equalSlices(u8, "\x03\x02\x02\x84", (try r.next()).encoded);
    try expect.equalSlices(u8, "\x03\x02\x07\x80", (try r.next()).encoded);
    try expect.equalSlices(u8, "\x03\x03\x07\x00\x80", (try r.next()).encoded);
    const string = try r.next();
    try expect.equal(300, string.value.len);
    try expect.equalSlices(u8, "\x04\x82\x01\x2c", string.encoded[0..4]);
    try r.finish();
    try Der.validate(der, .{});
}

test "a SET OF is written in the order of its elements' encodings" {
    const gpa = std.testing.allocator;
    var b = Builder.init(gpa);
    defer b.deinit();
    const set = try b.open(0x31);
    for ([_][]const u8{ "bb", "c", "ba", "bb" }) |text| try b.element(0x04, text);
    try b.boolean(true);
    try b.closeSetOf(set);
    try expect.equalSlices(u8, "\x31\x12" ++ "\x01\x01\xff" ++ "\x04\x01c" ++ "\x04\x02ba" ++ "\x04\x02bb" ++ "\x04\x02bb", b.written());
    const empty = try b.open(0x31);
    try b.closeSetOf(empty);
    try std.testing.expect(std.mem.endsWith(u8, b.written(), "\x31\x00"));
}
