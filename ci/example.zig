const std = @import("std");
const cloak = @import("cloak");

// --- README:usage ---
pub fn authenticate(
    gpa: std.mem.Allocator,
    roots: []const []const u8,
    chain: []const []const u8,
    name: []const u8,
    time: std.Io.Timestamp,
) !cloak.types.Verification {
    @setRuntimeSafety(true);
    var trust = cloak.Trust.init(gpa);
    defer trust.deinit();
    for (roots) |der| try trust.addDer(der, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    return snapshot.verify(gpa, .{ .chain = chain, .time = time, .identity = .{ .dns = name } });
}
// --- README:usage ---

test "documented verifier authenticates the selected path and rejects the wrong name" {
    @setRuntimeSafety(true);
    const time: std.Io.Timestamp = .fromNanoseconds(@as(i96, try std.fmt.parseInt(i64, @embedFile("data/time.txt"), 10)) * std.time.ns_per_s);
    const roots = &.{@embedFile("data/anchor.der")};
    const chain = &.{@embedFile("data/leaf.der")};
    var receipt = try authenticate(std.testing.allocator, roots, chain, "example.com", time);
    defer receipt.deinit();
    try std.testing.expect(receipt.authenticated);
    try std.testing.expectEqual(@as(usize, 2), receipt.path.len);
    const rejected = authenticate(std.testing.allocator, roots, chain, "other.example", time);
    if (rejected) |owned| {
        var unexpected = owned;
        unexpected.deinit();
        return error.TestUnexpectedResult;
    } else |_| {}
}
