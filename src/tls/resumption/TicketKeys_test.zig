const std = @import("std");
const expect = @import("shakedown").expect;
const TicketKeys = @import("TicketKeys.zig");
const types = @import("../../certificates.zig").types;

fn at(s: i64) std.Io.Timestamp {
    return types.RealSeconds.fromRaw(s).toTimestamp();
}

test "C5 ticket keys: rotation stops the old key issuing and keeps it opening until its tickets expire" {
    var keys = try TicketKeys.init(std.testing.allocator, .{ .lifetime = .fromSeconds(100), .rotation = .fromSeconds(10) });
    defer keys.deinit();
    try std.testing.expect(keys.acquire() == null);
    const first: [32]u8 = @splat(1);
    const second: [32]u8 = @splat(2);
    try keys.rotate(&first, at(1000));
    var snapshot = keys.acquire().?;
    const first_id = snapshot.ring().keys[0].id;
    try std.testing.expect(snapshot.ring().issuing(1000) != null);
    try std.testing.expect(snapshot.ring().issuing(1010) == null); // a forgotten rotation issues nothing
    try std.testing.expect(snapshot.ring().find(&first_id, 1109) != null);
    try std.testing.expect(snapshot.ring().find(&first_id, 1110) == null);
    snapshot.release();
    try keys.rotate(&second, at(1005));
    snapshot = keys.acquire().?;
    defer snapshot.release();
    const ring = snapshot.ring();
    try expect.equal(@as(usize, 2), ring.count);
    try std.testing.expect(!std.mem.eql(u8, &ring.issuing(1005).?.id, &first_id));
    // The first key stopped issuing at 1005; its last ticket expires a lifetime later.
    try std.testing.expect(ring.find(&first_id, 1104) != null);
    try std.testing.expect(ring.find(&first_id, 1105) == null);
}

test "C5 ticket keys refuse missing, repeated and out-of-range material and options" {
    try expect.failure(error.InvalidOptions, TicketKeys.init(std.testing.allocator, .{ .lifetime = .fromSeconds(8 * 24 * 3600) }));
    try expect.failure(error.InvalidOptions, TicketKeys.init(std.testing.allocator, .{ .rotation = .fromSeconds(0) }));
    var keys = try TicketKeys.init(std.testing.allocator, .{});
    defer keys.deinit();
    try expect.failure(error.InvalidKey, keys.rotate(&@as([32]u8, @splat(0)), at(1)));
    try keys.rotate(&@as([32]u8, @splat(7)), at(1));
    try expect.failure(error.DuplicateKey, keys.rotate(&@as([32]u8, @splat(7)), at(2)));
}

test "C5 ticket keys: seven days at six hours: the first key opens after ten rotations" {
    const hour = 3600;
    var keys = try TicketKeys.init(std.testing.allocator, .{ .lifetime = .fromSeconds(7 * 24 * hour), .rotation = .fromSeconds(6 * hour) });
    defer keys.deinit();
    var material: [32]u8 = @splat(1);
    try keys.rotate(&material, at(0));
    const first_id = id: {
        var snapshot = keys.acquire().?;
        defer snapshot.release();
        break :id snapshot.ring().keys[0].id;
    };
    // The first key's last ticket is issued as the second key is installed, and lives seven days.
    const last = 6 * hour + 7 * 24 * hour;
    for (1..30) |i| {
        material[0] = @intCast(i + 1);
        const now: i64 = @intCast(i * 6 * hour);
        try keys.rotate(&material, at(now));
        var snapshot = keys.acquire().?;
        defer snapshot.release();
        try expect.equal(now < last, snapshot.ring().find(&first_id, now) != null);
        // The ring is at its fullest one rotation before the first key goes, and no fuller after.
        try expect.equal(@as(usize, @min(i + 1, 29)), snapshot.ring().count);
    }
}

test "C5 ticket keys: a pair needing 33 keys is refused" {
    const gpa = std.testing.allocator;
    // Thirty-one rotations and the issuing key fill the ring; a second more needs one more key.
    var fits = try TicketKeys.init(gpa, .{ .lifetime = .fromSeconds(3100), .rotation = .fromSeconds(100) });
    fits.deinit();
    try expect.failure(error.InvalidOptions, TicketKeys.init(gpa, .{ .lifetime = .fromSeconds(3101), .rotation = .fromSeconds(100) }));
    try expect.failure(error.InvalidOptions, TicketKeys.init(gpa, .{ .rotation = .fromSeconds(1) }));
}

test "C5 ticket keys drop keys past their tickets, and the oldest of more than the ring holds" {
    var keys = try TicketKeys.init(std.testing.allocator, .{ .lifetime = .fromSeconds(1000), .rotation = .fromSeconds(100) });
    defer keys.deinit();
    var material: [32]u8 = @splat(0);
    // Installed a second apart, a hundredth of the rotation: more keys than the ring holds.
    for (0..TicketKeys.max_keys + 8) |i| {
        material[0] = @intCast(i + 1);
        try keys.rotate(&material, at(@intCast(i)));
    }
    var snapshot = keys.acquire().?;
    defer snapshot.release();
    try expect.equal(@as(usize, TicketKeys.max_keys), snapshot.ring().count);
    material[0] = 255;
    try keys.rotate(&material, at(5000));
    var later = keys.acquire().?;
    defer later.release();
    try expect.equal(@as(usize, 1), later.ring().count);
}
