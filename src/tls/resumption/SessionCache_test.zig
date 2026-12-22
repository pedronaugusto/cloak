const std = @import("std");
const expect = @import("shakedown").expect;
const SessionCache = @import("SessionCache.zig");

fn fields(key: *const [32]u8, ticket: []const u8, expires: i64) SessionCache.Fields {
    return .{ .key = key, .ticket = ticket, .suite = .aes_128_gcm_sha256, .secret = &@as([32]u8, @splat(1)), .age_add = 7, .received_ms = 0, .expires = expires, .origin = 0, .auth_expires = expires, .authenticated = true };
}

test "C5 session cache: newest first, used once, expired dropped, bounded per key" {
    var cache = try SessionCache.init(std.testing.allocator, .{ .per_key = .fromRaw(2) });
    defer cache.deinit();
    const a: [32]u8 = @splat(1);
    const b: [32]u8 = @splat(2);
    _ = cache.store(fields(&a, "one", 100));
    _ = cache.store(fields(&a, "two", 100));
    _ = cache.store(fields(&a, "three", 100));
    _ = cache.store(fields(&b, "other", 100));
    try expect.equal(@as(usize, 3), cache.count());
    var taken = cache.take(&a, .tls13, 50).?;
    try expect.equalSlices(u8, "three", taken.entry.ticket);
    taken.release();
    taken = cache.take(&a, .tls13, 50).?;
    try expect.equalSlices(u8, "two", taken.entry.ticket);
    taken.release();
    try std.testing.expect(cache.take(&a, .tls13, 50) == null);
    try std.testing.expect(cache.take(&b, .tls13, 100) == null); // expired, and dropped
    try expect.equal(@as(usize, 0), cache.count());
}

test "C5 a session cache whose store sequence is spent keeps no more tickets" {
    var cache = try SessionCache.init(std.testing.allocator, .{});
    defer cache.deinit();
    const a: [32]u8 = @splat(1);
    _ = cache.store(fields(&a, "one", 100));
    {
        var guard = cache.table.acquire();
        defer guard.deinit();
        guard.value().sequence = std.math.maxInt(u64);
    }
    _ = cache.store(fields(&a, "two", 100));
    try expect.equal(@as(usize, 1), cache.count());
    var taken = cache.take(&a, .tls13, 50).?;
    defer taken.release();
    try expect.equalSlices(u8, "one", taken.entry.ticket);
}

test "C5 session cache bounds entries and bytes and clears" {
    var cache = try SessionCache.init(std.testing.allocator, .{ .max_entries = .fromRaw(3), .per_key = .fromRaw(4) });
    defer cache.deinit();
    var key: [32]u8 = @splat(0);
    for (0..10) |i| {
        key[0] = @intCast(i);
        _ = cache.store(fields(&key, "ticket", 100));
    }
    try expect.equal(@as(usize, 3), cache.count());
    key[0] = 0;
    try std.testing.expect(cache.take(&key, .tls13, 0) == null);
    key[0] = 9;
    var newest = cache.take(&key, .tls13, 0).?;
    newest.release();
    try std.testing.expect(!cache.store(fields(&key, "", 100)));
    var long: [SessionCache.max_ticket + 1]u8 = @splat(1);
    try std.testing.expect(!cache.store(fields(&key, &long, 100)));
    cache.clear();
    try expect.equal(@as(usize, 0), cache.count());
    var small = try SessionCache.init(std.testing.allocator, .{ .max_bytes = .fromRaw(@sizeOf(SessionCache.Entry) + 100) });
    defer small.deinit();
    _ = small.store(fields(&key, &(@as([60]u8, @splat(2))), 100));
    _ = small.store(fields(&key, &(@as([60]u8, @splat(3))), 100));
    try expect.equal(@as(usize, 1), small.count());
}

test "C5 a session cache full of small tickets makes room for the longest one, displacing the oldest" {
    // Room for the longest ticket and little more, full of the shortest: every one it displaces
    // gives back little more than an entry's own record.
    const bytes = 2 * (@sizeOf(SessionCache.Entry) + SessionCache.max_ticket);
    var cache = try SessionCache.init(std.testing.allocator, .{ .max_entries = .fromRaw(4096), .max_bytes = .fromRaw(bytes) });
    defer cache.deinit();
    var key: [32]u8 = @splat(0);
    const small = bytes / (@sizeOf(SessionCache.Entry) + 1);
    for (0..small) |i| {
        std.mem.writeInt(u32, key[0..4], @intCast(i), .big);
        try std.testing.expect(cache.store(fields(&key, "t", 100)));
    }
    try expect.equal(small, cache.count());
    const newest = key;
    const long: [SessionCache.max_ticket]u8 = @splat(7);
    const large: [32]u8 = @splat(0xff);
    try std.testing.expect(cache.store(fields(&large, &long, 100)));
    // The oldest made the room, the newest are still there, and the byte bound holds.
    try std.testing.expect(small - cache.count() > 16);
    std.mem.writeInt(u32, key[0..4], 0, .big);
    try std.testing.expect(cache.take(&key, .tls13, 0) == null);
    var kept = cache.take(&newest, .tls13, 0).?;
    kept.release();
    var taken = cache.take(&large, .tls13, 0).?;
    defer taken.release();
    try expect.equalSlices(u8, &long, taken.entry.ticket);
}
