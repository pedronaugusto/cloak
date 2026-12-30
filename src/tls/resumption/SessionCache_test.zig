const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const inputs = @import("../../testing/inputs.zig");
const SessionCache = @import("SessionCache.zig");
const Ticket = @import("Ticket.zig");

fn fields(key: *const [32]u8, ticket: []const u8, expires: i64) SessionCache.Fields {
    return .{ .key = key, .ticket = ticket, .suite = .aes_128_gcm_sha256, .secret = &@as([32]u8, @splat(1)), .age_add = 7, .received_ms = 0, .expires = expires, .origin = 0, .auth_expires = expires, .authenticated = true };
}

/// A session of `connection` that permits early data, with `remembered` kept for it.
fn early(connection: u64, remembered: []const u8) !SessionCache.Early {
    return .{ .connection = connection, .alpn = try .fromSlice("h3"), .remembered = try .fromSlice(remembered) };
}

test "session cache: what a connection remembers goes to its own sessions that permit early data, and to no other" {
    var cache = try SessionCache.init(std.testing.allocator, .{});
    defer cache.deinit();
    const first = cache.begin();
    const second = cache.begin();
    try std.testing.expect(first != 0 and second != 0 and first != second);
    for ([_][32]u8{ @splat(1), @splat(2) }, [_]u64{ first, second }) |key, connection| {
        var one = fields(&key, "early", 100);
        one.early = try early(connection, "");
        try std.testing.expect(cache.store(one));
    }
    try std.testing.expect(cache.store(fields(&@splat(3), "none", 100)));
    for ([_][]const u8{ "limits, before the settings came", "limits" }) |bytes| cache.remember(first, &(try Ticket.Remembered.fromSlice(bytes)));
    for ([_][32]u8{ @splat(1), @splat(2) }, [_][]const u8{ "limits", "" }) |key, want| {
        var taken = cache.take(&key, .tls13, 50).?;
        defer taken.release();
        try expect.equalSlices(u8, "h3", taken.entry.early.?.alpn.constItems());
        try expect.equalSlices(u8, want, taken.entry.early.?.remembered.constItems());
    }
    var taken = cache.take(&@splat(3), .tls13, 50).?;
    defer taken.release();
    try std.testing.expect(taken.entry.early == null);
}

test "session cache: a session that permits early data counts its bytes, and is not kept where there is no memory for them" {
    const one = @sizeOf(SessionCache.Entry) + 6;
    var cache = try SessionCache.init(std.testing.allocator, .{ .max_bytes = .fromRaw(one + @sizeOf(SessionCache.Early) - 1) });
    defer cache.deinit();
    var entry = fields(&@splat(1), "ticket", 100);
    try std.testing.expect(cache.store(entry));
    entry.early = try early(1, "limits");
    try std.testing.expect(!cache.store(entry));
    for (1..5) |index| {
        // The slots, then the entry, its ticket and its early data.
        var failing: std.testing.FailingAllocator = .init(std.testing.allocator, .{ .fail_index = index });
        var other = try SessionCache.init(failing.allocator(), .{});
        defer other.deinit();
        try expect.equal(index == 4, other.store(entry));
    }
}

test "session cache: newest first, used once, expired dropped, bounded per key" {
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

test "a session cache whose store sequence is spent keeps no more tickets" {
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

test "session cache bounds entries and bytes and clears" {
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

test "a session cache full of small tickets makes room for the longest one, displacing the oldest" {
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

const gpa = std.testing.allocator;

fn at(seconds: i64) std.Io.Timestamp {
    return .fromNanoseconds(@as(i96, seconds) * std.time.ns_per_s);
}

/// A session of settings another run can name.
fn lasting(key: *const [32]u8, ticket: []const u8, expires: i64) SessionCache.Fields {
    var entry = fields(key, ticket, expires);
    entry.lasting = true;
    return entry;
}

/// Two sessions of one key and one of another, a TLS 1.2 one with every field set, written at 1000.
fn written(allocator: std.mem.Allocator) !@import("aegis").SecretBytes {
    var cache = try SessionCache.init(allocator, .{});
    defer cache.deinit();
    _ = cache.store(lasting(&@splat(1), "one", 5000));
    _ = cache.store(lasting(&@splat(1), "two", 6000));
    _ = cache.store(.{ .key = &@splat(2), .ticket = "older", .version = .tls12, .suite = .ecdhe_ecdsa_aes_256_gcm_sha384, .secret = &@as([48]u8, @splat(9)), .group = .p384, .age_add = 0xfedcba98, .received_ms = 999_123, .expires = 7000, .origin = 900, .auth_expires = 8000, .authenticated = false, .pin = 3, .lasting = true });
    return cache.save(allocator, at(1000));
}

/// `bytes` with the digest of what is now before it.
fn seal(bytes: []u8) void {
    if (bytes.len < 32) return;
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
}

test "saved sessions are read back into another cache, whole and in their order" {
    var bytes = try written(gpa);
    defer bytes.deinit(gpa);
    // The magic, version 2, 1000 seconds and three entries.
    try expect.equalSlices(u8, "cloaksc\x00" ++ "\x00\x02" ++ "\x00\x00\x00\x00\x00\x00\x03\xe8" ++ "\x00\x00\x00\x03", bytes.expose()[0..22]);
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    try cache.load(bytes.expose(), at(1000), .{});
    try expect.equal(@as(usize, 3), cache.count());
    for ([_][]const u8{ "two", "one" }) |ticket| {
        var taken = cache.take(&@splat(1), .tls13, 1000).?;
        defer taken.release();
        try expect.equalSlices(u8, ticket, taken.entry.ticket);
        try expect.equalSlices(u8, &@as([32]u8, @splat(1)), taken.entry.secretBytes());
        try std.testing.expect(taken.entry.authenticated and taken.entry.pin == null);
    }
    var taken = cache.take(&@splat(2), .tls12, 1000).?;
    defer taken.release();
    const entry = taken.entry;
    try expect.equalSlices(u8, "older", entry.ticket);
    try expect.equalSlices(u8, &@as([48]u8, @splat(9)), entry.secretBytes());
    try std.testing.expect(entry.suite == .ecdhe_ecdsa_aes_256_gcm_sha384 and entry.group == .p384 and entry.pin.? == 3 and !entry.authenticated);
    try expect.equal(@as(u32, 0xfedcba98), entry.age_add);
    for ([_]i64{ 999_123, 7000, 900, 8000 }, [_]i64{ entry.received_ms, entry.expires, entry.origin, entry.auth_expires }) |want, got| try expect.equal(want, got);
}

test "a saved session keeps its early data's protocol and bytes, once there are any" {
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    const longest: [Ticket.max_remembered]u8 = @splat(0xcd);
    for ([_][32]u8{ @splat(1), @splat(2), @splat(3) }, [_][]const u8{ "limits", "", &longest }) |key, remembered| {
        var one = lasting(&key, "ticket", 5000);
        one.early = try early(7, remembered);
        try std.testing.expect(cache.store(one));
    }
    var bytes = try cache.save(gpa, at(1000));
    defer bytes.deinit(gpa);
    var next = try SessionCache.init(gpa, .{});
    defer next.deinit();
    try next.load(bytes.expose(), at(1000), .{});
    // No connection of this run is the one it came on.
    next.remember(7, &(try Ticket.Remembered.fromSlice("another's")));
    for ([_][32]u8{ @splat(1), @splat(3) }, [_][]const u8{ "limits", &longest }) |key, want| {
        var taken = next.take(&key, .tls13, 1000).?;
        defer taken.release();
        try expect.equalSlices(u8, "h3", taken.entry.early.?.alpn.constItems());
        try expect.equalSlices(u8, want, taken.entry.early.?.remembered.constItems());
    }
    var taken = next.take(&@splat(2), .tls13, 1000).?;
    defer taken.release();
    try std.testing.expect(taken.entry.early == null);
}

test "saved early data no session has is refused under a good digest" {
    // The first entry is the whole of the file: its flags, then its early data after a ticket of one byte.
    const flags = 22 + 40 + 10 + 32;
    const start = flags + 1 + 2 + 48 + 2 + 1;
    const Edit = struct { at: usize, value: []const u8, remembered: usize = 32 };
    // Each says as many bytes as there are.
    for ([_]Edit{
        .{ .at = start, .value = "\x00\x00\x22" }, // no protocol
        .{ .at = start, .value = "\x22pppppppppppppppppppppppppppppppppp\x00\x00" }, // nothing remembered
        .{ .at = start, .value = "\x01h\x01\x01", .remembered = Ticket.max_remembered }, // more than is kept
        .{ .at = flags, .value = "\x01" }, // not there by the flags
        .{ .at = 22 + 40, .value = "\x03\x03\xc0\x2c" }, // of a TLS 1.2 session
    }) |edit| {
        var cache = try SessionCache.init(gpa, .{});
        defer cache.deinit();
        var one = lasting(&@splat(1), "t", 5000);
        const remembered: [Ticket.max_remembered]u8 = @splat(1);
        one.early = try early(7, remembered[0..edit.remembered]);
        try std.testing.expect(cache.store(one));
        var bytes = try cache.save(gpa, at(1000));
        defer bytes.deinit(gpa);
        try expect.equalSlices(u8, "\x02h3", bytes.expose()[start..][0..3]);
        try expect.equal(start + 5 + edit.remembered + 32, bytes.len());
        @memcpy(bytes.exposeMut()[edit.at..][0..edit.value.len], edit.value);
        seal(bytes.exposeMut());
        var next = try SessionCache.init(gpa, .{});
        defer next.deinit();
        try expect.failure(error.InvalidSessions, next.load(bytes.expose(), at(1000), .{}));
        try expect.equal(@as(usize, 0), next.count());
    }
}

test "sessions are saved while they live and only when another run can name their settings" {
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    _ = cache.store(fields(&@splat(1), "this process's", 5000));
    _ = cache.store(lasting(&@splat(2), "expired", 1000));
    _ = cache.store(lasting(&@splat(3), "short", 1100));
    _ = cache.store(lasting(&@splat(4), "long", 5000));
    var bytes = try cache.save(gpa, at(1000));
    defer bytes.deinit(gpa);
    // Saving takes nothing out.
    try expect.equal(@as(usize, 4), cache.count());
    var next = try SessionCache.init(gpa, .{});
    defer next.deinit();
    try next.load(bytes.expose(), at(1100), .{});
    try expect.equal(@as(usize, 1), next.count());
    var taken = next.take(&@splat(4), .tls13, 1100).?;
    taken.release();
    // What was read may be written again; an empty cache is written and read too.
    var none = try next.save(gpa, at(1100));
    defer none.deinit(gpa);
    try expect.equal(@as(usize, 22 + 32), none.len());
    try next.load(none.expose(), at(1100), .{});
    try expect.equal(@as(usize, 0), next.count());
}

test "saved sessions cut or altered anywhere are refused, and none of them is taken" {
    var bytes = try written(gpa);
    defer bytes.deinit(gpa);
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    for (0..bytes.len()) |len| try expect.failure(error.InvalidSessions, cache.load(bytes.expose()[0..len], at(1000), .{}));
    for (bytes.exposeMut(), 0..) |*byte, i| {
        byte.* ^= 0x40;
        // The version is read first: another's bytes are not this one's to judge.
        try expect.failure(if (i == 8 or i == 9) error.UnsupportedVersion else error.InvalidSessions, cache.load(bytes.expose(), at(1000), .{}));
        byte.* ^= 0x40;
    }
    const longer = try std.mem.concat(gpa, u8, &.{ bytes.expose(), "\x00" });
    defer gpa.free(longer);
    try expect.failure(error.InvalidSessions, cache.load(longer, at(1000), .{}));
    try expect.failure(error.InvalidSessions, cache.load(bytes.expose(), at(1000), .{ .max_bytes = .fromRaw(bytes.len() - 1) }));
    try expect.equal(@as(usize, 0), cache.count());
}

test "saved sessions are refused once too old, and from after now" {
    var bytes = try written(gpa);
    defer bytes.deinit(gpa);
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    try expect.failure(error.StaleSessions, cache.load(bytes.expose(), at(999), .{}));
    try expect.failure(error.StaleSessions, cache.load(bytes.expose(), at(1000 + 24 * 60 * 60 + 1), .{}));
    try expect.failure(error.StaleSessions, cache.load(bytes.expose(), at(1061), .{ .max_age = .fromSeconds(60) }));
    try expect.equal(@as(usize, 0), cache.count());
    try cache.load(bytes.expose(), at(1060), .{ .max_age = .fromSeconds(60) });
    try expect.equal(@as(usize, 3), cache.count());
}

test "saved sessions whose fields no session has are refused under a good digest" {
    // Offsets in the first entry, after the header's 22 bytes: a key of 32 and a sequence of 8.
    const first = 22 + 40;
    const Edit = struct { at: usize, value: []const u8 };
    for ([_]Edit{
        .{ .at = 18, .value = "\xff\xff\xff\xff" }, // more entries than there are bytes
        .{ .at = 18, .value = "\x00\x00\x00\x02" }, // fewer than there are
        .{ .at = first, .value = "\x03\x02" }, // TLS 1.1
        .{ .at = first, .value = "\x03\x03" }, // TLS 1.2 with a TLS 1.3 suite
        .{ .at = first + 2, .value = "\x13\x05" }, // TLS_AES_128_CCM_8_SHA256
        .{ .at = first + 4, .value = "\x00\x00" }, // no group
        .{ .at = first + 10, .value = "\x80" }, // received before the epoch
        .{ .at = first + 10 + 32, .value = "\x09" }, // a flag no version sets
        .{ .at = first + 10 + 34, .value = "\x01" }, // a pin the flags say is not there
        .{ .at = first + 10 + 35 + 48, .value = "\x00\x00" }, // no ticket
        .{ .at = first + 10 + 35 + 48, .value = "\xff\xff" }, // one past the end
    }) |edit| {
        var bytes = try written(gpa);
        defer bytes.deinit(gpa);
        @memcpy(bytes.exposeMut()[edit.at..][0..edit.value.len], edit.value);
        seal(bytes.exposeMut());
        var cache = try SessionCache.init(gpa, .{});
        defer cache.deinit();
        try expect.failure(error.InvalidSessions, cache.load(bytes.expose(), at(1000), .{}));
        try expect.equal(@as(usize, 0), cache.count());
    }
}

test "loaded sessions keep to the bounds of the cache they go into" {
    var bytes = try written(gpa);
    defer bytes.deinit(gpa);
    var cache = try SessionCache.init(gpa, .{ .max_entries = .fromRaw(2), .per_key = .fromRaw(1) });
    defer cache.deinit();
    try cache.load(bytes.expose(), at(1000), .{});
    try expect.equal(@as(usize, 2), cache.count());
    var taken = cache.take(&@splat(1), .tls13, 1000).?;
    defer taken.release();
    try expect.equalSlices(u8, "two", taken.entry.ticket);
}

test "saving and loading sessions release what they took, whichever allocation fails" {
    var bytes = try written(gpa);
    defer bytes.deinit(gpa);
    // A cache drops a ticket there is no memory for, so the saver and the reader are run apart from
    // the stores before them.
    var full = try SessionCache.init(gpa, .{});
    defer full.deinit();
    try full.load(bytes.expose(), at(1000), .{});
    var no_resize = shakedown.alloc.NoResize.init(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), saveOnce, .{&full});
    for (0..8) |index| {
        var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = index });
        var cache = SessionCache.init(failing.allocator(), .{}) catch |err| switch (err) {
            error.OutOfMemory => continue,
            error.InvalidOptions => return err,
        };
        defer cache.deinit();
        cache.load(bytes.expose(), at(1000), .{}) catch |err| {
            try expect.equal(error.OutOfMemory, err);
            try expect.equal(@as(usize, 0), cache.count());
        };
    }
}

fn saveOnce(allocator: std.mem.Allocator, cache: *SessionCache) !void {
    var bytes = try cache.save(allocator, at(1000));
    bytes.deinit(allocator);
}

test "fuzz saved sessions: any bytes load whole or not at all" {
    try shakedown.check(gpa, {}, loadsAny, .{ .cases = 64 });
}

fn loadsAny(_: void, case: *shakedown.Case) !void {
    var seed = try written(gpa);
    defer seed.deinit(gpa);
    var quic = try SessionCache.init(gpa, .{});
    defer quic.deinit();
    var one = lasting(&@splat(1), "ticket", 5000);
    one.early = try early(1, "limits");
    try std.testing.expect(quic.store(one));
    var with_early = try quic.save(gpa, at(1000));
    defer with_early.deinit(gpa);
    var buffer: [2048]u8 = undefined;
    const bytes = inputs.draw(case, &buffer, &.{ seed.expose(), with_early.expose() }, 256);
    // Most reach the entries only under a digest of what they now are.
    if (shakedown.gen.boolean(case.source)) seal(bytes);
    var cache = try SessionCache.init(gpa, .{});
    defer cache.deinit();
    cache.load(bytes, at(1000), .{}) catch |err| {
        try std.testing.expect(err != error.OutOfMemory);
        return expect.equal(@as(usize, 0), cache.count());
    };
    // What was taken can be written and read again.
    var again = try cache.save(gpa, at(1000));
    defer again.deinit(gpa);
    var next = try SessionCache.init(gpa, .{});
    defer next.deinit();
    try next.load(again.expose(), at(1000), .{});
    try expect.equal(cache.count(), next.count());
}
