const std = @import("std");
const aegis = @import("aegis");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const ReplayGuard = @import("ReplayGuard.zig");

const gpa = std.testing.allocator;
/// When every guard here starts, in milliseconds, and the window it has.
const start: i64 = 1_000_000;
const window: i64 = 10_000;
/// A moment by which a guard has stood for a whole window, whatever a message's age says.
const settled: i64 = start + 2 * window;

fn random(seed: u8) [32]u8 {
    var bytes: [32]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = seed +% @as(u8, @intCast(i));
    return bytes;
}

fn guardOf(entries: usize) !ReplayGuard {
    return ReplayGuard.init(gpa, .{ .max_entries = .fromRaw(entries) }, &random(1), ReplayGuard.Moment.fromRaw(start).toTimestamp());
}

fn proofOf(n: u32) [ReplayGuard.proof_length]u8 {
    var proof: [ReplayGuard.proof_length]u8 = @splat(0x5a);
    std.mem.writeInt(u32, proof[0..4], n, .big);
    return proof;
}

/// Message `n`, sent at `sent` by its ticket's age and judged at `now`, with a ticket of this guard's.
fn claimOf(guard: *const ReplayGuard, n: u32, sent: i64, now: i64) ReplayGuard.Claim {
    return .{ .mark = guard.mark, .issued = .fromRaw(start), .age = .fromRaw(sent - start), .proof = proofOf(n), .now = .fromRaw(now) };
}

test "a guard admits a first message once, however often it comes again" {
    var guard = try guardOf(64);
    defer guard.deinit();
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 1, settled, settled)));
    for ([_]i64{ 0, 1, 100, window - 1, window }) |later| try expect.equal(.repeated, guard.admit(&claimOf(&guard, 1, settled, settled + later)));
    // Past its window its age refuses it.
    try expect.equal(.out_of_window, guard.admit(&claimOf(&guard, 1, settled, settled + window + 1)));
    // Another message of the same session is its own.
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 2, settled + window, settled + window)));
}

test "a message judged as early as its age allows is remembered as long as its age allows" {
    // One set of places, so that a place given up too soon is taken by the message that comes next.
    var guard = try guardOf(16);
    defer guard.deinit();
    const sent = settled + window;
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 0, sent, sent - window)));
    for (1..16) |n| try expect.equal(.admitted, guard.admit(&claimOf(&guard, @intCast(n), sent, sent)));
    try expect.equal(.full, guard.admit(&claimOf(&guard, 16, sent + window, sent + window)));
    try expect.equal(.repeated, guard.admit(&claimOf(&guard, 0, sent, sent + window)));
}

test "a guard admits a ticket's age that is off by up to its window, either way, and none further off" {
    var guard = try guardOf(1 << 12);
    defer guard.deinit();
    const now = settled + window;
    var n: u32 = 0;
    for ([_]i64{ 0, 1, 250, 5_000, window - 1, window }) |off| for ([_]i64{ off, -off }) |by| {
        n += 1;
        try expect.equal(.admitted, guard.admit(&claimOf(&guard, n, now + by, now)));
    };
    for ([_]i64{ window + 1, 2 * window, 60 * 60 * 1000 }) |off| for ([_]i64{ off, -off }) |by| {
        n += 1;
        try expect.equal(.out_of_window, guard.admit(&claimOf(&guard, n, now + by, now)));
    };
    // The longest age the field holds, and times at the ends of the clock's range.
    var claim = claimOf(&guard, n + 1, now, now);
    claim.age = .fromRaw(std.math.maxInt(u32));
    try expect.equal(.out_of_window, guard.admit(&claim));
    for ([_]i64{ std.math.minInt(i64), std.math.maxInt(i64) }) |issued| {
        claim.issued = .fromRaw(issued);
        try expect.equal(.out_of_window, guard.admit(&claim));
    }
}

test "a guard admits nothing for a window after it starts" {
    var guard = try guardOf(64);
    defer guard.deinit();
    try expect.equal(.just_started, guard.admit(&claimOf(&guard, 1, start, start)));
    try expect.equal(.just_started, guard.admit(&claimOf(&guard, 1, start + window - 1, start + window - 1)));
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 1, start + window, start + window)));
    // An age that puts the message after the first window does not open it.
    try expect.equal(.just_started, guard.admit(&claimOf(&guard, 3, start + window + 1000, start + 1500)));
    try expect.equal(.just_started, guard.admit(&claimOf(&guard, 3, start + 2 * window - 1, start + window - 1)));
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 3, start + 2 * window, start + window)));
    // Nor is a message admitted after it that may have been sent before.
    try expect.equal(.just_started, guard.admit(&claimOf(&guard, 2, start + window - 1, start + window + 5)));
}

test "a guard admits nothing sent in a time it has forgotten messages of, when the clock goes back" {
    var guard = try guardOf(16);
    defer guard.deinit();
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 1, settled, settled)));
    // The first is forgotten, and its place taken.
    const later = settled + window + 1;
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 2, later, later)));
    try expect.equal(.clock_went_back, guard.admit(&claimOf(&guard, 1, settled, settled)));
    try expect.equal(.clock_went_back, guard.admit(&claimOf(&guard, 3, settled, settled + 5)));
    // Two handshakes whose times were read in the other order are no such doubt.
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 4, later - 3, later - 3)));
    // It goes on once the clock is where it was.
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 5, later + 1, later + 1)));
}

test "a guard with no place left admits nothing more, and goes on once a window has passed" {
    var guard = try guardOf(16);
    defer guard.deinit();
    for (0..16) |n| try expect.equal(.admitted, guard.admit(&claimOf(&guard, @intCast(n), settled, settled)));
    try expect.equal(.full, guard.admit(&claimOf(&guard, 16, settled, settled)));
    // One that was admitted is known all the same.
    try expect.equal(.repeated, guard.admit(&claimOf(&guard, 3, settled, settled)));
    const later = settled + window + 1;
    try expect.equal(.admitted, guard.admit(&claimOf(&guard, 16, later, later)));
}

test "a guard admits only with a ticket issued beside it" {
    var guard = try guardOf(64);
    defer guard.deinit();
    var other = try ReplayGuard.init(gpa, .{ .max_entries = .fromRaw(64) }, &random(2), ReplayGuard.Moment.fromRaw(start).toTimestamp());
    defer other.deinit();
    const claim = claimOf(&guard, 1, settled, settled);
    try expect.equal(.other_guard, other.admit(&claim));
    try expect.equal(.admitted, guard.admit(&claim));
}

test "a guard's options out of their range are refused, and a failed allocation leaves nothing" {
    const now = ReplayGuard.Moment.fromRaw(start).toTimestamp();
    for ([_]ReplayGuard.Options{
        .{ .max_entries = .fromRaw(0) },
        .{ .max_entries = .fromRaw((1 << 24) + 1) },
        .{ .window = .fromNanoseconds(0) },
        .{ .window = .fromNanoseconds(999_999) },
        .{ .window = .fromSeconds(-1) },
        .{ .window = .fromSeconds(61) },
    }) |options| try expect.failure(error.InvalidOptions, ReplayGuard.init(gpa, options, &random(1), now));
    try expect.failure(error.InvalidOptions, ReplayGuard.init(gpa, .{}, &@as([32]u8, @splat(0)), now));
    try expect.failure(error.OutOfMemory, ReplayGuard.init(std.testing.failing_allocator, .{}, &random(1), now));
}

test "guard property: whatever the clock does, no message is admitted twice, and one refused as repeated was admitted" {
    try shakedown.check(gpa, {}, admittedOnce, .{ .cases = 256, .seed = 0x9d12 });
}

fn admittedOnce(_: void, case: *shakedown.Case) !void {
    var guard = try guardOf(16);
    defer guard.deinit();
    // Each message's time is its own: a copy carries the same.
    const messages = 24;
    var sent: [messages]i64 = undefined;
    for (&sent) |*at| at.* = shakedown.gen.intRange(case.source, i64, start - window, start + 8 * window);
    var admitted: [messages]bool = @splat(false);
    var now = start;
    for (0..64) |_| {
        // Mostly forward, at times back.
        now += shakedown.gen.intRange(case.source, i64, -window, 2 * window);
        const n = shakedown.gen.intRange(case.source, u32, 0, messages - 1);
        switch (guard.admit(&claimOf(&guard, n, sent[n], now))) {
            .admitted => {
                try std.testing.expect(!admitted[n]);
                try std.testing.expect(@abs(now - sent[n]) <= window);
                admitted[n] = true;
            },
            .repeated => try std.testing.expect(admitted[n]),
            .out_of_window, .just_started, .clock_went_back, .full => {},
            .other_guard => return error.OwnTicketRefused,
        }
    }
}

const contested = 2048;
const Times = aegis.units.Count(struct {}, u32);

fn admitAll(guard: *ReplayGuard, counts: *[contested]aegis.Atomic(Times)) void {
    for (counts, 0..) |*count, n| {
        if (guard.admit(&claimOf(guard, @intCast(n), settled, settled)) == .admitted) _ = count.fetchAddWrapping(.fromRaw(1), .monotonic);
    }
}

test "a guard many threads ask at once admits each message to one of them" {
    const io = std.testing.io;
    // Room enough that no set of places is ever full.
    var guard = try guardOf(1 << 16);
    defer guard.deinit();
    var counts: [contested]aegis.Atomic(Times) = @splat(.init(.fromRaw(0)));
    var first = try io.concurrent(admitAll, .{ &guard, &counts });
    defer first.cancel(io);
    var second = try io.concurrent(admitAll, .{ &guard, &counts });
    defer second.cancel(io);
    var third = try io.concurrent(admitAll, .{ &guard, &counts });
    defer third.cancel(io);
    admitAll(&guard, &counts);
    first.await(io);
    second.await(io);
    third.await(io);
    for (&counts) |*count| try expect.equal(@as(Times, .fromRaw(1)), count.load(.monotonic));
}
