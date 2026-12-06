const std = @import("std");
const tasks = @import("shakedown").tasks;
const V = @import("verify.zig");
const shakedown = @import("shakedown");
const Trust = @import("Trust.zig");
const builtin = @import("builtin");
const testdata = @import("testdata");

test "F11 catalogue_untrusted_self_signed_and_verifier_error (an empty portable store fails closed)" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try std.testing.expectError(error.NoTrustAnchors, trust.freeze());
}

test "trust bounded and malformed PEM stays empty" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try std.testing.expectError(error.TrustLimit, trust.addPem("0123456789", .{ .file_bytes = .fromRaw(4) }));
    try std.testing.expectError(error.InvalidPem, trust.addPem("", .{}));
    try std.testing.expectError(error.InvalidPem, trust.addPem("garbage", .{}));
    try std.testing.expectError(error.InvalidPem, trust.addPem("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----", .{}));
    try std.testing.expectError(error.NoTrustAnchors, trust.freeze());
}

test "trust snapshot reload retains independent owned state" {
    @setRuntimeSafety(true);
    var no_resize = shakedown.alloc.NoResize.init(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), snapshotLifetime, .{});
}

fn snapshotLifetime(gpa: std.mem.Allocator) !void {
    @setRuntimeSafety(true);
    var trust = Trust.init(gpa);
    defer trust.deinit();
    // This lifetime test isolates native policy metadata from certificate parsing.
    trust.system = .macos;
    const first = try trust.freeze();
    defer first.deinit();
    const held = first.retain();
    defer held.deinit();
    trust.system = .windows;
    const next = try trust.freeze();
    defer next.deinit();
    try std.testing.expectEqual(Trust.System.macos, held.systemPolicy());
    try std.testing.expectEqual(Trust.System.windows, next.systemPolicy());
    try std.testing.expectEqual(try first.generation().successor(), next.generation());
}

test "trust byte identical dedup transactional PEM and immutable input ownership" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    const pem = testdata.file("credentials/testdata/p256.cert.pem");
    var der: [testdata.file("credentials/testdata/p256.cert.der").len]u8 = testdata.file("credentials/testdata/p256.cert.der").*;
    try trust.addDer(&der, .{});
    try trust.addPem(pem, .{});
    try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
    try std.testing.expectError(error.InvalidPem, trust.addPem(pem ++ "junk", .{}));
    try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
    @memset(&der, 0);
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    try std.testing.expectEqualSlices(u8, testdata.file("credentials/testdata/p256.cert.der"), snapshot.anchors()[0]);
}

test "trust file bounds errors cancellation and deadline preserve prior state" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try trust.addPem(testdata.file("credentials/testdata/p256.cert.pem"), .{});
    const path = "testdata/credentials/testdata/p256.cert.pem";
    try trust.addFile(std.testing.io, path, .{});
    try std.testing.expectError(error.StreamTooLong, trust.addFile(std.testing.io, path, .{ .limits = .{ .file_bytes = .fromRaw(8) } }));
    var clock = shakedown.Clock.init(std.testing.io, .{ .monotonic = .fromNanoseconds(100) });
    const io = clock.io();
    try std.testing.expectError(error.Timeout, trust.addFile(io, path, .{ .timeout = .{ .deadline = .{ .raw = .fromNanoseconds(99), .clock = .awake } } }));
    try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
}

test "trust FaultIo open read cancellation and finite stalled read rollback" {
    @setRuntimeSafety(true);
    const path = "testdata/credentials/testdata/p256.cert.pem";
    // aegis.own.readFile opens, then reads by streaming alone (no positional read, no stat).
    inline for (.{ .dirOpenFile, .file_read_streaming }) |call| {
        const fault = try shakedown.FaultIo.init(std.testing.allocator, std.testing.io, .{ .plan = &.{.{ .at = .{ .nth = .{ .call = call, .n = 1 } }, .fault = .cancel }} });
        defer fault.deinit();
        var trust = Trust.init(std.testing.allocator);
        defer trust.deinit();
        try trust.addPem(testdata.file("credentials/testdata/p256.cert.pem"), .{});
        try std.testing.expectError(error.Canceled, trust.addFile(fault.io(), path, .{}));
        try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
    }
    var clock = shakedown.Clock.init(std.testing.io, .{});
    var started: Started = .{};
    const stall: shakedown.IoFault = .stall;
    const fault = try shakedown.FaultIo.init(std.testing.allocator, clock.io(), .{ .plan = &.{.{ .at = .{ .nth = .{ .call = .file_read_streaming, .n = 1 } }, .fault = .{ .call = .{ .hook = &started.hook, .then = &stall } } }} });
    defer fault.deinit();
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try trust.addPem(testdata.file("credentials/testdata/p256.cert.pem"), .{});
    var work = try std.testing.io.concurrent(Trust.addFile, .{ &trust, fault.io(), path, Trust.LoadOptions{ .timeout = .{ .duration = .{ .raw = .fromMilliseconds(1), .clock = .awake } } } });
    const barrier: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };
    started.event.waitTimeout(std.testing.io, barrier) catch |err| {
        _ = work.cancel(std.testing.io) catch return err;
        return err;
    };
    clock.awaitArmed(1, barrier) catch |err| {
        _ = work.cancel(std.testing.io) catch return err;
        return err;
    };
    clock.advance(.fromMilliseconds(1));
    try std.testing.expectError(error.Timeout, work.await(std.testing.io));
    try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
}

/// The stalled read's start, signalled from the fault's hook.
const Started = struct {
    event: std.Io.Event = .unset,
    hook: shakedown.Hook = .{ .run = signalRead },

    fn signalRead(hook: *shakedown.Hook, io: std.Io) void {
        const self: *Started = @fieldParentPtr("hook", hook);
        self.event.set(io);
    }
};

test "trust native system policy keeps explicit anchors besides it" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    trust.system = .macos;
    try trust.addDer(testdata.file("credentials/testdata/p256.cert.der"), .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    try std.testing.expectEqual(Trust.System.macos, snapshot.systemPolicy());
    try std.testing.expectEqual(@as(usize, 1), snapshot.anchors().len);
}

test "trust Linux system bundle freezes into the indexed explicit store" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try trust.addSystem(std.testing.io, .{ .timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } } });
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    try std.testing.expect(snapshot.anchors().len > 0);
    try std.testing.expectEqual(Trust.System.portable, snapshot.systemPolicy());
}

test "F25 catalogue_trust_snapshot_extension_race_and_time (workers keep one immutable snapshot while the builder reloads and releases its owner)" {
    @setRuntimeSafety(true);
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(4) });
    defer threaded.deinit();
    const io = threaded.io();
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try trust.addDer(testdata.file("verify/fixtures/vectors/p256.der"), .{});
    var first: ?Trust.Snapshot = try trust.freeze();
    defer if (first) |snapshot| snapshot.deinit();
    var gate: std.Io.Event = .unset;
    var workers: [4]std.Io.Future(anyerror!void) = undefined;
    var started: usize = 0;
    defer {
        gate.set(io);
        for (workers[0..started]) |*worker| tasks.reap(anyerror!void, io, worker);
    }
    for (&workers) |*worker| {
        worker.* = try snapshotWorker(io, first.?, &gate);
        started += 1;
    }
    try trust.addDer(testdata.file("verify/fixtures/vectors/p384.der"), .{});
    const next = try trust.freeze();
    defer next.deinit();
    try std.testing.expectEqual(try first.?.generation().successor(), next.generation());
    first.?.deinit();
    first = null;
    gate.set(io);
    for (workers[0..started]) |*worker| try worker.await(io);
}
fn snapshotWorker(io: std.Io, snapshot: Trust.Snapshot, gate: *std.Io.Event) std.Io.ConcurrentError!std.Io.Future(anyerror!void) {
    @setRuntimeSafety(true);
    const retained = snapshot.retain();
    errdefer retained.deinit();
    return io.concurrent(verifyRetainedSnapshot, .{ io, retained, gate });
}
fn verifyRetainedSnapshot(io: std.Io, snapshot: Trust.Snapshot, gate: *std.Io.Event) anyerror!void {
    @setRuntimeSafety(true);
    defer snapshot.deinit();
    try gate.wait(io);
    const request: V.Request = .{ .chain = &.{testdata.file("verify/fixtures/vectors/leaf.der")}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)) * std.time.ns_per_s), .trust_generation = snapshot.generation(), .policy_generation = .fromRaw(1) };
    for (0..64) |_| {
        const temporary = snapshot.retain();
        defer temporary.deinit();
        var receipt = try V.indexed(std.testing.allocator, request, temporary.issuers());
        defer receipt.deinit();
        try receipt.check(request);
        try std.testing.expect(receipt.authenticated);
    }
}

// Invoked by Trust's private loader test; no production test seam is exported.
pub fn systemBundle(comptime load: anytype) !void {
    @setRuntimeSafety(true);
    var no_resize = shakedown.alloc.NoResize.init(std.testing.allocator);
    const Case = struct {
        fn run(gpa: std.mem.Allocator) !void {
            @setRuntimeSafety(true);
            try systemBundleAllocation(gpa, load);
        }
    };
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), Case.run, .{});
}
fn systemBundleAllocation(gpa: std.mem.Allocator, comptime load: anytype) !void {
    @setRuntimeSafety(true);
    var trust = Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(testdata.file("verify/fixtures/work/work-root.der"), .{});
    try expectImportError(trust.addPem(testdata.file("trust/fixtures/system-mixed.pem"), .{}), error.InvalidTime);
    try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
    try load(&trust, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{});
    try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
    try std.testing.expectEqualSlices(u8, testdata.file("verify/fixtures/work/work-root.der"), trust.roots.items[0]);
    try expectImportError(load(&trust, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{ .certificate_bytes = .fromRaw(8) }), error.TrustLimit);
    try std.testing.expectEqual(@as(usize, 1), trust.roots.items.len);
    try expectImportError(load(&trust, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{ .roots = .fromRaw(1) }), error.TrustLimit);
    var malformed = Trust.init(gpa);
    defer malformed.deinit();
    try expectImportError(load(&malformed, std.testing.io, &.{"testdata/trust/fixtures/system-malformed.pem"}, .{}), error.InvalidPem);
    try std.testing.expectError(error.NoTrustAnchors, malformed.freeze());
    try expectImportError(load(&malformed, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{ .bytes = .fromRaw(8) }), error.TrustLimit);
    try std.testing.expectError(error.NoTrustAnchors, malformed.freeze());
    var empty = Trust.init(gpa);
    defer empty.deinit();
    try load(&empty, std.testing.io, &.{"testdata/trust/fixtures/system-unusable.pem"}, .{});
    try std.testing.expectError(error.NoTrustAnchors, empty.freeze());
}

fn expectImportError(result: anyerror!void, expected: anyerror) !void {
    @setRuntimeSafety(true);
    result catch |err| {
        if (err == error.OutOfMemory) return err;
        try std.testing.expect(err == expected);
        return;
    };
    return error.TestUnexpectedResult;
}
