const std = @import("std");
const expect = @import("shakedown").expect;
const tasks = @import("shakedown").tasks;
const V = @import("verify.zig");
const shakedown = @import("shakedown");
const Trust = @import("Trust.zig");
const builtin = @import("builtin");
const testdata = @import("testdata");
const certificate = @import("certificate.zig");
const Builder = @import("wire/Builder.zig");

test "F11 catalogue_untrusted_self_signed_and_verifier_error (an empty portable store fails closed)" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try expect.failure(error.NoTrustAnchors, trust.freeze());
}

test "trust bounded and malformed PEM stays empty" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try expect.failure(error.TrustLimit, trust.addPem("0123456789", .{ .file_bytes = .fromRaw(4) }));
    try expect.failure(error.InvalidPem, trust.addPem("", .{}));
    try expect.failure(error.InvalidPem, trust.addPem("garbage", .{}));
    try expect.failure(error.InvalidPem, trust.addPem("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----", .{}));
    try expect.failure(error.NoTrustAnchors, trust.freeze());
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
    try expect.equal(Trust.System.macos, held.systemPolicy());
    try expect.equal(Trust.System.windows, next.systemPolicy());
    try expect.equal(try first.generation().successor(), next.generation());
}

test "trust byte identical dedup transactional PEM and immutable input ownership" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    const pem = testdata.file("credentials/testdata/p256.cert.pem");
    var der: [testdata.file("credentials/testdata/p256.cert.der").len]u8 = testdata.file("credentials/testdata/p256.cert.der").*;
    try trust.addDer(&der, .{});
    try trust.addPem(pem, .{});
    try expect.equal(@as(usize, 1), trust.roots.items.len);
    try trust.addPem(pem ++ "the only root\n", .{});
    try expect.failure(error.InvalidPem, trust.addPem(pem ++ "-----BEGIN CERT", .{}));
    try expect.equal(@as(usize, 1), trust.roots.items.len);
    @memset(&der, 0);
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    try expect.equalSlices(u8, testdata.file("credentials/testdata/p256.cert.der"), snapshot.anchors()[0]);
}

/// A root as a trust store reads one, told apart by `serial`: a real key, a signature no store
/// checks, and when `padding` is not empty an extension of that size.
fn rootOf(b: *Builder, serial: u64, padding: []const u8) !void {
    @setRuntimeSafety(true);
    const key = (try certificate.parse(testdata.file("credentials/testdata/p256.cert.der"), .{})).spki;
    const name = "\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Test";
    const ed25519 = "\x30\x05\x06\x03\x2b\x65\x70";
    const whole = try b.open(0x30);
    const tbs = try b.open(0x30);
    const version = try b.open(0xa0);
    try b.small(2);
    try b.close(version);
    try b.small(serial);
    try b.raw(ed25519);
    try b.raw(name);
    const validity = try b.open(0x30);
    try b.element(0x17, "250101000000Z");
    try b.element(0x17, "350101000000Z");
    try b.close(validity);
    try b.raw(name);
    try b.raw(key);
    if (padding.len != 0) {
        const wrapper = try b.open(0xa3);
        const list = try b.open(0x30);
        const extension = try b.open(0x30);
        try b.element(0x06, "\x2a\x03\x04");
        const value = try b.open(0x04);
        try b.element(0x04, padding);
        try b.close(value);
        try b.close(extension);
        try b.close(list);
        try b.close(wrapper);
    }
    try b.close(tbs);
    try b.raw(ed25519);
    try b.bits(&@as([64]u8, @splat(0)));
    try b.close(whole);
}

test "trust freezes every root its builder's limits admitted, past the default counts and sizes" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    const defaults: Trust.Limits = .{};
    var many = Trust.init(gpa);
    defer many.deinit();
    const count = defaults.roots.raw() + 1;
    for (0..count) |i| {
        var b = Builder.init(gpa);
        defer b.deinit();
        try rootOf(&b, i + 1, "");
        try many.addDer(b.written(), .{ .roots = .fromRaw(count) });
    }
    const held = try many.freeze();
    defer held.deinit();
    try expect.equal(count, held.anchors().len);
    try expect.equal(count, held.issuers().entries.len);

    // One root larger than a certificate and a store are by default.
    const padding = try gpa.alloc(u8, defaults.bytes.raw() + 1);
    defer gpa.free(padding);
    @memset(padding, 0);
    var b = Builder.init(gpa);
    defer b.deinit();
    try rootOf(&b, 1, padding);
    const size = b.written().len;
    var large = Trust.init(gpa);
    defer large.deinit();
    try expect.failure(error.TrustLimit, large.addDer(b.written(), .{ .bytes = .fromRaw(size) }));
    try expect.failure(error.TrustLimit, large.addDer(b.written(), .{ .certificate_bytes = .fromRaw(size) }));
    try large.addDer(b.written(), .{ .bytes = .fromRaw(size), .certificate_bytes = .fromRaw(size) });
    const one = try large.freeze();
    defer one.deinit();
    try expect.equal(@as(usize, 1), one.issuers().entries.len);
}

test "trust file bounds errors cancellation and deadline preserve prior state" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try trust.addPem(testdata.file("credentials/testdata/p256.cert.pem"), .{});
    const path = "testdata/credentials/testdata/p256.cert.pem";
    try trust.addFile(std.testing.io, path, .{});
    try expect.failure(error.StreamTooLong, trust.addFile(std.testing.io, path, .{ .limits = .{ .file_bytes = .fromRaw(8) } }));
    var clock = shakedown.Clock.init(std.testing.io, .{ .monotonic = .fromNanoseconds(100) });
    const io = clock.io();
    try expect.failure(error.Timeout, trust.addFile(io, path, .{ .timeout = .{ .deadline = .{ .raw = .fromNanoseconds(99), .clock = .awake } } }));
    try expect.equal(@as(usize, 1), trust.roots.items.len);
}

test "a trust load takes any timeout: the longest never comes, the earliest deadline has passed" {
    @setRuntimeSafety(true);
    const path = "testdata/credentials/testdata/p256.cert.pem";
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try trust.addFile(std.testing.io, path, .{ .timeout = .{ .duration = .{ .raw = .max, .clock = .awake } } });
    try expect.equal(@as(usize, 1), trust.roots.items.len);
    try expect.failure(error.Timeout, trust.addFile(std.testing.io, path, .{ .timeout = .{ .deadline = .{ .raw = .fromNanoseconds(std.math.minInt(i96)), .clock = .awake } } }));
}

test "trust loads a directory's certificate files and links, whether or not its listing tells their kinds" {
    @setRuntimeSafety(true);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "first.pem", .data = testdata.file("credentials/testdata/p256.cert.pem") });
    try tmp.dir.createDirPath(std.testing.io, "nested");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "nested/second.pem", .data = testdata.file("credentials/testdata/ed25519.cert.pem") });
    const links = builtin.target.os.tag != .windows;
    if (links) {
        try tmp.dir.symLink(std.testing.io, "nested/second.pem", "second.pem", .{});
        try tmp.dir.symLink(std.testing.io, "nested", "elsewhere", .{ .is_directory = true });
    }
    var buffer: [64]u8 = undefined;
    const path = try std.mem.print(&buffer, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    var vtable = std.testing.io.vtable.*;
    vtable.dirRead = readUntold;
    const untold: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    for ([_]std.Io{ std.testing.io, untold }) |io| {
        var trust = Trust.init(std.testing.allocator);
        defer trust.deinit();
        try trust.addDir(io, path, .{});
        try expect.equal(@as(usize, if (links) 2 else 1), trust.roots.items.len);
    }
}

test "a certificate directory with a link to a name longer than any is NameTooLong, and leaves the trust as it was" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.symLink(std.testing.io, &@as([256]u8, @splat('n')), "long.pem", .{});
    var buffer: [64]u8 = undefined;
    const path = try std.mem.print(&buffer, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    // A stat would be a cancel.
    const fault = try shakedown.FaultIo.init(std.testing.allocator, std.testing.io, .{ .plan = &.{.{ .at = .{ .nth = .{ .call = .dirStatFile, .n = 1 } }, .fault = .cancel }} });
    defer fault.deinit();
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    try expect.failure(error.NameTooLong, trust.addDir(fault.io(), path, .{}));
    try expect.equal(@as(usize, 0), trust.roots.items.len);
}

test "a certificate directory listing a name its system cannot have, or that is gone, is an error of the load" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "first.pem", .data = testdata.file("credentials/testdata/p256.cert.pem") });
    var buffer: [64]u8 = undefined;
    const path = try std.mem.print(&buffer, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    var vtable = std.testing.io.vtable.*;
    vtable.dirRead = readUnnameable;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    // Windows has no file name with a question mark; elsewhere it is a name no file here has.
    const expected = if (builtin.target.os.tag == .windows) error.BadPathName else error.FileNotFound;
    try expect.failure(expected, trust.addDir(io, path, .{}));
    try expect.equal(@as(usize, 0), trust.roots.items.len);
}

/// `std.testing.io`'s directory listing with every entry renamed to one Windows cannot have, its kind left out.
fn readUnnameable(userdata: ?*anyopaque, reader: *std.Io.Dir.Reader, entries: []std.Io.Dir.Entry) std.Io.Dir.Reader.Error!usize {
    const count = try std.testing.io.vtable.dirRead(userdata, reader, entries);
    for (entries[0..count]) |*entry| {
        entry.kind = .unknown;
        entry.name = "what?.pem";
    }
    return count;
}

/// `std.testing.io`'s directory listing with its entries' kinds left out.
fn readUntold(userdata: ?*anyopaque, reader: *std.Io.Dir.Reader, entries: []std.Io.Dir.Entry) std.Io.Dir.Reader.Error!usize {
    const count = try std.testing.io.vtable.dirRead(userdata, reader, entries);
    for (entries[0..count]) |*entry| entry.kind = .unknown;
    return count;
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
        try expect.failure(error.Canceled, trust.addFile(fault.io(), path, .{}));
        try expect.equal(@as(usize, 1), trust.roots.items.len);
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
    try expect.failure(error.Timeout, work.await(std.testing.io));
    try expect.equal(@as(usize, 1), trust.roots.items.len);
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
    try expect.equal(Trust.System.macos, snapshot.systemPolicy());
    try expect.equal(@as(usize, 1), snapshot.anchors().len);
}

/// A leaf for example.com, the root it was issued by, and a time both are valid at.
const vector = struct {
    const root = testdata.file("verify/fixtures/vectors/p256.der");
    const leaf = testdata.file("verify/fixtures/vectors/leaf.der");

    fn options() !Trust.Snapshot.VerifyOptions {
        const seconds = try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10);
        return .{ .chain = &.{leaf}, .time = .fromNanoseconds(@as(i96, seconds) * std.time.ns_per_s), .identity = .{ .dns = "example.com" } };
    }
};

test "a snapshot verifies a chain, and the receipt outlives it" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    const options = try vector.options();
    var receipt = receipt: {
        var trust = Trust.init(gpa);
        defer trust.deinit();
        // The second snapshot of a builder, so its generation is not every builder's first.
        try trust.addDer(vector.root, .{});
        (try trust.freeze()).deinit();
        try trust.addDer(vector.root, .{});
        const snapshot = try trust.freeze();
        defer snapshot.deinit();
        const receipt = try snapshot.verify(gpa, options);
        try expect.equal(snapshot.generation(), receipt.trust_generation);
        break :receipt receipt;
    };
    defer receipt.deinit();
    try std.testing.expect(receipt.authenticated);
    try expect.equal(@as(usize, 2), receipt.path.len);
    try expect.equalSlices(u8, vector.leaf, receipt.path[0]);
    try expect.equalSlices(u8, vector.root, receipt.path[1]);
    try expect.equal(options.time, receipt.validation_time);
    try expect.equal(@as(u64, 0), receipt.policy_generation.raw());
    try std.testing.expect(receipt.token.eql(.{}));
}

test "a snapshot judges a handshake's request, and the receipt answers that request alone" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    var trust = Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(vector.root, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const options = try vector.options();
    const request: V.Request = .{
        .chain = options.chain,
        .identity = options.identity,
        .time = options.time,
        .trust_generation = snapshot.generation(),
        .policy_generation = .fromRaw(3),
        .token = .{ .generation = .fromRaw(7), .id = .fromRaw(2) },
    };
    var receipt = try snapshot.judge(gpa, request, .{ .fixed = request.time });
    defer receipt.deinit();
    try std.testing.expect(receipt.authenticated);
    try std.testing.expect(receipt.token.eql(request.token));
    try receipt.check(request);
    var other = request;
    other.token.id = .fromRaw(3);
    try expect.failure(error.WrongVerificationRequest, receipt.check(other));
    // A chain checked on its own answers no handshake.
    var alone = try snapshot.verify(gpa, options);
    defer alone.deinit();
    try expect.failure(error.WrongVerificationRequest, alone.check(request));
    // A refusal is the one `verify` gives.
    other = request;
    other.identity = .{ .dns = "other.example" };
    try expect.failure(error.IdentityMismatch, snapshot.judge(gpa, other, .{ .fixed = other.time }));
    // A request made with an earlier snapshot of the trust is that one's to answer.
    try trust.addDer(vector.root, .{});
    const later = try trust.freeze();
    defer later.deinit();
    try std.testing.expect(later.generation() != snapshot.generation());
    try expect.failure(error.WrongVerificationRequest, later.judge(gpa, request, .{ .fixed = request.time }));
}

test "a snapshot verifies by every option it is given" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    var trust = Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(vector.root, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const good = try vector.options();
    var options = good;
    options.identity = .{ .dns = "other.example" };
    try expect.failure(error.IdentityMismatch, snapshot.verify(gpa, options));
    options.identity = .none;
    try expect.failure(error.IdentityRequired, snapshot.verify(gpa, options));
    options = good;
    options.time = .fromNanoseconds(0);
    try expect.failure(error.InvalidValidity, snapshot.verify(gpa, options));
    options = good;
    options.purpose = .code_signing;
    options.identity = .none;
    try expect.failure(error.InvalidPurpose, snapshot.verify(gpa, options));
    options = good;
    options.policy.revocation.mode = .required;
    try expect.failure(error.MissingRevocation, snapshot.verify(gpa, options));
    options = good;
    options.pins = &.{@splat(0)};
    try expect.failure(error.PinMismatch, snapshot.verify(gpa, options));
    options = good;
    options.evidence = .{ .ocsp = &.{testdata.file("verify/fixtures/vectors/revoked.ocsp")} };
    try expect.failure(error.Revoked, snapshot.verify(gpa, options));
    options = good;
    options.limits.candidates = .fromRaw(0);
    try expect.failure(error.VerificationLimit, snapshot.verify(gpa, options));
    options = good;
    options.anchor_policies = &.{.{ .server = false }};
    try expect.failure(error.NoTrustedPath, snapshot.verify(gpa, options));
}

test "a snapshot of the system's policy trusts its own roots besides the system's" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    var trust = Trust.init(gpa);
    defer trust.deinit();
    // No system knows the test root, and one other than macOS or Windows has no verifier to ask.
    trust.system = if (builtin.target.os.tag == .windows) .windows else .macos;
    const system_only = try trust.freeze();
    defer system_only.deinit();
    var options = try vector.options();
    try expect.failure(error.NoTrustedPath, system_only.verify(gpa, options));
    try trust.addDer(vector.root, .{});
    const besides = try trust.freeze();
    defer besides.deinit();
    var receipt = try besides.verify(gpa, options);
    defer receipt.deinit();
    try std.testing.expect(receipt.authenticated);
    try expect.equal(besides.generation(), receipt.trust_generation);
    // A root's own policy holds here too.
    options.anchor_policies = &.{.{ .server = false }};
    try expect.failure(error.NoTrustedPath, besides.verify(gpa, options));
}

test "a snapshot of the system's policy verifies a public server by the system's own roots" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var trust = Trust.init(gpa);
    defer trust.deinit();
    try trust.addSystem(std.testing.io, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const seconds = try std.fmt.parseInt(i64, std.mem.trimEnd(u8, testdata.file("services/fixtures/public/time.txt"), "\n"), 10);
    var options: Trust.Snapshot.VerifyOptions = .{
        .chain = &.{ testdata.file("services/fixtures/public/leaf.der"), testdata.file("services/fixtures/public/intermediate.der"), testdata.file("services/fixtures/public/cross.der") },
        .time = .fromNanoseconds(@as(i96, seconds) * std.time.ns_per_s),
        .identity = .{ .dns = "github.com" },
    };
    var receipt = try snapshot.verify(gpa, options);
    defer receipt.deinit();
    try std.testing.expect(receipt.authenticated);
    options.identity = .{ .dns = "example.com" };
    try expect.failure(error.NoTrustedPath, snapshot.verify(gpa, options));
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
    try expect.equal(Trust.System.portable, snapshot.systemPolicy());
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
    try expect.equal(try first.?.generation().successor(), next.generation());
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
    try expect.equal(@as(usize, 1), trust.roots.items.len);
    try load(&trust, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{});
    try expect.equal(@as(usize, 1), trust.roots.items.len);
    try expect.equalSlices(u8, testdata.file("verify/fixtures/work/work-root.der"), trust.roots.items[0]);
    try expectImportError(load(&trust, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{ .certificate_bytes = .fromRaw(8) }), error.TrustLimit);
    try expect.equal(@as(usize, 1), trust.roots.items.len);
    try expectImportError(load(&trust, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{ .roots = .fromRaw(1) }), error.TrustLimit);
    var malformed = Trust.init(gpa);
    defer malformed.deinit();
    try expectImportError(load(&malformed, std.testing.io, &.{"testdata/trust/fixtures/system-malformed.pem"}, .{}), error.InvalidPem);
    try expect.failure(error.NoTrustAnchors, malformed.freeze());
    try expectImportError(load(&malformed, std.testing.io, &.{"testdata/trust/fixtures/system-mixed.pem"}, .{ .bytes = .fromRaw(8) }), error.TrustLimit);
    try expect.failure(error.NoTrustAnchors, malformed.freeze());
    var empty = Trust.init(gpa);
    defer empty.deinit();
    try load(&empty, std.testing.io, &.{"testdata/trust/fixtures/system-unusable.pem"}, .{});
    try expect.failure(error.NoTrustAnchors, empty.freeze());
}

/// `std.testing.io` on a host whose one file is at `present`, a root bundle.
const OneBundle = struct {
    var present: []const u8 = "";

    fn open(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        @setRuntimeSafety(true);
        if (!std.mem.eql(u8, path, present)) return error.FileNotFound;
        return std.testing.io.vtable.dirOpenFile(userdata, dir, "testdata/credentials/testdata/p256.cert.pem", options);
    }
};

// Invoked by Trust's private loader test, as `systemBundle` is.
pub fn linuxBundles(comptime load: anytype, paths: []const []const u8) !void {
    @setRuntimeSafety(true);
    var vtable = std.testing.io.vtable.*;
    vtable.dirOpenFile = OneBundle.open;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    for ([_][]const u8{
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    }) |path| {
        OneBundle.present = path;
        var trust = Trust.init(std.testing.allocator);
        defer trust.deinit();
        try load(&trust, io, paths, .{});
        try expect.equal(@as(usize, 1), trust.roots.items.len);
    }
    OneBundle.present = "/etc/ssl/elsewhere.pem";
    var none = Trust.init(std.testing.allocator);
    defer none.deinit();
    try expect.failure(error.SystemTrustUnavailable, load(&none, io, paths, .{}));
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

test "a snapshot's digest names its roots and policy in any process, whatever their order" {
    const gpa = std.testing.allocator;
    const roots = [_][]const u8{ testdata.file("testing/pki/ca.der"), testdata.file("verify/fixtures/vectors/p256.der") };
    var digests: [5][32]u8 = undefined;
    for ([_][]const usize{ &.{ 0, 1 }, &.{ 1, 0 }, &.{0}, &.{1} }, digests[0..4]) |order, *digest| {
        var trust = Trust.init(gpa);
        defer trust.deinit();
        // A builder's second snapshot, of another generation.
        try trust.addDer(roots[0], .{});
        const earlier = try trust.freeze();
        earlier.deinit();
        for (order) |i| try trust.addDer(roots[i], .{});
        const snapshot = try trust.freeze();
        defer snapshot.deinit();
        digest.* = snapshot.digest();
    }
    var trust = Trust.init(gpa);
    defer trust.deinit();
    trust.system = .macos;
    try trust.addDer(roots[0], .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    digests[4] = snapshot.digest();
    try std.testing.expectEqualSlices(u8, &digests[0], &digests[1]);
    for (digests[1..], 1..) |a, i| for (digests[i + 1 ..]) |b| try std.testing.expect(!std.mem.eql(u8, &a, &b));
}
