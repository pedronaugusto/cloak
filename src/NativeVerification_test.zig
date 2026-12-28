const std = @import("std");
const expect = @import("shakedown").expect;
const builtin = @import("builtin");
const Native = @import("NativeVerification.zig");
const services = @import("services.zig");
const types = @import("types.zig");
const shakedown = @import("shakedown");
const testdata = @import("testdata");
const Issue = @import("Issue.zig");
const PrivateKey = @import("PrivateKey.zig");
const Template = @import("certificate/Template.zig");
test "F23 catalogue_native_receipt_path_token_and_clock (a native receipt binds its request and rechecks expiry at completion)" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos and builtin.target.os.tag != .windows) return;
    const root = testdata.file("verify/fixtures/vectors/p256.der");
    const leaf = testdata.file("verify/fixtures/vectors/leaf.der");
    const request: types.Request = .{ .chain = &.{leaf}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)) * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var budget: services.Budget = .init(.{});
    const good = try Native.init(std.testing.allocator, &budget, request, .{ .anchors = &.{root} });
    defer good.deinit();
    var receipt = try good.take(std.testing.allocator, request, request.time);
    defer receipt.deinit();
    try receipt.check(request);
    try std.testing.expect(receipt.authenticated);
    const late = try Native.init(std.testing.allocator, &budget, request, .{ .anchors = &.{root} });
    defer late.deinit();
    try expect.failure(error.VerificationExpired, late.take(std.testing.allocator, request, .fromNanoseconds(std.math.maxInt(i96))));
}

test "native verification holds a path to the policy of the scoped anchor it ends at" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos and builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const root = testdata.file("verify/fixtures/vectors/p256.der");
    var request: types.Request = .{ .chain = &.{testdata.file("verify/fixtures/vectors/leaf.der")}, .identity = .{ .dns = "example.com" }, .time = types.RealSeconds.fromRaw(try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)).toTimestamp(), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1), .anchor_policies = &.{.{}} };
    var budget: services.Budget = .init(.{});
    const native = try Native.init(gpa, &budget, request, .{ .anchors = &.{root} });
    defer native.deinit();
    var receipt = try native.take(gpa, request, request.time);
    defer receipt.deinit();
    try receipt.check(request);
    try std.testing.expect(receipt.authenticated);
    // An anchor whose policy allows no server does not vouch for one.
    request.anchor_policies = &.{.{ .server = false }};
    const refused = try Native.init(gpa, &budget, request, .{ .anchors = &.{root} });
    defer refused.deinit();
    try expect.failure(error.NoTrustedPath, refused.take(gpa, request, request.time));
}

/// 2026-01-01T00:00:00Z, and a certificate good a year either side of it.
const issued_s: i64 = 1_767_225_600;
fn issued(name: []const u8, purposes: []const Template.Purpose, subject: PrivateKey, issuer: Issue.Issuer) ![]u8 {
    @setRuntimeSafety(true);
    var info: [PrivateKey.max_public_key_info]u8 = undefined;
    const ca = issuer.certificate == null;
    const template: Template.Certificate = .{
        .subject = .{ .attributes = &.{.{ .common_name = name }} },
        .not_before = types.RealSeconds.fromRaw(issued_s - 365 * 86400).toTimestamp(),
        .not_after = types.RealSeconds.fromRaw(issued_s + 365 * 86400).toTimestamp(),
        .ca = if (ca) .{} else null,
        .key_usage = if (ca) .{ .key_cert_sign = true } else .{ .digital_signature = true },
        .purposes = purposes,
    };
    return Issue.issue(std.testing.allocator, std.testing.io, &template, subject.publicKeyInfo(&info), issuer);
}

test "native verification judges a code signer, a timestamp authority and a mail signer by their own usage" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos and builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const authority = try PrivateKey.generate(gpa, std.testing.io, .p256);
    defer authority.deinit();
    const root = try issued("cloak test root", &.{}, authority, .{ .key = authority });
    defer gpa.free(root);
    const signer = try PrivateKey.generate(gpa, std.testing.io, .p256);
    defer signer.deinit();
    var budget: services.Budget = .init(.{});
    for ([_]types.Purpose{ .code_signing, .time_stamping, .email_protection }, [_]Template.Purpose{ .code_signing, .time_stamping, .email_protection }) |purpose, stated| {
        const leaf = try issued("cloak test signer", &.{stated}, signer, .{ .key = authority, .certificate = root });
        defer gpa.free(leaf);
        var request: types.Request = .{ .chain = &.{leaf}, .purpose = purpose, .time = types.RealSeconds.fromRaw(issued_s).toTimestamp(), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
        const native = try Native.init(gpa, &budget, request, .{ .anchors = &.{root} });
        defer native.deinit();
        var receipt = try native.take(gpa, request, request.time);
        defer receipt.deinit();
        try receipt.check(request);
        try std.testing.expect(receipt.authenticated);
        try expect.equal(@as(usize, 2), receipt.path.len);
        // The usage it states is the only one it has.
        for ([_]types.Purpose{ .client, .code_signing, .time_stamping, .email_protection }) |other| {
            if (other == purpose) continue;
            request.purpose = other;
            const refused = try Native.init(gpa, &budget, request, .{ .anchors = &.{root} });
            defer refused.deinit();
            try std.testing.expect(std.meta.isError(refused.take(gpa, request, request.time)));
        }
    }
}

test "native verification checks a public server against the system's own authorities" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const chain: []const []const u8 = &.{ testdata.file("services/fixtures/public/leaf.der"), testdata.file("services/fixtures/public/intermediate.der"), testdata.file("services/fixtures/public/cross.der") };
    const time = types.RealSeconds.fromRaw(try std.fmt.parseInt(i64, std.mem.trimEnd(u8, testdata.file("services/fixtures/public/time.txt"), "\n"), 10)).toTimestamp();
    const request: types.Request = .{ .chain = chain, .identity = .{ .dns = "github.com" }, .time = time, .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var budget: services.Budget = .init(.{});
    const native = try Native.init(gpa, &budget, request, .{});
    defer native.deinit();
    var receipt = try native.take(gpa, request, time);
    defer receipt.deinit();
    try receipt.check(request);
    try std.testing.expect(receipt.authenticated);
    var other = request;
    other.identity = .{ .dns = "example.com" };
    const refused = try Native.init(gpa, &budget, other, .{});
    defer refused.deinit();
    try std.testing.expect(std.meta.isError(refused.take(gpa, other, time)));
}

test "F23 catalogue_native_receipt_path_token_and_clock (a late native receipt rejects a backwards real clock)" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos and builtin.target.os.tag != .windows) return;
    const request: types.Request = .{ .chain = &.{testdata.file("verify/fixtures/vectors/leaf.der")}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)) * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var budget: services.Budget = .init(.{});
    const native = try Native.init(std.testing.allocator, &budget, request, .{ .anchors = &.{testdata.file("verify/fixtures/vectors/p256.der")} });
    defer native.deinit();
    try expect.failure(error.ValidationTimeChanged, native.take(std.testing.allocator, request, .fromNanoseconds(request.time.nanoseconds - 1)));
}

test "F26 catalogue_verify_job_cancel_alloc_and_late_result (native completion: owned allocation failures without resize)" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos and builtin.target.os.tag != .windows) return error.SkipZigTest;
    var no_resize = shakedown.alloc.NoResize.init(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), nativeAllocations, .{});
}
fn nativeAllocations(gpa: std.mem.Allocator) !void {
    @setRuntimeSafety(true);
    const req: types.Request = .{ .chain = &.{testdata.file("verify/fixtures/vectors/leaf.der")}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)) * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var budget: services.Budget = .init(.{});
    defer {
        std.debug.assert(budget.counts().jobs == 0);
        std.debug.assert(budget.counts().bytes == 0);
    }
    const native = try Native.init(gpa, &budget, req, .{ .anchors = &.{testdata.file("verify/fixtures/vectors/p256.der")} });
    defer native.deinit();
    var receipt = try native.take(gpa, req, req.time);
    defer receipt.deinit();
    try receipt.check(req);
}

test "F26 catalogue_verify_job_cancel_alloc_and_late_result (native completion: repeated release keeps the owned heap and budget bounded)" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos and builtin.target.os.tag != .windows) return error.SkipZigTest;
    var counting = shakedown.alloc.Counting.init(std.testing.allocator);
    for (0..256) |_| {
        try nativeAllocations(counting.allocator());
        try expect.equal(@as(usize, 0), counting.live_bytes);
    }
    // This fixture's own heap, including the caller receipt, fits the default
    // job reservation. OS-private heap/handles and hostile maxima are not counted.
    try std.testing.expect(counting.peak_bytes < 65536);
    std.debug.print("NATIVE owned heap peak={d} live_after={d} accepted/released=256\n", .{ counting.peak_bytes, counting.live_bytes });
}
