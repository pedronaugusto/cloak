const std = @import("std");
const expect = @import("shakedown").expect;
const builtin = @import("builtin");
const Native = @import("macos.zig");
const types = @import("../types.zig");
const testdata = @import("testdata");
test "service macOS scoped anchors selected chain and policy rejection offline" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos) return;
    const root = testdata.file("verify/fixtures/vectors/p256.der");
    const leaf = testdata.file("verify/fixtures/vectors/leaf.der");
    var request: types.Request = .{ .chain = &.{leaf}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)) * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var path = try Native.evaluate(std.testing.allocator, request, &.{root});
    defer path.deinit();
    try path.check(request);
    try expect.equal(@as(usize, 2), path.chain.len);
    request.identity = .{ .dns = "wrong.invalid" };
    try expect.failure(error.NativePolicyFailure, Native.evaluate(std.testing.allocator, request, &.{root}));
    request.identity = .{ .dns = "example.com" };
    try expect.failure(error.NativePolicyFailure, Native.evaluate(std.testing.allocator, request, &.{testdata.file("verify/fixtures/vectors/p384.der")}));
}
test "service macOS Security opens once and refuses a missing framework or symbol" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .macos) return;
    const table = try Native.Security.load();
    try expect.equal(table, try Native.Security.load());
    var refused: Native.Security = undefined;
    try expect.failure(error.SystemTrustUnavailable, Native.Security.open("/System/Library/Frameworks/Missing.framework/Missing", &refused));
    // CoreFoundation is there, and the SecTrust functions are not in it.
    try expect.failure(error.SystemTrustUnavailable, Native.Security.open("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", &refused));
}
