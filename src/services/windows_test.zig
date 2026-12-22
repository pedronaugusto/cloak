const std = @import("std");
const expect = @import("shakedown").expect;
const builtin = @import("builtin");
const Native = @import("windows.zig");
const types = @import("../types.zig");
const testdata = @import("testdata");
test "service Windows scoped offline policy chain and wrong identity rejection" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .windows) return;
    const root = testdata.file("verify/fixtures/vectors/p256.der");
    const leaf = testdata.file("verify/fixtures/vectors/leaf.der");
    var request: types.Request = .{ .chain = &.{leaf}, .identity = .{ .dns = "example.com" }, .time = types.RealSeconds.fromRaw(try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)).toTimestamp(), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var path = try Native.evaluate(std.testing.allocator, request, &.{root});
    defer path.deinit();
    try path.check(request);
    try expect.equal(@as(usize, 2), path.chain.len);
    request.identity = .{ .dns = "wrong.invalid" };
    try expect.failure(error.NativePolicyFailure, Native.evaluate(std.testing.allocator, request, &.{root}));
}

test "F23 catalogue_native_receipt_path_token_and_clock (Windows: a wrong scoped anchor is refused)" {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const request: types.Request = .{ .chain = &.{testdata.file("verify/fixtures/vectors/leaf.der")}, .identity = .{ .dns = "example.com" }, .time = types.RealSeconds.fromRaw(try std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10)).toTimestamp(), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    try expect.failure(error.NativePolicyFailure, Native.evaluate(std.testing.allocator, request, &.{testdata.file("verify/fixtures/vectors/p384.der")}));
}
