const std = @import("std");
const expect = @import("shakedown").expect;
const Work = @import("Work.zig");
test "verification work charges bytes without overflow or refund" {
    var work: Work = .{ .remaining = 6 };
    try std.testing.expect(try work.equal("ok", "ok"));
    try expect.equal(@as(usize, 1), work.remaining);
    try expect.failure(error.VerificationLimit, work.charge(std.math.maxInt(usize)));
    try work.charge(1);
    try expect.failure(error.VerificationLimit, work.charge(1));
}
