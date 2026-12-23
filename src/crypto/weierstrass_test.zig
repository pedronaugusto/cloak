//! What the three NIST curves share, held on each of them.
const std = @import("std");
const expect = @import("shakedown").expect;
const work = @import("work.zig");

const curves = .{ @import("p256.zig"), @import("p384.zig"), @import("p521.zig") };

fn scalarBytes(comptime curve: type, value: comptime_int) [curve.scalar_length]u8 {
    var out: [curve.scalar_length]u8 = undefined;
    std.mem.writeInt(@Int(.unsigned, 8 * curve.scalar_length), &out, value, .big);
    return out;
}

/// A point that is not the generator.
fn somePoint(comptime curve: type) curve.Affine {
    return curve.baseMul(&scalarBytes(curve, 0x1f3d5b79)).affine();
}

test "the walk doubles for the doubling case in its last window alone" {
    inline for (curves, .{ 264, 389, 529 }) |curve, doublings| {
        const p = somePoint(curve);
        var counts: work.Counts = .{};
        work.observe(&counts);
        defer work.observe(null);
        _ = curve.mul(&p, &scalarBytes(curve, curve.order / 3));
        // The table's 8, five for each window after the first, and the last sum's one.
        try expect.equal(@as(usize, doublings), counts.point_doublings);
    }
}

test "the walk is right where a sum meets the point it adds, its negative or the identity" {
    inline for (curves) |curve| {
        @setEvalBranchQuota(10_000);
        const p = somePoint(curve);
        // (n - k) p = -(k p). The scalars n - 2d, for d up to 16, are those whose last window
        // doubles; the odd ones between them do not, and small ones start from the identity.
        inline for (1..40) |k| {
            const small = curve.mul(&p, &scalarBytes(curve, k)).affine();
            const large = curve.mul(&p, &scalarBytes(curve, curve.order - k)).affine();
            try expect.equalSlices(u8, &small.x.toBytes(), &large.x.toBytes());
            try expect.equalSlices(u8, &small.y.toBytes(), &large.y.neg().toBytes());
        }
        // k p by adding p, which takes no walk.
        var sum = curve.Jacobian.fromAffine(&p);
        inline for (2..40) |k| {
            sum = sum.addPublic(&curve.Jacobian.fromAffine(&p));
            const walked = curve.mul(&p, &scalarBytes(curve, k)).affine();
            try expect.equalSlices(u8, &sum.affine().toSec1(), &walked.toSec1());
        }
    }
}
