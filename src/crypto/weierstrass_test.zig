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
            const large = curve.mul(&p, &scalarBytes(curve, curve.order - @as(comptime_int, k))).affine();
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

test "the generator's odd multiples are its odd multiples" {
    inline for (.{ curves[1], curves[2] }, .{ @import("p384/odd.zig").multiples, @import("p521/odd.zig").multiples }) |curve, multiples| {
        // For the constants, two to an entry, each a loop over its limbs.
        @setEvalBranchQuota(100_000);
        const one = curve.Jacobian.fromAffine(&curve.generator);
        const two = one.dbl();
        var point = one;
        inline for (multiples) |entry| {
            const affine = point.affine();
            try expect.equalSlices(u8, &(comptime curve.Fe.constant(entry[0])).toBytes(), &affine.x.toBytes());
            try expect.equalSlices(u8, &(comptime curve.Fe.constant(entry[1])).toBytes(), &affine.y.toBytes());
            point = point.addPublic(&two);
        }
    }
}

test "a double-base walk is the sum of two walks, and computes multiples of the peer's point alone" {
    var random = std.Random.DefaultPrng.init(0x0dd);
    inline for (.{ curves[1], curves[2] }) |curve| {
        const Int = @Int(.unsigned, 8 * curve.scalar_length);
        const p = somePoint(curve);
        for (0..24) |i| {
            // Small scalars and those next to n, whose digits reach each end of the table, too.
            const edges = [_]Int{ 1, 2, 127, 128, 129, 255, 256, curve.order - 1, curve.order - 127, curve.order - 128 };
            const g_value = if (i < edges.len) edges[i] else 1 + random.random().int(Int) % (curve.order - 1);
            const q_value = 1 + random.random().int(Int) % (curve.order - 1);
            var g_bytes: [curve.scalar_length]u8 = undefined;
            var q_bytes: [curve.scalar_length]u8 = undefined;
            std.mem.writeInt(Int, &g_bytes, g_value, .big);
            std.mem.writeInt(Int, &q_bytes, q_value, .big);
            const want = curve.baseMul(&g_bytes).addPublic(&curve.mul(&p, &q_bytes)).affine();
            var counts: work.Counts = .{};
            work.observe(&counts);
            defer work.observe(null);
            const got = curve.mulDoubleBasePublic(&curve.Scalar.limbsFromBytes(&g_bytes), &p, &curve.Scalar.limbsFromBytes(&q_bytes));
            try expect.equal(@as(usize, 1), counts.odd_tables);
            try expect.equalSlices(u8, &want.toSec1(), &got.affine().toSec1());
        }
    }
}
