const std = @import("std");
const expect = @import("shakedown").expect;
const Rsa = @import("Rsa.zig");
const Pem = @import("Pem.zig");
const Der = @import("../wire/Der.zig");
const Algorithm = @import("../certificate/Algorithm.zig");
const testdata = @import("testdata");
const Managed = std.math.big.int.Managed;
const gpa = std.testing.allocator;
test "credential complete RSA CRT fields reject tampering" {
    @setRuntimeSafety(true);
    var pem = Pem.init(testdata.file("credentials/testdata/rsa.pkcs1.pem"));
    var block = (try pem.next(std.testing.allocator, 65536)).?;
    defer block.deinit(std.testing.allocator);
    var key: Rsa.Key = undefined;
    try Rsa.parse(block.der, &key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    block.der[block.der.len - 1] ^= 2;
    var tampered: Rsa.Key = undefined;
    try expect.failure(error.InvalidKey, Rsa.parse(block.der, &tampered));
}

test "credential RSA mathematical congruence does not permit out of range secret integers" {
    @setRuntimeSafety(true);
    for ([_][]const u8{ testdata.file("credentials/testdata/rsa.invalid-qinv-range.der"), testdata.file("credentials/testdata/rsa.invalid-d-range.der") }) |encoded| {
        var key: Rsa.Key = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        try expect.failure(error.InvalidKey, Rsa.parse(encoded, &key));
    }
}

fn fromBytes(bytes: []const u8) !Managed {
    var m = try Managed.init(gpa);
    errdefer m.deinit();
    for (bytes) |byte| {
        try m.shiftLeft(&m, 8);
        try m.addScalar(&m, byte);
    }
    return m;
}

/// `m`, positive, in its fewest big-endian bytes.
fn toBytes(m: *const Managed, out: *[512]u8) []const u8 {
    const bytes = out[0 .. (m.bitCountAbs() + 7) / 8];
    m.toConst().writeTwosComplement(bytes, .big);
    return bytes;
}

/// `x` mod `prime` - 1.
fn modLess(x: *const Managed, prime: *const Managed) !Managed {
    var less = try Managed.init(gpa);
    defer less.deinit();
    try less.addScalar(prime, -1);
    var quotient = try Managed.init(gpa);
    defer quotient.deinit();
    var rest = try Managed.init(gpa);
    errdefer rest.deinit();
    try quotient.divFloor(&rest, x, &less);
    return rest;
}

test "credential RSA keys take every public exponent a certificate may have, its top bit set or not" {
    @setRuntimeSafety(true);
    var pem = Pem.init(testdata.file("credentials/testdata/rsa.pkcs1.pem"));
    var block = (try pem.next(gpa, 65536)).?;
    defer block.deinit(gpa);
    var r = (try Der.single(block.der, 0x30)).reader();
    _ = try r.expect(2);
    var numbers: [8][]const u8 = undefined;
    for (&numbers) |*n| n.* = try Der.integer((try r.expect(2)).value);
    var p = try fromBytes(numbers[3]);
    defer p.deinit();
    var q = try fromBytes(numbers[4]);
    defer q.deinit();
    // (p - 1)(q - 1) = n - p - q + 1.
    var phi = try fromBytes(numbers[0]);
    defer phi.deinit();
    try phi.sub(&phi, &p);
    try phi.sub(&phi, &q);
    try phi.addScalar(&phi, 1);
    // Each shares no factor with either prime less one.
    for ([_]struct { e: u64, bytes: []const u8 }{
        .{ .e = 0xc1, .bytes = "\xc1" },
        .{ .e = 0x8003, .bytes = "\x80\x03" },
        .{ .e = 0xc0000001, .bytes = "\xc0\x00\x00\x01" },
    }) |exponent| {
        try Algorithm.checkRsa(numbers[0], exponent.bytes);
        // d = e^-1 mod phi, by Euclid on e and phi mod e: d = (1 + k phi) / e.
        var e = try Managed.initSet(gpa, exponent.e);
        defer e.deinit();
        var quotient = try Managed.init(gpa);
        defer quotient.deinit();
        var rest = try Managed.init(gpa);
        defer rest.deinit();
        try quotient.divFloor(&rest, &phi, &e);
        const inverse = inverseOf(try rest.toInt(u64), exponent.e);
        var k = try Managed.initSet(gpa, exponent.e - inverse);
        defer k.deinit();
        var product = try Managed.init(gpa);
        defer product.deinit();
        try product.mul(&k, &phi);
        try product.addScalar(&product, 1);
        var d = try Managed.init(gpa);
        defer d.deinit();
        try d.divFloor(&rest, &product, &e);
        try std.testing.expect(rest.eqlZero());
        var dp = try modLess(&d, &p);
        defer dp.deinit();
        var dq = try modLess(&d, &q);
        defer dq.deinit();
        var buffers: [3][512]u8 = undefined;
        var changed = numbers;
        changed[1] = exponent.bytes;
        changed[2] = toBytes(&d, &buffers[0]);
        changed[5] = toBytes(&dp, &buffers[1]);
        changed[6] = toBytes(&dq, &buffers[2]);
        var key: Rsa.Key = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        try Rsa.fromIntegers(&changed, &key);
        try expect.equalSlices(u8, exponent.bytes, key.e[0..key.exponent_size]);
    }
}

/// The inverse of `a` mod `m`, which share no factor.
fn inverseOf(a: u64, m: u64) u64 {
    var old: i128 = 0;
    var new: i128 = 1;
    var divisor = m;
    var rest = a % m;
    while (rest != 0) {
        const quotient = divisor / rest;
        const next = old - @as(i128, quotient) * new;
        old = new;
        new = next;
        const left = divisor - quotient * rest;
        divisor = rest;
        rest = left;
    }
    return @intCast(@mod(old, m));
}
