const std = @import("std");
const expect = @import("shakedown").expect;
const Rsa = @import("Rsa.zig");
const Pem = @import("Pem.zig");
const testdata = @import("testdata");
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
