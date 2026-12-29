//! Keys and identities written under a passphrase, read back here and held to the forms the RFCs give.
const std = @import("std");
const expect = @import("shakedown").expect;
const NoResize = @import("shakedown").alloc.NoResize;
const testdata = @import("testdata");
const Der = @import("../wire/Der.zig");
const Pbe = @import("Pbe.zig");
const Writer = @import("Pkcs12Writer.zig");
const Pkcs12 = @import("../Pkcs12.zig");
const PrivateKey = @import("../PrivateKey.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const dir = "credentials/testdata/pkcs12/";
const chain = [_][]const u8{ testdata.file(dir ++ "p256.der"), testdata.file(dir ++ "inter.der"), testdata.file(dir ++ "root.der") };
const password = "correct-horse";
/// The fewest rounds, which a test has time for.
const rounds = Pbe.min_rounds;

fn p256() !PrivateKey {
    return PrivateKey.parse(gpa, testdata.file(dir ++ "p256.key.der"), .{});
}

fn expectSecret(want: PrivateKey, got: PrivateKey) !void {
    try std.testing.expect(try want.sameSecret(got, gpa));
}

/// Held to PBES2 (RFC 8018 appendix A.4) with PBKDF2, a 16-byte salt, `count` rounds,
/// HMAC-SHA-256 and AES-256-CBC: the salt.
fn expectPbes2(algorithm: Der.Element, count: usize) ![]const u8 {
    var r = algorithm.reader();
    try expect.equalSlices(u8, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d", (try r.expect(6)).value);
    var parameters = (try r.expect(0x30)).reader();
    try r.finish();
    const salt = try expectPbkdf2(try parameters.expect(0x30), count, null);
    var scheme = (try parameters.expect(0x30)).reader();
    try parameters.finish();
    try expect.equalSlices(u8, "\x60\x86\x48\x01\x65\x03\x04\x01\x2a", (try scheme.expect(6)).value);
    try expect.equal(@as(usize, 16), (try scheme.expect(4)).value.len);
    try scheme.finish();
    return salt;
}

fn expectPbkdf2(algorithm: Der.Element, count: usize, key_length: ?usize) ![]const u8 {
    var kdf = algorithm.reader();
    try expect.equalSlices(u8, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c", (try kdf.expect(6)).value);
    var p = (try kdf.expect(0x30)).reader();
    try kdf.finish();
    const salt = (try p.expect(4)).value;
    try expect.equal(@as(usize, 16), salt.len);
    try expect.equal(count, try Der.number((try p.expect(2)).value));
    if (key_length) |length| try expect.equal(length, try Der.number((try p.expect(2)).value));
    try expect.equal(Pbe.Prf.sha256, try Pbe.prf((try p.expect(0x30)).encoded));
    try p.finish();
    return salt;
}

test "a key of every kind is written encrypted and opens under its passphrase alone" {
    for ([_]PrivateKey.Kind{ .p256, .p384, .p521, .ed25519, .x25519, .mldsa44 }) |kind| {
        const key = try PrivateKey.generate(gpa, io, kind);
        defer key.deinit();
        const der = try key.encryptedPkcs8(gpa, io, password, .{ .iterations = rounds });
        defer gpa.free(der);
        try std.testing.expect(PrivateKey.isEncrypted(der));
        const again = try PrivateKey.parse(gpa, der, .{ .passphrase = password });
        defer again.deinit();
        try expectSecret(key, again);
        if (kind != .p256) continue;
        try expect.failure(error.BadPassword, PrivateKey.parse(gpa, der, .{ .passphrase = "correct-horsf" }));
    }
}

test "an encrypted key is PBES2 of its PKCS#8 form, under a salt and an IV of its own" {
    const key = try p256();
    defer key.deinit();
    var salts: [2][16]u8 = undefined;
    for (&salts) |*salt| {
        const der = try key.encryptedPkcs8(gpa, io, password, .{ .iterations = rounds });
        defer gpa.free(der);
        var r = (try Der.single(der, 0x30)).reader();
        const algorithm = try r.expect(0x30);
        salt.* = (try expectPbes2(algorithm, rounds))[0..16].*;
        const data = (try r.expect(4)).value;
        try r.finish();
        var secret = try Pbe.Password.init(gpa, password, false, .{});
        defer secret.deinit(gpa);
        var plain = try Pbe.decrypt(gpa, algorithm.encoded, data, &secret, .{});
        defer plain.deinit(gpa);
        var wanted = try key.pkcs8(gpa);
        defer wanted.deinit(gpa);
        try expect.equalSlices(u8, wanted.expose(), plain.expose());
    }
    try std.testing.expect(!std.mem.eql(u8, &salts[0], &salts[1]));
}

test "a key's armour under a passphrase is read as any other program's" {
    const key = try p256();
    defer key.deinit();
    const der = try key.encryptedPkcs8(gpa, io, password, .{ .iterations = rounds });
    defer gpa.free(der);
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    try @import("Pem.zig").write(&text.writer, "ENCRYPTED PRIVATE KEY", der);
    const again = try PrivateKey.parse(gpa, text.written(), .{ .passphrase = password });
    defer again.deinit();
    try expectSecret(key, again);
}

test "a key under a longer passphrase than the default limit opens when the caller raises it" {
    const key = try p256();
    defer key.deinit();
    const long: [5000]u8 = @splat('x');
    // HMAC takes a key longer than its block by its hash (RFC 2104 section 2), so what is written
    // under the hash is written under the passphrase.
    var hashed: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&long, &hashed, .{});
    const der = try key.encryptedPkcs8(gpa, io, &hashed, .{ .iterations = rounds });
    defer gpa.free(der);
    try expect.failure(error.KdfLimit, PrivateKey.parse(gpa, der, .{ .passphrase = &long }));
    const again = try PrivateKey.parse(gpa, der, .{ .passphrase = &long, .password_bytes = .literal("8KiB") });
    defer again.deinit();
    try expectSecret(key, again);
}

test "a passphrase that protects nothing, or too few rounds, is refused" {
    const key = try p256();
    defer key.deinit();
    const long: [4097]u8 = @splat('x');
    try expect.failure(error.InvalidPassword, key.encryptedPkcs8(gpa, io, "", .{}));
    try expect.failure(error.KdfLimit, key.encryptedPkcs8(gpa, io, &long, .{}));
    try expect.failure(error.InvalidPassword, Pkcs12.write(gpa, io, key, &chain, "", .{}));
    try expect.failure(error.KdfLimit, Pkcs12.write(gpa, io, key, &chain, &long, .{}));
    // Not UTF-8: PKCS#12 derives its MAC key from UTF-16.
    try expect.failure(error.InvalidPassword, Pkcs12.write(gpa, io, key, &chain, "\xff", .{}));
    for ([_]u32{ 0, 1, 9_999, 1_000_001 }) |count| {
        try expect.failure(error.KdfLimit, key.encryptedPkcs8(gpa, io, password, .{ .iterations = count }));
        try expect.failure(error.KdfLimit, Pkcs12.write(gpa, io, key, &chain, password, .{ .iterations = count }));
    }
}

test "an identity is written as a PKCS#12 file and read back, under either MAC" {
    const key = try p256();
    defer key.deinit();
    for ([_]Pkcs12.Mac{ .hmac_sha256, .pbmac1 }) |mac| for ([_][]const u8{ password, "p\xc3\xa4ss\xf0\x9f\x98\x80" }) |passphrase| {
        const file = try Pkcs12.write(gpa, io, key, &chain, passphrase, .{ .iterations = rounds, .mac = mac, .name = "cloak \xc3\xa9" });
        defer gpa.free(file);
        const p12 = try Pkcs12.parse(gpa, file, .{ .passphrase = passphrase });
        defer p12.deinit();
        try expectSecret(key, p12.key.?);
        try expect.equal(chain.len, p12.chain().len);
        for (chain, p12.chain()) |want, got| try expect.equalSlices(u8, want, got);
        try expect.failure(error.BadPassword, Pkcs12.parse(gpa, file, .{ .passphrase = "wrong" }));
        // The MAC covers every byte of the contents: the file's middle is a certificate's.
        const altered = try gpa.dupe(u8, file);
        defer gpa.free(altered);
        altered[altered.len / 2] ^= 1;
        try expect.failure(error.BadPassword, Pkcs12.parse(gpa, altered, .{ .passphrase = passphrase }));
    };
}

test "a PKCS#12 file is written in the form RFC 7292 and RFC 9579 give" {
    const key = try p256();
    defer key.deinit();
    for ([_]Pkcs12.Mac{ .hmac_sha256, .pbmac1 }) |mac| {
        const file = try Pkcs12.write(gpa, io, key, &chain, password, .{ .iterations = rounds, .mac = mac, .name = "ab" });
        defer gpa.free(file);
        // DER throughout, its sets in order.
        try Der.validate(file, .{});
        var pfx = (try Der.single(file, 0x30)).reader();
        try expect.equalSlices(u8, "\x03", (try pfx.expect(2)).value);
        const safe = try dataOf(try pfx.expect(0x30));
        var mac_data = (try pfx.expect(0x30)).reader();
        try pfx.finish();
        var info = (try mac_data.expect(0x30)).reader();
        var algorithm = (try info.expect(0x30)).reader();
        const id = (try algorithm.expect(6)).value;
        switch (mac) {
            .hmac_sha256 => {
                try expect.equalSlices(u8, "\x60\x86\x48\x01\x65\x03\x04\x02\x01", id);
                try expect.equal(@as(usize, 0), (try algorithm.expect(5)).value.len);
            },
            .pbmac1 => {
                try expect.equalSlices(u8, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0e", id);
                var p = (try algorithm.expect(0x30)).reader();
                // The key's length is said (RFC 9579 section 4).
                _ = try expectPbkdf2(try p.expect(0x30), rounds, 32);
                try expect.equal(Pbe.Prf.sha256, try Pbe.prf((try p.expect(0x30)).encoded));
                try p.finish();
            },
        }
        try algorithm.finish();
        try expect.equal(@as(usize, 32), (try info.expect(4)).value.len);
        try expect.equal(@as(usize, 16), (try mac_data.expect(4)).value.len);
        try expect.equal(@as(usize, rounds), try Der.number((try mac_data.expect(2)).value));
        try mac_data.finish();
        // The certificates' encrypted data, then the key's shrouded bag in plain data.
        try Der.validate(safe, .{});
        var infos = (try Der.single(safe, 0x30)).reader();
        var first = (try infos.expect(0x30)).reader();
        try expect.equalSlices(u8, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06", (try first.expect(6)).value);
        var data = (try Der.single((try first.expect(0xa0)).value, 0x30)).reader();
        try expect.equalSlices(u8, "\x00", (try data.expect(2)).value);
        var encrypted = (try data.expect(0x30)).reader();
        _ = try encrypted.expect(6);
        const certificates_salt = try expectPbes2(try encrypted.expect(0x30), rounds);
        const bags = try dataOf(try infos.expect(0x30));
        try infos.finish();
        try Der.validate(bags, .{});
        var held = (try Der.single(bags, 0x30)).reader();
        var bag = (try held.expect(0x30)).reader();
        try held.finish();
        try expect.equalSlices(u8, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x02", (try bag.expect(6)).value);
        var shrouded = (try Der.single((try bag.expect(0xa0)).value, 0x30)).reader();
        const key_salt = try expectPbes2(try shrouded.expect(0x30), rounds);
        try std.testing.expect(!std.mem.eql(u8, certificates_salt, key_salt));
        // friendlyName, a BMPString of "ab", and localKeyId, the leaf's SHA-1: the shorter first.
        var id_wanted: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(chain[0], &id_wanted, .{});
        const attributes = (try bag.expect(0x31)).value;
        try bag.finish();
        try expect.equalSlices(u8, "\x30\x13\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x14\x31\x06\x1e\x04\x00a\x00b" ++
            "\x30\x23\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x15\x31\x16\x04\x14", attributes[0 .. attributes.len - 20]);
        try expect.equalSlices(u8, &id_wanted, attributes[attributes.len - 20 ..]);
    }
}

/// The content octets of a ContentInfo of type data.
fn dataOf(info: Der.Element) ![]const u8 {
    var r = info.reader();
    try expect.equalSlices(u8, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01", (try r.expect(6)).value);
    return (try Der.single((try r.expect(0xa0)).value, 4)).value;
}

test "a key alone is a PKCS#12 file, and a certificate not the key's makes none" {
    const key = try p256();
    defer key.deinit();
    const file = try Pkcs12.write(gpa, io, key, &.{}, password, .{ .iterations = rounds });
    defer gpa.free(file);
    const p12 = try Pkcs12.parse(gpa, file, .{ .passphrase = password });
    defer p12.deinit();
    try expectSecret(key, p12.key.?);
    try expect.equal(@as(usize, 0), p12.certificates.len);
    try expect.failure(error.KeyMismatch, Pkcs12.write(gpa, io, key, chain[1..], password, .{}));
    try expect.failure(error.InvalidDer, Pkcs12.write(gpa, io, key, &.{ chain[0], "junk" }, password, .{}));
    for ([_][]const u8{ "", "\xff" }) |name| try expect.failure(error.InvalidName, Pkcs12.write(gpa, io, key, &chain, password, .{ .name = name }));
    const many: [Pkcs12.max_written_certificates + 1][]const u8 = @splat(chain[0]);
    try expect.failure(error.CertificateLimit, Pkcs12.write(gpa, io, key, &many, password, .{}));
}

test "writing a key and a file releases what it took, whichever allocation fails" {
    const key = try p256();
    defer key.deinit();
    var no_resize = NoResize.init(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), struct {
        fn run(allocator: std.mem.Allocator, held: PrivateKey) !void {
            const der = try held.encryptedPkcs8(allocator, io, password, .{ .iterations = rounds });
            allocator.free(der);
        }
    }.run, .{key});
    // The file's writer alone, at one round: reading it back has its own test, and each failure would
    // cost the derivations before it.
    var secret = try Pbe.Password.init(gpa, password, false, .{});
    defer secret.deinit(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), struct {
        fn run(allocator: std.mem.Allocator, held: PrivateKey, form: *const Pbe.Password) !void {
            const shrouded = try held.encryptedInfo(allocator, io, password, 1);
            defer allocator.free(shrouded);
            const file = try Writer.write(allocator, io, .{ .shrouded = shrouded, .certificates = &chain, .name = "ab" }, form, 1, .hmac_sha256);
            allocator.free(file);
        }
    }.run, .{ key, &secret });
}
