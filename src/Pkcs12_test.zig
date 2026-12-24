const std = @import("std");
const expect = @import("shakedown").expect;
const cloak = @import("root.zig");
const Pkcs12 = @import("Pkcs12.zig");
const PrivateKey = @import("PrivateKey.zig");
const certificate = @import("certificate.zig");
const testdata = @import("testdata");
const Builder = @import("wire/Builder.zig");

const dir = "credentials/testdata/pkcs12/";
const root = testdata.file(dir ++ "root.der");
const inter = testdata.file(dir ++ "inter.der");
const password = "correct-horse";

const Kind = enum { p256, p384, rsa, ed25519 };
fn leafOf(kind: Kind) []const u8 {
    return switch (kind) {
        .p256 => testdata.file(dir ++ "p256.der"),
        .p384 => testdata.file(dir ++ "p384.der"),
        .rsa => testdata.file(dir ++ "rsa.der"),
        .ed25519 => testdata.file(dir ++ "ed25519.der"),
    };
}
fn keyOf(kind: Kind) []const u8 {
    return switch (kind) {
        .p256 => testdata.file(dir ++ "p256.key.der"),
        .p384 => testdata.file(dir ++ "p384.key.der"),
        .rsa => testdata.file(dir ++ "rsa.key.der"),
        .ed25519 => testdata.file(dir ++ "ed25519.key.der"),
    };
}

/// A file every writer made from the same PKI, and what reading it gives.
const Fixture = struct { name: []const u8, bytes: []const u8, kind: Kind = .p256, passphrase: ?[]const u8 = password, chain: enum { full, leaf } = .full, require_mac: bool = true };
const fixtures = [_]Fixture{
    // OpenSSL 4.0.3
    .{ .name = "p256.default", .bytes = testdata.file(dir ++ "p256.default.p12") },
    .{ .name = "p384.default", .bytes = testdata.file(dir ++ "p384.default.p12"), .kind = .p384 },
    .{ .name = "rsa.default", .bytes = testdata.file(dir ++ "rsa.default.p12"), .kind = .rsa },
    .{ .name = "ed25519.default", .bytes = testdata.file(dir ++ "ed25519.default.p12"), .kind = .ed25519 },
    .{ .name = "p256.legacy", .bytes = testdata.file(dir ++ "p256.legacy.p12") },
    .{ .name = "rsa.legacy", .bytes = testdata.file(dir ++ "rsa.legacy.p12"), .kind = .rsa },
    .{ .name = "p256.pbmac1", .bytes = testdata.file(dir ++ "p256.pbmac1.p12") },
    .{ .name = "p256.pbmac1-sha512", .bytes = testdata.file(dir ++ "p256.pbmac1-sha512.p12") },
    .{ .name = "p256.mixed", .bytes = testdata.file(dir ++ "p256.mixed.p12") },
    .{ .name = "p256.pbe-2des-rc2-128", .bytes = testdata.file(dir ++ "p256.pbe-2des-rc2-128.p12") },
    .{ .name = "p256.noenc", .bytes = testdata.file(dir ++ "p256.noenc.p12") },
    .{ .name = "p256.nomac", .bytes = testdata.file(dir ++ "p256.nomac.p12"), .require_mac = false },
    .{ .name = "p256.iter1", .bytes = testdata.file(dir ++ "p256.iter1.p12") },
    .{ .name = "p256.iter2048", .bytes = testdata.file(dir ++ "p256.iter2048.p12") },
    .{ .name = "p256.empty-password", .bytes = testdata.file(dir ++ "p256.empty-password.p12"), .passphrase = "" },
    .{ .name = "p256.empty-password null", .bytes = testdata.file(dir ++ "p256.empty-password.p12"), .passphrase = null },
    .{ .name = "p256.empty-password.legacy", .bytes = testdata.file(dir ++ "p256.empty-password.legacy.p12"), .passphrase = "" },
    .{ .name = "p256.unicode", .bytes = testdata.file(dir ++ "p256.unicode.p12"), .passphrase = "pässwörd😀" },
    .{ .name = "p256.unicode.legacy", .bytes = testdata.file(dir ++ "p256.unicode.legacy.p12"), .passphrase = "pässwörd😀" },
    // NSS pk12util 3.128: BER with indefinite lengths and chunked strings
    .{ .name = "nss", .bytes = testdata.file(dir ++ "nss.p12") },
    .{ .name = "nss.legacy", .bytes = testdata.file(dir ++ "nss.legacy.p12") },
    // go-pkcs12 v0.7.4
    .{ .name = "go.modern", .bytes = testdata.file(dir ++ "go.modern.p12") },
    .{ .name = "go.modern2023", .bytes = testdata.file(dir ++ "go.modern2023.p12") },
    .{ .name = "go.legacy", .bytes = testdata.file(dir ++ "go.legacy.p12") },
    .{ .name = "go.legacydes", .bytes = testdata.file(dir ++ "go.legacydes.p12") },
    .{ .name = "go.passwordless", .bytes = testdata.file(dir ++ "go.passwordless.p12"), .passphrase = null, .require_mac = false },
    // Python cryptography 46.0.5
    .{ .name = "python.aes", .bytes = testdata.file(dir ++ "python.aes.p12") },
    .{ .name = "python.3des", .bytes = testdata.file(dir ++ "python.3des.p12") },
    .{ .name = "python.unencrypted", .bytes = testdata.file(dir ++ "python.unencrypted.p12"), .passphrase = null },
    // macOS security export: the identity alone
    .{ .name = "macos", .bytes = testdata.file(dir ++ "macos.p12"), .chain = .leaf },
};

/// The same key: one public half, and one signature under the same noise.
fn expectSameKey(a: PrivateKey, b: PrivateKey, kind: Kind) !void {
    var ka: [PrivateKey.max_public_key_info]u8 = undefined;
    var kb: [PrivateKey.max_public_key_info]u8 = undefined;
    try expect.equalSlices(u8, b.publicKeyInfo(&kb), a.publicKeyInfo(&ka));
    const algorithm: certificate.Algorithm.Signature = switch (kind) {
        .p256 => .{ .ecdsa = .sha256 },
        .p384 => .{ .ecdsa = .sha384 },
        .rsa => .{ .rsa = .sha256 },
        .ed25519 => .ed25519,
    };
    var noise: [PrivateKey.max_noise]u8 = @splat(7);
    var sa: [PrivateKey.max_signature]u8 = undefined;
    var sb: [PrivateKey.max_signature]u8 = undefined;
    try expect.equalSlices(u8, try b.sign(algorithm, "m", noise[0..b.noiseLength()], &sb), try a.sign(algorithm, "m", noise[0..a.noiseLength()], &sa));
}

test "credential PKCS#12 reads every writer's file into the key and its chain, leaf first" {
    const gpa = std.testing.allocator;
    for (fixtures) |f| {
        errdefer std.debug.print("fixture {s}\n", .{f.name});
        const p12 = try Pkcs12.parse(gpa, f.bytes, .{ .passphrase = f.passphrase, .require_mac = f.require_mac });
        defer p12.deinit();
        const expected: []const []const u8 = switch (f.chain) {
            .full => &.{ leafOf(f.kind), inter, root },
            .leaf => &.{leafOf(f.kind)},
        };
        try expect.equal(expected.len, p12.chain().len);
        try expect.equal(expected.len, p12.certificates.len);
        for (expected, p12.chain()) |want, got| try expect.equalSlices(u8, want, got);
        const reference = try PrivateKey.parse(gpa, keyOf(f.kind), .{});
        defer reference.deinit();
        try expectSameKey(p12.key.?, reference, f.kind);
        // What it reads is what an Identity takes.
        const identity = try cloak.Identity.init(gpa, p12.chain(), p12.key.?, .{});
        identity.deinit();
    }
}

test "credential PKCS#12 trust stores give their certificates in file order and no key" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{ testdata.file(dir ++ "truststore.p12"), testdata.file(dir ++ "go.truststore.p12") }) |bytes| {
        const p12 = try Pkcs12.parse(gpa, bytes, .{ .passphrase = password });
        defer p12.deinit();
        try std.testing.expect(p12.key == null);
        try expect.equal(0, p12.chain().len);
        try expect.equal(2, p12.certificates.len);
        try expect.equalSlices(u8, root, p12.certificates[0]);
        try expect.equalSlices(u8, inter, p12.certificates[1]);
    }
}

/// A file without encryption or a MAC: `key`'s bag, then each of `certificates`'s, in that order.
fn plainFile(key: []const u8, certificates: []const []const u8) ![]u8 {
    const gpa = std.testing.allocator;
    const data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
    const bag_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01";
    var b = Builder.init(gpa);
    defer b.deinit();
    const pfx = try b.open(0x30);
    try b.small(3);
    // The authenticated safe, and its one SafeContents: each a ContentInfo of type data.
    const outer = try b.open(0x30);
    try b.element(0x06, data_oid);
    const outer_content = try b.open(0xa0);
    const outer_octets = try b.open(0x04);
    const safe = try b.open(0x30);
    const inner = try b.open(0x30);
    try b.element(0x06, data_oid);
    const inner_content = try b.open(0xa0);
    const inner_octets = try b.open(0x04);
    const bags = try b.open(0x30);
    const key_bag = try b.open(0x30);
    try b.element(0x06, bag_oid ++ "\x01");
    const key_value = try b.open(0xa0);
    try b.raw(key);
    try b.close(key_value);
    try b.close(key_bag);
    for (certificates) |der| {
        const bag = try b.open(0x30);
        try b.element(0x06, bag_oid ++ "\x03");
        const value = try b.open(0xa0);
        const held = try b.open(0x30);
        try b.element(0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01");
        const content = try b.open(0xa0);
        try b.element(0x04, der);
        try b.close(content);
        try b.close(held);
        try b.close(value);
        try b.close(bag);
    }
    for ([_]Builder.Mark{ bags, inner_octets, inner_content, inner, safe, outer_octets, outer_content, outer, pfx }) |mark| try b.close(mark);
    return b.toOwnedSlice();
}

test "credential PKCS#12 keeps the certificates outside the chain in file order, wherever the leaf is" {
    const gpa = std.testing.allocator;
    const leaf = leafOf(.p256);
    const a = leafOf(.p384);
    const b = leafOf(.ed25519);
    const c = leafOf(.rsa);
    for ([_][]const []const u8{ &.{ leaf, a, b, c }, &.{ a, leaf, b, c }, &.{ a, b, leaf, c }, &.{ a, b, c, leaf } }) |order| {
        const bytes = try plainFile(keyOf(.p256), order);
        defer gpa.free(bytes);
        const p12 = try Pkcs12.parse(gpa, bytes, .{ .require_mac = false });
        defer p12.deinit();
        try expect.equal(1, p12.chain_length);
        try expect.equal(4, p12.certificates.len);
        for ([_][]const u8{ leaf, a, b, c }, p12.certificates) |want, got| try expect.equalSlices(u8, want, got);
    }
    // With the issuers in the file too, before the leaf and between the others.
    const bytes = try plainFile(keyOf(.p256), &.{ root, a, inter, b, leaf, c });
    defer gpa.free(bytes);
    const p12 = try Pkcs12.parse(gpa, bytes, .{ .require_mac = false });
    defer p12.deinit();
    try expect.equal(3, p12.chain_length);
    try expect.equal(6, p12.certificates.len);
    for ([_][]const u8{ leaf, inter, root, a, b, c }, p12.certificates) |want, got| try expect.equalSlices(u8, want, got);
}

test "credential PKCS#12 takes a chain's issuer by its signature among certificates of its name" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Issue = @import("Issue.zig");
    const Template = @import("certificate/Template.zig");
    const middle: Template.Certificate = .{
        .subject = .{ .attributes = &.{.{ .common_name = "cloak test intermediate" }} },
        .not_before = .fromNanoseconds(1_700_000_000 * std.time.ns_per_s),
        .not_after = .fromNanoseconds(1_900_000_000 * std.time.ns_per_s),
        .ca = .{},
        .key_usage = .{ .key_cert_sign = true },
    };
    var top = middle;
    top.subject = .{ .attributes = &.{.{ .common_name = "cloak test root" }} };
    var end = middle;
    end.subject = .{ .attributes = &.{.{ .common_name = "cloak test leaf" }} };
    end.ca = null;
    end.key_usage = null;
    var info: [PrivateKey.max_public_key_info]u8 = undefined;
    const top_key = try PrivateKey.generate(gpa, io, .ed25519);
    defer top_key.deinit();
    const top_der = try Issue.issue(gpa, io, &top, top_key.publicKeyInfo(&info), .{ .key = top_key });
    defer gpa.free(top_der);
    // One intermediate CA before and after it changed its key: the leaf is of the second.
    const old_key = try PrivateKey.generate(gpa, io, .ed25519);
    defer old_key.deinit();
    const old = try Issue.issue(gpa, io, &middle, old_key.publicKeyInfo(&info), .{ .key = top_key, .certificate = top_der });
    defer gpa.free(old);
    const new_key = try PrivateKey.generate(gpa, io, .ed25519);
    defer new_key.deinit();
    const new = try Issue.issue(gpa, io, &middle, new_key.publicKeyInfo(&info), .{ .key = top_key, .certificate = top_der });
    defer gpa.free(new);
    const key = try PrivateKey.generate(gpa, io, .ed25519);
    defer key.deinit();
    const leaf = try Issue.issue(gpa, io, &end, key.publicKeyInfo(&info), .{ .key = new_key, .certificate = new });
    defer gpa.free(leaf);
    var written = try key.pkcs8(gpa);
    defer written.deinit(gpa);
    for ([_][]const []const u8{ &.{ leaf, old, new, top_der }, &.{ old, top_der, new, leaf } }) |order| {
        const bytes = try plainFile(written.expose(), order);
        defer gpa.free(bytes);
        const p12 = try Pkcs12.parse(gpa, bytes, .{ .require_mac = false });
        defer p12.deinit();
        try expect.equal(@as(usize, 3), p12.chain().len);
        for ([_][]const u8{ leaf, new, top_der, old }, p12.certificates) |want, got| try expect.equalSlices(u8, want, got);
    }
}

/// A file of `count` encrypted contents, each an empty SafeContents under PBES2 (PBKDF2 of one
/// round, AES-128-CBC), without a MAC.
fn encryptedContents(count: usize) ![]u8 {
    const gpa = std.testing.allocator;
    const Pbe = @import("credentials/Pbe.zig");
    const data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
    const salt = "saltsalt";
    var key: [16]u8 = undefined;
    try Pbe.pbkdf2(.sha256, &key, password, salt, 1);
    const iv: [16]u8 = @splat(0);
    // An empty SEQUENCE and its padding: one block, which a zero IV leaves as it is.
    var block: [16]u8 = @splat(14);
    block[0..2].* = "\x30\x00".*;
    var sealed: [16]u8 = undefined;
    std.crypto.core.aes.Aes128.initEnc(key).encrypt(&sealed, &block);

    var a = Builder.init(gpa);
    defer a.deinit();
    const algorithm = try a.open(0x30);
    try a.element(0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d");
    const parameters = try a.open(0x30);
    const kdf = try a.open(0x30);
    try a.element(0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c");
    const kdf_parameters = try a.open(0x30);
    try a.element(0x04, salt);
    try a.small(1);
    const prf = try a.open(0x30);
    try a.element(0x06, "\x2a\x86\x48\x86\xf7\x0d\x02\x09");
    try a.element(0x05, "");
    for ([_]Builder.Mark{ prf, kdf_parameters, kdf }) |mark| try a.close(mark);
    const scheme = try a.open(0x30);
    try a.element(0x06, "\x60\x86\x48\x01\x65\x03\x04\x01\x02");
    try a.element(0x04, &iv);
    for ([_]Builder.Mark{ scheme, parameters, algorithm }) |mark| try a.close(mark);

    var b = Builder.init(gpa);
    defer b.deinit();
    const pfx = try b.open(0x30);
    try b.small(3);
    const outer = try b.open(0x30);
    try b.element(0x06, data_oid);
    const outer_content = try b.open(0xa0);
    const outer_octets = try b.open(0x04);
    const safe = try b.open(0x30);
    for (0..count) |_| {
        const info = try b.open(0x30);
        try b.element(0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06");
        const content = try b.open(0xa0);
        const data = try b.open(0x30);
        try b.small(0);
        const encrypted = try b.open(0x30);
        try b.element(0x06, data_oid);
        try b.raw(a.written());
        try b.element(0x80, &sealed);
        for ([_]Builder.Mark{ encrypted, data, content, info }) |mark| try b.close(mark);
    }
    for ([_]Builder.Mark{ safe, outer_octets, outer_content, outer, pfx }) |mark| try b.close(mark);
    return b.toOwnedSlice();
}

test "credential PKCS#12 bounds the password derivations of a whole file, whatever each content holds" {
    const gpa = std.testing.allocator;
    // Eight encrypted contents are read, and hold nothing.
    const within = try encryptedContents(8);
    defer gpa.free(within);
    try expect.failure(error.Empty, Pkcs12.parse(gpa, within, .{ .passphrase = password, .require_mac = false }));
    const past = try encryptedContents(9);
    defer gpa.free(past);
    try expect.failure(error.KdfLimit, Pkcs12.parse(gpa, past, .{ .passphrase = password, .require_mac = false }));
    // The MAC, the certificates' content and the shrouded key are one each.
    const bytes = testdata.file(dir ++ "p256.iter1.p12");
    const p12 = try Pkcs12.parse(gpa, bytes, .{ .passphrase = password, .limits = .{ .derivations = .fromRaw(3) } });
    p12.deinit();
    for (0..3) |derivations| {
        try expect.failure(error.KdfLimit, Pkcs12.parse(gpa, bytes, .{ .passphrase = password, .limits = .{ .derivations = .fromRaw(derivations) } }));
    }
}

test "credential PKCS#12 refuses a wrong, missing or tampered password before decrypting" {
    const gpa = std.testing.allocator;
    const bytes = testdata.file(dir ++ "p256.iter1.p12");
    try expect.failure(error.BadPassword, Pkcs12.parse(gpa, bytes, .{ .passphrase = "wrong" }));
    try expect.failure(error.PasswordRequired, Pkcs12.parse(gpa, bytes, .{}));
    try expect.failure(error.BadPassword, Pkcs12.parse(gpa, testdata.file(dir ++ "p256.unicode.legacy.p12"), .{ .passphrase = "passwrd" }));
    // Bytes that are not UTF-8 have no BMP form for the appendix B MAC, and key PBMAC1 to a MAC
    // that does not verify: neither opens the file.
    try expect.failure(error.InvalidPassword, Pkcs12.parse(gpa, bytes, .{ .passphrase = "\xff\xfe" }));
    try expect.failure(error.BadPassword, Pkcs12.parse(gpa, testdata.file(dir ++ "p256.pbmac1.p12"), .{ .passphrase = "\xff\xfe" }));
    // Any byte of the authenticated safe changed fails the MAC, whatever it was.
    var tampered = bytes.*;
    for ([_]usize{ 64, tampered.len / 2, tampered.len - 120 }) |at| {
        tampered = bytes.*;
        tampered[at] ^= 0x01;
        if (Pkcs12.parse(gpa, &tampered, .{ .passphrase = password })) |p12| {
            p12.deinit();
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "credential PKCS#12 refuses a file without a MAC unless the caller takes it unauthenticated" {
    const gpa = std.testing.allocator;
    try expect.failure(error.Unauthenticated, Pkcs12.parse(gpa, testdata.file(dir ++ "p256.nomac.p12"), .{ .passphrase = password }));
    try expect.failure(error.Unauthenticated, Pkcs12.parse(gpa, testdata.file(dir ++ "go.passwordless.p12"), .{}));
}

test "credential PKCS#12 bounds hostile files before the work" {
    const gpa = std.testing.allocator;
    const bytes = testdata.file(dir ++ "p256.iter2048.p12");
    try expect.failure(error.KdfLimit, Pkcs12.parse(gpa, bytes, .{ .passphrase = password, .limits = .{ .iterations = .fromRaw(2047) } }));
    // A password past the bound is refused before the MAC's KDF reads it.
    const long: [4097]u8 = @splat('p');
    try expect.failure(error.KdfLimit, Pkcs12.parse(gpa, bytes, .{ .passphrase = &long }));
    try expect.failure(error.KdfLimit, Pkcs12.parse(gpa, bytes, .{ .passphrase = password, .limits = .{ .password_bytes = .fromRaw(password.len - 1) } }));
    try expect.failure(error.KdfLimit, Pkcs12.parse(gpa, testdata.file(dir ++ "p256.pbmac1.p12"), .{ .passphrase = &long }));
    try expect.failure(error.InputLimit, Pkcs12.parse(gpa, bytes, .{ .passphrase = password, .limits = .{ .bytes = .fromRaw(1000) } }));
    try expect.failure(error.CertificateLimit, Pkcs12.parse(gpa, bytes, .{ .passphrase = password, .certificates = 2 }));
    try expect.failure(error.BagLimit, Pkcs12.parse(gpa, bytes, .{ .passphrase = password, .limits = .{ .bags = .fromRaw(3) } }));
}

/// Counts the byte blocks freed, and those with a byte that is not zero. `SecretBytes` erases a
/// block and frees it raw, so it arrives here zeroed in every build; one from `Allocator.free`
/// arrives as it was left, or filled with `undefined` where runtime safety is on.
const Erasure = struct {
    backing: std.mem.Allocator,
    observed: usize = 0,
    dirty: usize = 0,

    fn allocator(self: *Erasure) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn of(raw: *anyopaque) *Erasure {
        return @ptrCast(@alignCast(raw)); // this vtable receives the live aligned Erasure owned by the test
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        return of(raw).backing.rawAlloc(len, alignment, ret);
    }
    fn free(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self = of(raw);
        // Bytes alone: the lists of certificates are of aligned elements.
        if (alignment == .@"1") {
            self.observed += 1;
            self.dirty += @intFromBool(!std.mem.allEqual(u8, bytes, 0));
        }
        self.backing.rawFree(bytes, alignment, ret);
    }
};

test "credential PKCS#12 erases every layer of a file it read, an unencrypted key's too" {
    for ([_]Fixture{
        .{ .name = "p256.noenc", .bytes = testdata.file(dir ++ "p256.noenc.p12") },
        .{ .name = "python.unencrypted", .bytes = testdata.file(dir ++ "python.unencrypted.p12"), .passphrase = null },
        .{ .name = "p256.iter1", .bytes = testdata.file(dir ++ "p256.iter1.p12") },
    }) |f| {
        errdefer std.debug.print("fixture {s}\n", .{f.name});
        var erasure: Erasure = .{ .backing = std.testing.allocator };
        const p12 = try Pkcs12.parse(erasure.allocator(), f.bytes, .{ .passphrase = f.passphrase });
        // The file's certificates are the result's, freed with it.
        defer p12.deinit();
        try std.testing.expect(p12.key != null);
        // The file, its authenticated safe and at least one SafeContents.
        try std.testing.expect(erasure.observed >= 3);
        try expect.equal(@as(usize, 0), erasure.dirty);
    }
}

test "credential PKCS#12 keys under PKCS#12 PBE read as encrypted PKCS#8 too" {
    const gpa = std.testing.allocator;
    const reference = try PrivateKey.parse(gpa, keyOf(.p256), .{});
    defer reference.deinit();
    for ([_][]const u8{ testdata.file(dir ++ "p256.pbe-sha1-3des.pk8.pem"), testdata.file(dir ++ "p256.pbe-sha1-rc2-40.pk8.pem") }) |pem| {
        const key = try PrivateKey.parse(gpa, pem, .{ .passphrase = password });
        defer key.deinit();
        try expectSameKey(key, reference, .p256);
        try expect.failure(error.BadPassword, PrivateKey.parse(gpa, pem, .{ .passphrase = "wrong" }));
    }
}

test "fuzz PKCS#12 container parsing" {
    const shakedown = @import("shakedown");
    try shakedown.check(std.testing.allocator, {}, struct {
        fn run(_: void, case: *shakedown.Case) !void {
            const inputs = @import("testing/inputs.zig");
            var buffer: [8192]u8 = undefined;
            // Unauthenticated, one-iteration files: the mutations reach the decryptors and bags.
            const seeds = [_][]const u8{ testdata.file(dir ++ "p256.iter1.p12"), testdata.file(dir ++ "p256.nomac.p12"), testdata.file(dir ++ "go.passwordless.p12"), testdata.file(dir ++ "nss.legacy.p12")[0..64] };
            const input = inputs.draw(case, &buffer, &seeds, 64);
            const p12 = Pkcs12.parse(std.testing.allocator, input, .{ .passphrase = password, .require_mac = false, .limits = .{ .iterations = .fromRaw(4096) } }) catch return;
            defer p12.deinit();
            try std.testing.expect(p12.chain_length <= p12.certificates.len);
            if (p12.key) |key| if (p12.chain_length != 0) try std.testing.expect(key.matches(p12.certificates[0]));
        }
    }.run, .{ .cases = 128 });
}

test "fuzz PKCS#12 key bags, plain and shrouded" {
    const shakedown = @import("shakedown");
    try shakedown.check(std.testing.allocator, {}, struct {
        fn run(_: void, case: *shakedown.Case) !void {
            const inputs = @import("testing/inputs.zig");
            const Pbe = @import("credentials/Pbe.zig");
            const Key = @import("credentials/Key.zig");
            var buffer: [4096]u8 = undefined;
            const seeds = [_][]const u8{ keyOf(.p256), keyOf(.ed25519), shrouded_iter1 };
            const input = inputs.draw(case, &buffer, &seeds, 64);
            var bag_password = try Pbe.Password.init(std.testing.allocator, password, false, .{});
            defer bag_password.deinit(std.testing.allocator);
            for ([_]bool{ false, true }) |shrouded| {
                // a fuzzed bag may parse or not; the target asks only that neither crashes or leaks
                if (PrivateKey.parseBag(std.testing.allocator, input, shrouded, &bag_password, .{ .iterations = .fromRaw(4) })) |key| key.deinit() else |_| {}
            }
            var material: Key.Material = undefined;
            // a fuzzed key may parse or not; the target asks only that neither crashes or leaks
            if (Key.parsePlain(input, .{}, &material)) |_| std.crypto.secureZero(u8, std.mem.asBytes(&material)) else |_| {}
        }
    }.run, .{ .cases = 128 });
}

/// The P-256 key under PBES2 with one PBKDF2 round, as a shrouded bag holds it.
const shrouded_iter1 = testdata.file(dir ++ "p256.pbes2-iter1.pk8.der");
