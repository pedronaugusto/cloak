//! A PKCS#12 file (RFC 7292) written: its certificates in one encrypted content, its key shrouded in a
//! second, and the MAC over both, in the shape OpenSSL gives a file. What the bags hold is the
//! caller's, checked by `Pkcs12.write`, which also reads the file back.
const std = @import("std");
const aegis = @import("aegis");
const Builder = @import("../wire/Builder.zig");
const Kdf = @import("Kdf.zig");
const Pbe = @import("Pbe.zig");
const Walker = @import("Pkcs12.zig");
const Sha1 = @import("../crypto/sha1.zig").Sha1;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// How the file is authenticated.
pub const Mac = enum {
    /// HMAC-SHA-256 under RFC 7292 appendix B's derivation: what every reader of a modern file knows.
    hmac_sha256,
    /// PBMAC1 (RFC 9579): PBKDF2 and HMAC-SHA-256, for readers that have it.
    pbmac1,
};

/// What a file holds: the key's EncryptedPrivateKeyInfo, the certificates' DER with the key's first,
/// and the name programs show for them, UTF-8.
pub const Contents = struct { shrouded: []const u8, certificates: []const []const u8, name: ?[]const u8 };

const oid_friendly_name = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x14";
const oid_local_key_id = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x15";
const oid_sha256 = Walker.oid_sha2_prefix ++ "\x01";
const bag_shrouded_key = Walker.oid_bag_prefix ++ "\x02";
const bag_certificate = Walker.oid_bag_prefix ++ "\x03";

/// The file, the caller's. `password` has a BMP form.
pub fn write(gpa: std.mem.Allocator, io: std.Io, contents: Contents, password: *const Pbe.Password, rounds: u32, mac: Mac) (Pbe.EncryptError)![]u8 {
    @setRuntimeSafety(true);
    var safe = Builder.init(gpa);
    defer safe.deinit();
    const infos = try safe.open(0x30);
    if (contents.certificates.len != 0) try certificatesInfo(&safe, io, contents, password.utf8, rounds);
    try keyInfo(&safe, contents);
    try safe.close(infos);
    var b = Builder.init(gpa);
    defer b.deinit();
    const pfx = try b.open(0x30);
    try b.small(3);
    const info = try b.open(0x30);
    try b.element(0x06, Walker.oid_data);
    const content = try b.open(0xa0);
    try b.element(0x04, safe.written());
    try b.close(content);
    try b.close(info);
    try macData(&b, io, safe.written(), password, rounds, mac);
    try b.close(pfx);
    return b.toOwnedSlice();
}

/// The certificates' bags in one EncryptedData (RFC 5652 section 8).
fn certificatesInfo(safe: *Builder, io: std.Io, contents: Contents, password: []const u8, rounds: u32) Pbe.EncryptError!void {
    @setRuntimeSafety(true);
    var plain = Builder.init(safe.gpa);
    defer plain.deinit();
    const bags = try plain.open(0x30);
    for (contents.certificates, 0..) |der, i| {
        const bag = try plain.open(0x30);
        try plain.element(0x06, bag_certificate);
        const value = try plain.open(0xa0);
        const cert = try plain.open(0x30);
        try plain.element(0x06, Walker.oid_x509_certificate);
        const wrapped = try plain.open(0xa0);
        try plain.element(0x04, der);
        try plain.close(wrapped);
        try plain.close(cert);
        try plain.close(value);
        if (i == 0) try attributes(&plain, contents);
        try plain.close(bag);
    }
    try plain.close(bags);
    const info = try safe.open(0x30);
    try safe.element(0x06, Walker.oid_encrypted_data);
    const content = try safe.open(0xa0);
    const data = try safe.open(0x30);
    try safe.small(0);
    const encrypted = try safe.open(0x30);
    try safe.element(0x06, Walker.oid_data);
    // encryptedContent [0] IMPLICIT OCTET STRING.
    try Pbe.encrypt(safe, io, plain.written(), password, rounds, 0x80);
    try safe.close(encrypted);
    try safe.close(data);
    try safe.close(content);
    try safe.close(info);
}

/// The key's shrouded bag, in plain data: the bag is encrypted itself.
fn keyInfo(safe: *Builder, contents: Contents) Builder.Error!void {
    @setRuntimeSafety(true);
    const info = try safe.open(0x30);
    try safe.element(0x06, Walker.oid_data);
    const content = try safe.open(0xa0);
    const octets = try safe.open(0x04);
    const bags = try safe.open(0x30);
    const bag = try safe.open(0x30);
    try safe.element(0x06, bag_shrouded_key);
    const value = try safe.open(0xa0);
    try safe.raw(contents.shrouded);
    try safe.close(value);
    try attributes(safe, contents);
    try safe.close(bag);
    try safe.close(bags);
    try safe.close(octets);
    try safe.close(content);
    try safe.close(info);
}

/// The attributes that pair the key with its certificate: localKeyId, by convention the certificate's
/// SHA-1, a label nothing trusts, and the friendly name. None without either.
fn attributes(b: *Builder, contents: Contents) Builder.Error!void {
    @setRuntimeSafety(true);
    if (contents.certificates.len == 0 and contents.name == null) return;
    const set = try b.open(0x31);
    if (contents.name) |name| {
        const text = try b.gpa.alloc(u8, 2 * name.len);
        defer b.gpa.free(text);
        try attribute(b, oid_friendly_name, 0x1e, text[0..Pbe.utf16(text, name)]);
    }
    if (contents.certificates.len != 0) {
        var id: [20]u8 = undefined;
        Sha1.hash(contents.certificates[0], &id, .{});
        try attribute(b, oid_local_key_id, 0x04, &id);
    }
    try b.closeSetOf(set);
}

fn attribute(b: *Builder, oid: []const u8, tag: u8, value: []const u8) Builder.Error!void {
    const item = try b.open(0x30);
    try b.element(0x06, oid);
    const values = try b.open(0x31);
    try b.element(tag, value);
    try b.close(values);
    try b.close(item);
}

/// MacData over the authenticated safe's content octets.
fn macData(b: *Builder, io: std.Io, content: []const u8, password: *const Pbe.Password, rounds: u32, mac: Mac) Pbe.EncryptError!void {
    @setRuntimeSafety(true);
    var salt: [Pbe.salt_length]u8 = undefined;
    try io.randomSecure(&salt);
    var key_owner = aegis.Secret([32]u8).init(undefined);
    defer key_owner.deinit();
    const key = key_owner.exposeMut();
    const derived = switch (mac) {
        .hmac_sha256 => Pbe.pkcs12Kdf(Sha256, b.gpa, 3, password.bmpForm() catch return error.InvalidPassword, &salt, rounds, key),
        .pbmac1 => Pbe.pbkdf2(.sha256, key, password.utf8, &salt, rounds),
    };
    derived catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // The rounds and the passphrase were held to their limits before.
        else => return error.KdfLimit,
    };
    var keyed_owner = aegis.Secret(Kdf.Keyed(Sha256)).init(undefined);
    defer keyed_owner.deinit();
    const keyed = keyed_owner.exposeMut();
    keyed.init(key);
    var digest: [32]u8 = undefined;
    keyed.mac(&digest, content, "");
    const data = try b.open(0x30);
    const info = try b.open(0x30);
    const algorithm = try b.open(0x30);
    switch (mac) {
        .hmac_sha256 => {
            try b.element(0x06, oid_sha256);
            try b.element(0x05, "");
        },
        .pbmac1 => {
            try b.element(0x06, Walker.oid_pbmac1);
            const parameters = try b.open(0x30);
            try Pbe.writePbkdf2(b, &salt, rounds, key.len);
            try b.raw(Pbe.hmac_sha256);
            try b.close(parameters);
        },
    }
    try b.close(algorithm);
    try b.element(0x04, &digest);
    try b.close(info);
    // PBMAC1 has its own salt and rounds; these repeat them, as OpenSSL does (RFC 9579 section 5).
    try b.element(0x04, &salt);
    try b.small(rounds);
    try b.close(data);
}
