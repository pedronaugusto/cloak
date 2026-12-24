//! Bounded key parsing into the material `PrivateKey` signs with.
const std = @import("std");
const bound = @import("../limit.zig");
const Secret = @import("aegis").Secret;
const aegis = @import("aegis");
const types = @import("../types.zig");
const SecretBytes = aegis.SecretBytes;
const Der = @import("../wire/Der.zig");
const Pem = @import("Pem.zig");
const Rsa = @import("Rsa.zig");
const p256 = @import("../crypto/p256.zig");
const p384 = @import("../crypto/p384.zig");
const p521 = @import("../crypto/p521.zig");
const x25519 = @import("../crypto/x25519.zig");
const Cbc = @import("Cbc.zig");
const Des3 = @import("Des3.zig");
const Pbe = @import("Pbe.zig");
const EdKey = @import("EdKey.zig");
const mldsa = @import("../crypto/mldsa.zig");
pub const Material = union(enum) { rsa: Rsa.Key, p256: Ec(p256), p384: Ec(p384), p521: Ec(p521), ed25519: Ed25519Key, mldsa: MlDsa, x25519: X25519Key };
/// An EC key on one of cloak's curves: the scalar d at the curve's width and the public point it
/// derives, SEC 1 uncompressed.
pub fn Ec(comptime curve: type) type {
    return struct {
        secret: [curve.scalar_length]u8,
        public: [curve.public_length]u8,
    };
}
/// An Ed25519 key: RFC 8032's 32-byte seed, then the public key it derives (the 64 bytes the
/// signer takes).
pub const Ed25519Key = struct {
    secret: [64]u8,

    pub fn public(self: *const Ed25519Key) *const [32]u8 {
        return self.secret[32..64];
    }
};
/// An X25519 key (RFC 7748), for key agreement alone: the 32-byte private key as given (clamped
/// where it is used) and the public key it makes.
pub const X25519Key = struct { secret: [32]u8, public: [32]u8 };
/// An ML-DSA key: the expanded private key (FIPS 204 skEncode), checked against itself, and
/// the public key it belongs to. The first `secretLength`/`publicLength` bytes are the key's.
/// `seed` is the 32-byte seed the key expands from (FIPS 204's xi) when it is known: a key
/// generated here, or read in a form that carries it; RFC 9881's PKCS#8 form is written from it.
pub const MlDsa = struct {
    level: mldsa.Level,
    secret: [mldsa.Scheme(.mldsa87).secret_key_length]u8,
    public: [mldsa.Scheme(.mldsa87).public_key_length]u8,
    seed: ?[mldsa.Scheme(.mldsa87).seed_length]u8,

    pub fn publicKey(self: *const MlDsa) []const u8 {
        return switch (self.level) {
            inline else => |tag| self.public[0..mldsa.Scheme(tag).public_key_length],
        };
    }
};
pub const Options = struct { passphrase: ?[]const u8 = null, bytes: aegis.units.Bytes(usize) = .literal("64KiB"), depth: types.Limit(.depth) = .fromRaw(24), elements: types.Limit(.elements) = .fromRaw(4096), iterations: types.Limit(.iterations) = .fromRaw(1_000_000), salt_bytes: aegis.units.Bytes(usize) = .literal("1KiB"), password_bytes: aegis.units.Bytes(usize) = .literal("4KiB") };
pub const ParseError = Der.Error || Pem.Error || Rsa.Error || Cbc.Error || error{ UnsupportedKey, UnsupportedEncryption, PasswordRequired, KdfLimit };
const oid_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
const oid_ec = "\x2a\x86\x48\xce\x3d\x02\x01";
const oid_ed = "\x2b\x65\x70";
const oid_x25519 = "\x2b\x65\x6e";
const oid_p256 = "\x2a\x86\x48\xce\x3d\x03\x01\x07";
const oid_p384 = "\x2b\x81\x04\x00\x22";
const oid_p521 = "\x2b\x81\x04\x00\x23";
/// id-ml-dsa-44, -65 and -87 (RFC 9881), the last byte apart.
const oid_mldsa_prefix = "\x60\x86\x48\x01\x65\x03\x04\x03";
/// Parses one private key into `out`, which holds it on success: key material is written where
/// it will live (the caller's aegis `Secret`, which erases what a failure leaves in it), never
/// returned by value through the frames between.
pub fn parse(gpa: std.mem.Allocator, bytes: []const u8, options: Options, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    comptime {
        if (std.options.side_channels_mitigations == .none) @compileError("cloak private-key construction requires std side-channel mitigations");
    }
    if (bound.over(bytes.len, options.bytes)) return error.InputLimit;
    if (options.passphrase) |password| if (bound.over(password.len, options.password_bytes)) return error.KdfLimit;
    // Armor may follow explanatory text, as `openssl pkcs12` writes it. What is one DER element
    // whole is a key in DER, whatever bytes it holds: text may start with its tag, the digit 0.
    const whole = if (Der.single(bytes, 0x30)) |_| true else |_| false;
    if (!whole and Pem.boundary(bytes, 0) != null) {
        var pem = Pem.init(bytes);
        var found = false;
        while (try pem.next(gpa, options.bytes.raw())) |decoded| {
            var block = decoded;
            defer block.deinit(gpa);
            // Beside the key: its certificates, and the curve's name `openssl ecparam -genkey` writes
            // before it, which an ECPrivateKey carries itself.
            if (std.mem.eql(u8, block.label, "CERTIFICATE") or std.mem.eql(u8, block.label, "EC PARAMETERS")) {
                try validate(block.der, options);
                continue;
            }
            if (found) return error.InvalidKey;
            const rsa_label = std.mem.eql(u8, block.label, "RSA PRIVATE KEY");
            const ec_label = std.mem.eql(u8, block.label, "EC PRIVATE KEY");
            const pkcs8_label = std.mem.eql(u8, block.label, "PRIVATE KEY");
            const encrypted_label = std.mem.eql(u8, block.label, "ENCRYPTED PRIVATE KEY");
            if (!rsa_label and !ec_label and !pkcs8_label and !encrypted_label) return error.UnsupportedKey;
            if (block.legacy) {
                if (!rsa_label and !ec_label) return error.InvalidKey;
                var plain = try legacy(gpa, block, options);
                defer plain.deinit(gpa);
                labelShape(plain.expose(), rsa_label, ec_label) catch |err| return openedError(err);
                parseDer(plain.expose(), options, out) catch |err| return openedError(err);
            } else if (encrypted_label) {
                try encrypted(gpa, block.der, options, out);
            } else {
                try labelShape(block.der, rsa_label, ec_label);
                try parseDer(block.der, options, out);
            }
            found = true;
        }
        if (!found) return error.InvalidKey;
        return;
    }
    try validate(bytes, options);
    var probe = (try Der.single(bytes, 0x30)).reader();
    if (probe.peek() == 0x30) return encrypted(gpa, bytes, options, out);
    return parseDer(bytes, options, out);
}
fn labelShape(bytes: []const u8, rsa: bool, ec: bool) ParseError!void {
    @setRuntimeSafety(true);
    var r = (try Der.single(bytes, 0x30)).reader();
    _ = try r.expect(2);
    const expected: u8 = if (rsa) 2 else if (ec) 4 else 0x30;
    if (r.peek() != expected) return error.InvalidKey;
}
fn validate(bytes: []const u8, options: Options) ParseError!void {
    @setRuntimeSafety(true);
    try Der.validate(bytes, .{ .bytes = options.bytes.raw(), .elements = options.elements.raw(), .depth = options.depth.raw() });
}
fn parseDer(bytes: []const u8, options: Options, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    try validate(bytes, options);
    var r = (try Der.single(bytes, 0x30)).reader();
    const version = try Der.number((try r.expect(2)).value);
    return switch (r.peek() orelse return error.InvalidKey) {
        0x30 => if (version <= 1) pkcs8(&r, version == 1, options, out) else error.InvalidKey,
        2 => if (version == 0) rsaKey(bytes, out) else error.InvalidKey,
        4 => if (version == 1) sec1(bytes, null, out) else error.InvalidKey,
        else => error.InvalidKey,
    };
}
/// An RSAPrivateKey, parsed straight into `out`'s RSA arm.
fn rsaKey(bytes: []const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    out.* = .{ .rsa = undefined };
    try Rsa.parse(bytes, &out.rsa);
}
/// The rest of a PKCS#8 key after its version (RFC 5958 section 2): version 1 (`paired`) holds the
/// public key too, which must be the one the private key makes; version 0 holds none.
fn pkcs8(r: *Der.Reader, paired: bool, options: Options, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    var algorithm = (try r.expect(0x30)).reader();
    const id = (try algorithm.expect(6)).value;
    const parameter = if (!algorithm.empty()) try algorithm.next() else null;
    try algorithm.finish();
    const key = (try r.expect(4)).value;
    // Attributes are SET OF Attribute in an implicit context wrapper.
    if (r.peek() == 0xa0) {
        try attributes((try r.next()).value);
    }
    const public = if (paired) try Der.octetBits((try r.expect(0x81)).value) else null;
    try r.finish();
    try validate(key, options);
    try private(id, parameter, key, out);
    if (public) |p| if (!try isPublic(out, p)) return error.InvalidKey;
}
/// Whether `bytes`, a subjectPublicKey, is `material`'s public half.
fn isPublic(material: *const Material, bytes: []const u8) ParseError!bool {
    @setRuntimeSafety(true);
    switch (material.*) {
        .rsa => |*k| {
            var r = (try Der.single(bytes, 0x30)).reader();
            const modulus = try Der.integer((try r.expect(2)).value);
            const exponent = try Der.integer((try r.expect(2)).value);
            try r.finish();
            return std.mem.eql(u8, modulus, k.n[0..k.size]) and std.mem.eql(u8, exponent, k.e[0..k.exponent_size]);
        },
        inline .p256, .p384, .p521, .x25519 => |*k| return std.mem.eql(u8, bytes, &k.public),
        .ed25519 => |*k| return std.mem.eql(u8, bytes, k.public()),
        .mldsa => |*k| return std.mem.eql(u8, bytes, k.publicKey()),
    }
}
/// The private key of algorithm `id`, in the form its own document gives it.
fn private(id: []const u8, parameter: ?Der.Element, key: []const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    if (std.mem.eql(u8, id, oid_rsa)) {
        if (parameter) |p| if (p.tag != 5 or p.value.len != 0) return error.InvalidKey;
        return rsaKey(key, out);
    }
    if (std.mem.eql(u8, id, oid_ec)) {
        const p = parameter orelse return error.InvalidKey;
        if (p.tag != 6) return error.InvalidKey;
        return sec1(key, p.value, out);
    }
    if (id.len == 9 and std.mem.eql(u8, id[0..8], oid_mldsa_prefix)) {
        if (parameter != null) return error.InvalidKey;
        const level: mldsa.Level = switch (id[8]) {
            0x11 => .mldsa44,
            0x12 => .mldsa65,
            0x13 => .mldsa87,
            else => return error.UnsupportedKey,
        };
        return switch (level) {
            inline else => |tag| mldsaKey(tag, key, out),
        };
    }
    if (std.mem.eql(u8, id, oid_ed)) {
        if (parameter != null) return error.InvalidKey;
        return ed25519Key((try Der.single(key, 4)).value, null, out);
    }
    if (std.mem.eql(u8, id, oid_x25519)) {
        if (parameter != null) return error.InvalidKey;
        return x25519Key((try Der.single(key, 4)).value, null, out);
    }
    return error.UnsupportedKey;
}
/// An ML-DSA private key (RFC 9881 section 6): the seed ([0], 32 bytes), the expanded key, or
/// both, whose expanded key must be the seed's. An expanded key without its seed is checked
/// against itself (`Scheme.publicKey`). The key is written into `out` in place, its seed kept
/// when the form carries one.
fn mldsaKey(comptime level: mldsa.Level, encoded: []const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    const M = mldsa.Scheme(level);
    out.* = .{ .mldsa = .{ .level = level, .secret = @splat(0), .public = @splat(0), .seed = null } };
    const key = &out.mldsa;
    const sk = key.secret[0..M.secret_key_length];
    const pk = key.public[0..M.public_key_length];
    if (encoded.len == 0) return error.InvalidKey;
    const element = try Der.single(encoded, encoded[0]);
    switch (element.tag) {
        0x80 => {
            if (element.value.len != M.seed_length) return error.InvalidKey;
            M.keyFromSeed(element.value[0..M.seed_length], pk, sk);
            key.seed = element.value[0..M.seed_length].*;
        },
        0x04 => {
            if (element.value.len != M.secret_key_length) return error.InvalidKey;
            sk.* = element.value[0..M.secret_key_length].*;
            M.publicKey(sk, pk) catch return error.InvalidKey;
        },
        0x30 => {
            var r = element.reader();
            const seed = (try r.expect(4)).value;
            const expanded = (try r.expect(4)).value;
            try r.finish();
            if (seed.len != M.seed_length or expanded.len != M.secret_key_length) return error.InvalidKey;
            M.keyFromSeed(seed[0..M.seed_length], pk, sk);
            if (!aegis.secret.equal(M.secret_key_length, sk, expanded[0..M.secret_key_length]).declassify("a seed whose key differs from the one beside it is refused")) return error.InvalidKey;
            key.seed = seed[0..M.seed_length].*;
        },
        else => return error.InvalidKey,
    }
}

/// An ML-DSA key from its 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal; RFC 9881's seed form,
/// RFC 9964's AKP `priv`), into `out`, its public key compared with `public` when one is given.
/// The one path every seed outside DER takes.
pub fn mldsaFromSeed(level: mldsa.Level, seed: []const u8, public: ?[]const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    if (seed.len != 32) return error.InvalidKey;
    mldsaSeed(level, seed[0..32], out);
    if (public) |p| if (!std.mem.eql(u8, p, out.mldsa.publicKey())) return error.InvalidKey;
}

/// An ML-DSA key of `level` from its 32-byte seed into `out`, the seed kept: every seed is a key.
pub fn mldsaSeed(level: mldsa.Level, seed: *const [32]u8, out: *Material) void {
    @setRuntimeSafety(true);
    // Each level in a frame of its own: a branch of each level inline in this one held a
    // `Material` for every level (Debug gives each its own), past the depth a generation erases.
    switch (level) {
        inline else => |tag| mldsaSeedAt(tag, seed, out),
    }
}

fn mldsaSeedAt(comptime level: mldsa.Level, seed: *const [32]u8, out: *Material) void {
    @setRuntimeSafety(true);
    const M = mldsa.Scheme(level);
    out.* = .{ .mldsa = .{ .level = level, .secret = @splat(0), .public = @splat(0), .seed = null } };
    M.keyFromSeed(seed, out.mldsa.public[0..M.public_key_length], out.mldsa.secret[0..M.secret_key_length]);
    out.mldsa.seed = seed.*;
}

fn attributes(bytes: []const u8) ParseError!void {
    @setRuntimeSafety(true);
    var set: Der.Reader = .{ .bytes = bytes };
    var previous: ?[]const u8 = null;
    while (!set.empty()) {
        const element = set.expect(0x30) catch return error.InvalidKey;
        if (previous) |prior| if (std.mem.order(u8, prior, element.encoded) == .gt) return error.InvalidKey;
        previous = element.encoded;
        var attribute = element.reader();
        const oid = attribute.expect(6) catch return error.InvalidKey;
        Der.oid(oid.value) catch return error.InvalidKey;
        const values = attribute.expect(0x31) catch return error.InvalidKey;
        if (values.value.len == 0) return error.InvalidKey;
        attribute.finish() catch return error.InvalidKey;
    }
}
fn sec1(bytes: []const u8, outside: ?[]const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    var r = (try Der.single(bytes, 0x30)).reader();
    if (try Der.number((try r.expect(2)).value) != 1) return error.InvalidKey;
    const scalar = (try r.expect(4)).value;
    var curve = outside;
    if (r.peek() == 0xa0) {
        const named = (try Der.single((try r.next()).value, 6)).value;
        if (curve) |c| if (!std.mem.eql(u8, c, named)) return error.InvalidKey;
        curve = named;
    }
    const public = if (r.peek() == 0xa1) try Der.octetBits((try Der.single((try r.next()).value, 3)).value) else null;
    try r.finish();
    const named = curve orelse return error.InvalidKey;
    if (std.mem.eql(u8, named, oid_p256)) return ecKey(.p256, scalar, public, out);
    if (std.mem.eql(u8, named, oid_p384)) return ecKey(.p384, scalar, public, out);
    if (std.mem.eql(u8, named, oid_p521)) return ecKey(.p521, scalar, public, out);
    return error.UnsupportedKey;
}

pub const EcCurve = enum { p256, p384, p521 };

/// An EC key from its scalar, exactly the curve's width (SEC 1, RFC 7518 section 6.2.2.1), into
/// `out`: 0 < d < n, and the public point derived from it, compared with `public` (SEC 1
/// uncompressed, 0x04 || x || y) when one is given. The one path every EC private key takes.
pub fn ecKey(named: EcCurve, scalar: []const u8, public: ?[]const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    switch (named) {
        inline else => |tag| {
            const curve = switch (tag) {
                .p256 => p256,
                .p384 => p384,
                .p521 => p521,
            };
            if (scalar.len != curve.scalar_length) return error.InvalidKey;
            const d = scalar[0..curve.scalar_length];
            // 0 < d < n, checked in constant time; the curve's walk derives the point.
            if (!curve.scalarInRange(d)) return error.InvalidKey;
            var point: Secret(@TypeOf(curve.baseMul(d))) = .init(curve.baseMul(d));
            defer point.deinit();
            // The derived public key is public; only its verdict and coordinates leave.
            const encoded = point.expose().affine().toSec1();
            if (public) |p| if (!std.mem.eql(u8, p, &encoded)) return error.InvalidKey;
            out.* = @unionInit(Material, @tagName(tag), .{ .secret = d.*, .public = encoded });
        },
    }
}

/// An Ed25519 key from its 32-byte seed (RFC 8032, RFC 8410, RFC 8037's d), into `out`, its
/// public key compared with `public` when one is given. The one path every Ed25519 key takes.
pub fn ed25519Key(seed: []const u8, public: ?[]const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    if (seed.len != 32) return error.InvalidKey;
    ed25519Seed(seed[0..32], out);
    if (public) |p| if (!std.mem.eql(u8, p, out.ed25519.public())) return error.InvalidKey;
}

/// An Ed25519 key from its 32-byte seed into `out`: every seed is a key.
pub fn ed25519Seed(seed: *const [32]u8, out: *Material) void {
    @setRuntimeSafety(true);
    out.* = .{ .ed25519 = undefined };
    EdKey.create(seed, &out.ed25519.secret);
}

/// An X25519 key from its 32-byte private key (RFC 8410's CurvePrivateKey, RFC 8037's d), into
/// `out`, its public key compared with `public` when one is given. The one path every X25519 key
/// takes.
pub fn x25519Key(secret: []const u8, public: ?[]const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    if (secret.len != 32) return error.InvalidKey;
    x25519Secret(secret[0..32], out);
    if (public) |p| if (!std.mem.eql(u8, p, &out.x25519.public)) return error.InvalidKey;
}

/// An X25519 key from its 32-byte private key into `out`: every 32 bytes are one (RFC 7748 5).
pub fn x25519Secret(secret: *const [32]u8, out: *Material) void {
    @setRuntimeSafety(true);
    out.* = .{ .x25519 = .{ .secret = secret.*, .public = undefined } };
    // cloak's X25519 (crypto/x25519.zig), constant time in the key.
    out.x25519.public = x25519.Dh.recoverPublicKey(out.x25519.secret);
}

/// An RSA key from its numbers (`Rsa.fromIntegers`), into `out`.
pub fn rsaFromIntegers(integers: *const [8][]const u8, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    out.* = .{ .rsa = undefined };
    try Rsa.fromIntegers(integers, &out.rsa);
}
fn encrypted(gpa: std.mem.Allocator, bytes: []const u8, options: Options, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    const passphrase = options.passphrase orelse return error.PasswordRequired;
    var password = Pbe.Password.init(gpa, passphrase, false, pbeLimits(options)) catch |err| return pbeError(err);
    defer password.deinit(gpa);
    return encryptedWith(gpa, bytes, &password, options, out);
}
/// An EncryptedPrivateKeyInfo opened with `password`, as given or as a PKCS#12 file's MAC
/// verified it, parsed into `out`.
pub fn encryptedWith(gpa: std.mem.Allocator, bytes: []const u8, password: *const Pbe.Password, options: Options, out: *Material) ParseError!void {
    @setRuntimeSafety(true);
    try validate(bytes, options);
    var info = (try Der.single(bytes, 0x30)).reader();
    const algorithm = try info.expect(0x30);
    const data = (try info.expect(4)).value;
    try info.finish();
    var plain = Pbe.decrypt(gpa, algorithm.encoded, data, password, pbeLimits(options)) catch |err| return pbeError(err);
    defer plain.deinit(gpa);
    return parseDer(plain.expose(), options, out) catch |err| openedError(err);
}
/// A key decrypted with a password that reads as no key: the password was wrong, as a wrong
/// one unpads a legacy PEM key about one time in 256 and a PBE scheme's padding as often.
/// A supported shape that is no supported key, or a bound, is still its own error.
fn openedError(err: ParseError) ParseError {
    return switch (err) {
        error.OutOfMemory, error.InputLimit, error.UnsupportedKey => err,
        else => error.BadPassword,
    };
}
/// A passphrase that is not UTF-8 cannot be the BMPString a PKCS#12 PBE key was made with.
fn pbeError(err: Pbe.Error) ParseError {
    return switch (err) {
        error.InvalidPassword => error.BadPassword,
        else => |e| e,
    };
}
/// The key parser's bounds as the password-based decryptor takes them.
pub fn pbeLimits(options: Options) Pbe.Limits {
    return .{ .iterations = options.iterations.raw(), .salt_bytes = options.salt_bytes.raw(), .password_bytes = options.password_bytes.raw() };
}
/// Parses the DER PrivateKeyInfo, RSAPrivateKey or ECPrivateKey `bytes` into `out`: what a
/// PKCS#12 key bag carries, decrypted or not.
pub fn parsePlain(bytes: []const u8, options: Options, out: *Material) ParseError!void {
    return parseDer(bytes, options, out);
}
fn legacy(gpa: std.mem.Allocator, block: Pem.Block, options: Options) ParseError!SecretBytes {
    @setRuntimeSafety(true);
    const password = options.passphrase orelse return error.PasswordRequired;
    const info = block.dek orelse return error.InvalidPem;
    const comma = std.mem.findScalar(u8, info, ',') orelse return error.InvalidPem;
    const name = info[0..comma];
    const des3 = std.mem.eql(u8, name, "DES-EDE3-CBC");
    const key_len: usize = if (des3) 24 else if (std.mem.eql(u8, name, "AES-128-CBC")) 16 else if (std.mem.eql(u8, name, "AES-192-CBC")) 24 else if (std.mem.eql(u8, name, "AES-256-CBC")) 32 else return error.UnsupportedEncryption;
    var iv: [16]u8 = undefined;
    const iv_len: usize = if (des3) 8 else 16;
    if (info[comma + 1 ..].len != iv_len * 2) return error.InvalidPem;
    _ = std.fmt.hexToBytes(iv[0..iv_len], info[comma + 1 ..]) catch return error.InvalidPem;
    var key_owner = aegis.Secret([32]u8).init(undefined);
    defer key_owner.deinit();
    const key = key_owner.exposeMut();
    var previous_owner = aegis.Secret([16]u8).init(undefined);
    defer previous_owner.deinit();
    const previous = previous_owner.exposeMut();
    var filled: usize = 0;
    while (filled < key_len) {
        var h_owner: Secret(std.crypto.hash.Md5) = .init(std.crypto.hash.Md5.init(.{}));
        defer h_owner.deinit();
        const h = h_owner.exposeMut();
        if (filled != 0) h.update(previous);
        h.update(password);
        h.update(iv[0..8]);
        h.final(previous);
        const n = @min(previous.len, key_len - filled);
        @memcpy(key[filled..][0..n], previous[0..n]);
        filled += n;
    }
    var plain_owner = try SecretBytes.init(gpa, block.der.len);
    errdefer plain_owner.deinit(gpa);
    plain_owner.resizeWithinCapacity(block.der.len) catch return error.InputLimit;
    const plain = plain_owner.exposeMut();
    const decoded = if (des3) try Des3.decrypt(key[0..24], iv[0..8].*, block.der, plain) else try Cbc.decrypt(key[0..key_len], iv, block.der, plain);
    // Preserve the complete ciphertext-sized allocation; shrink wipes padding.
    plain_owner.resizeWithinCapacity(decoded.len) catch return error.InputLimit;
    var result: SecretBytes = undefined;
    plain_owner.moveInto(&result);
    return result;
}

test {
    @setRuntimeSafety(true);
    _ = @import("Key_test.zig");
    _ = @import("Rsa.zig");
    _ = @import("Kdf.zig");
    _ = @import("EdKey.zig");
    _ = Des3;
}
