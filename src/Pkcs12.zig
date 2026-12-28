//! A PKCS#12 file (PFX, `.p12`, RFC 7292) read into what cloak's owners take: its private key
//! and its certificates, the key's own first and then the chain above it. The MAC is checked
//! before anything is decrypted. `write` makes one. See docs/design.md "PKCS#12".
const std = @import("std");
const aegis = @import("aegis");
const certificate = @import("certificate.zig");
const PrivateKey = @import("PrivateKey.zig");
const walker = @import("credentials/Pkcs12.zig");
const Writer = @import("credentials/Pkcs12Writer.zig");
const Pbe = @import("credentials/Pbe.zig");
const signatures = @import("verify/signature.zig");
const Pkcs12 = @This();

/// The file's key, if it holds one: released by `deinit`, so `retain` it to keep it longer.
key: ?PrivateKey,
/// Every certificate, DER: with a key, the certificate whose public key is the key's first, then
/// its issuers in chain order (each by its Name and the signature it made), then the file's others
/// in file order; without one, file order.
certificates: []const []const u8,
/// How many of `certificates` are the key's chain.
chain_length: usize,
gpa: std.mem.Allocator,

pub const Limits = walker.Limits;
pub const Options = struct {
    /// The file's password, UTF-8. Null reads as the empty password.
    passphrase: ?[]const u8 = null,
    /// A file without a MAC (`openssl pkcs12 -nomac`) is refused unless this is false: its
    /// contents would be decrypted unauthenticated.
    require_mac: bool = true,
    limits: Limits = .{},
    /// The most certificates a file may hold.
    certificates: usize = 64,
};

pub const ParseError = walker.Error || PrivateKey.ParseError || certificate.ParseError || error{ MultipleKeys, KeyMismatch, Empty, CertificateLimit };

/// Reads `bytes`, a PFX in DER or BER. The key goes through the key parser's checks, and every
/// certificate through the certificate parser's, before either is returned.
pub fn parse(gpa: std.mem.Allocator, bytes: []const u8, options: Options) ParseError!Pkcs12 {
    // The bags' passwords, derived keys and plaintext reach these frames: erased on return.
    return aegis.secret.scrubbed(parse_stack, parseFile, .{ gpa, bytes, options });
}

const parse_stack: usize = if (@import("builtin").optimize == .debug) 128 * 1024 else 64 * 1024;

/// The key's certificate and its issuers, leaf first: what `Identity.init` takes.
pub fn chain(self: *const Pkcs12) []const []const u8 {
    return self.certificates[0..self.chain_length];
}

pub fn deinit(self: *const Pkcs12) void {
    @setRuntimeSafety(true);
    if (self.key) |key| key.deinit();
    for (self.certificates) |der| self.gpa.free(der);
    self.gpa.free(self.certificates);
}

/// The walk's sink: the key and certificates as they are met. Package-internal.
pub const Collector = struct {
    gpa: std.mem.Allocator,
    options: *const Options,
    held: ?PrivateKey = null,
    found: std.ArrayList([]const u8) = .empty,
    /// Each of `found` parsed, at the same index, borrowing its owned bytes.
    parsed: std.ArrayList(certificate.Certificate) = .empty,

    const Error = PrivateKey.ParseError || certificate.ParseError || error{ MultipleKeys, CertificateLimit };

    pub fn onKey(self: *Collector, bag: []const u8, shrouded: bool, password: *const Pbe.Password) Error!void {
        @setRuntimeSafety(true);
        // One identity, one key: several would leave the leaf a guess.
        if (self.held != null) return error.MultipleKeys;
        const limits = self.options.limits;
        self.held = try PrivateKey.parseBag(self.gpa, bag, shrouded, password, .{ .iterations = limits.iterations, .salt_bytes = limits.salt_bytes, .password_bytes = limits.password_bytes });
    }

    pub fn onCertificate(self: *Collector, der: []const u8) Error!void {
        @setRuntimeSafety(true);
        if (self.found.items.len == self.options.certificates) return error.CertificateLimit;
        const owned = try self.gpa.dupe(u8, der);
        errdefer self.gpa.free(owned);
        const parsed = try certificate.parse(owned, .{});
        try self.parsed.ensureUnusedCapacity(self.gpa, 1);
        try self.found.append(self.gpa, owned);
        self.parsed.appendAssumeCapacity(parsed);
    }

    fn deinit(self: *Collector) void {
        if (self.held) |held| held.deinit();
        for (self.found.items) |der| self.gpa.free(der);
        self.found.deinit(self.gpa);
        self.parsed.deinit(self.gpa);
    }
};

fn parseFile(gpa: std.mem.Allocator, bytes: []const u8, options: Options) ParseError!Pkcs12 {
    @setRuntimeSafety(true);
    var collector: Collector = .{ .gpa = gpa, .options = &options };
    errdefer collector.deinit();
    try walker.walk(gpa, bytes, .{ .passphrase = options.passphrase, .require_mac = options.require_mac, .limits = options.limits }, Collector.Error, &collector);
    const found = collector.found.items;
    const parsed = collector.parsed.items;
    if (collector.held == null and found.len == 0) return error.Empty;
    var chain_length: usize = 0;
    if (collector.held) |held| if (found.len != 0) {
        // The leaf is the certificate the key signs for; localKeyId is only a label. Each
        // certificate's public key is compared with the key's public half.
        const own = held.publicKey();
        const leaf = for (parsed, 0..) |*cert, i| {
            if (samePublicKey(own, cert.public_key)) break i;
        } else return error.KeyMismatch;
        // To the front, the ones before it moved back one place each: the rest stays in file order.
        std.mem.rotate([]const u8, found[0 .. leaf + 1], leaf);
        std.mem.rotate(certificate.Certificate, parsed[0 .. leaf + 1], leaf);
        chain_length = 1;
        // Each issuer in turn, until a self-issued certificate.
        while (true) {
            const current = &parsed[chain_length - 1];
            if (current.selfIssued()) break;
            const next = for (parsed[chain_length..], chain_length..) |*candidate, i| {
                if (issued(candidate, current)) break i;
            } else break;
            // Keep the rest in file order: rotate the issuer to the front of the remainder.
            std.mem.rotate([]const u8, found[chain_length .. next + 1], next - chain_length);
            std.mem.rotate(certificate.Certificate, parsed[chain_length .. next + 1], next - chain_length);
            chain_length += 1;
        }
    };
    const certificates = try collector.found.toOwnedSlice(gpa);
    collector.parsed.deinit(gpa);
    return .{ .key = collector.held, .certificates = certificates, .chain_length = chain_length, .gpa = gpa };
}

pub const Mac = Writer.Mac;
pub const WriteOptions = struct {
    /// The rounds of each derivation, from 10,000 to 1,000,000: a guess at the passphrase costs as
    /// many. A file is written with three derivations and read back with three more.
    iterations: u32 = Pbe.default_rounds,
    /// The name programs show for the identity, UTF-8 (friendlyName).
    name: ?[]const u8 = null,
    mac: Mac = .hmac_sha256,
};
/// The most certificates a file is written with: with the key's, as many bags as `parse` takes.
pub const max_written_certificates = 63;

/// Why no file was written: a first certificate that is not the key's (`KeyMismatch`); an empty
/// passphrase or one that is not UTF-8 (`InvalidPassword`); one longer than 4,096 bytes, or rounds
/// outside their range (`KdfLimit`); a name that is empty or not UTF-8 (`InvalidName`); too many
/// certificates; a file larger than `parse` takes by default (`InputLimit`); or one that did not read
/// back the same (`EncryptionFailed`), which only a fault of the machine makes.
pub const WriteError = Pbe.EncryptError || certificate.ParseError || error{ KeyMismatch, CertificateLimit, InputLimit, InvalidName, EncryptionFailed };

/// Writes a PFX of `key` and `certificates` (DER, the key's own first, then its issuers, then any
/// others; none for a key alone) under `passphrase`. The key and the certificates are encrypted by
/// PBES2 with PBKDF2 over HMAC-SHA-256 and AES-256-CBC, each under a salt and IV of its own. The file
/// is the caller's; it is as safe as the passphrase is hard to guess.
pub fn write(gpa: std.mem.Allocator, io: std.Io, key: PrivateKey, certificates: []const []const u8, passphrase: []const u8, options: WriteOptions) WriteError![]u8 {
    return aegis.secret.scrubbed(parse_stack, writeFile, .{ gpa, io, key, certificates, passphrase, options });
}

fn writeFile(gpa: std.mem.Allocator, io: std.Io, key: PrivateKey, certificates: []const []const u8, passphrase: []const u8, options: WriteOptions) WriteError![]u8 {
    @setRuntimeSafety(true);
    if (certificates.len > max_written_certificates) return error.CertificateLimit;
    for (certificates, 0..) |der, i| {
        const cert = try certificate.parse(der, .{});
        if (i == 0 and !key.matchesKey(cert.public_key)) return error.KeyMismatch;
    }
    if (options.name) |name| if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidName;
    try Pbe.checkWrite(passphrase, options.iterations);
    var password = Pbe.Password.init(gpa, passphrase, false, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Its length was checked above.
        else => return error.InvalidPassword,
    };
    defer password.deinit(gpa);
    if (password.bmp == null) return error.InvalidPassword;
    const shrouded = try key.encryptedInfo(gpa, io, passphrase, options.iterations);
    defer gpa.free(shrouded);
    const file = try Writer.write(gpa, io, .{ .shrouded = shrouded, .certificates = certificates, .name = options.name }, &password, options.iterations, options.mac);
    errdefer gpa.free(file);
    try readsBack(gpa, file, key, certificates, passphrase);
    return file;
}

/// What leaves is what `parse` reads: the same key and the same certificates, whose order it makes
/// its own.
fn readsBack(gpa: std.mem.Allocator, file: []const u8, key: PrivateKey, certificates: []const []const u8, passphrase: []const u8) error{ OutOfMemory, InputLimit, EncryptionFailed }!void {
    @setRuntimeSafety(true);
    const again = parse(gpa, file, .{ .passphrase = passphrase }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InputLimit => return error.InputLimit,
        else => return error.EncryptionFailed,
    };
    defer again.deinit();
    const held = again.key orelse return error.EncryptionFailed;
    if (!try key.sameSecret(held, gpa) or again.certificates.len != certificates.len) return error.EncryptionFailed;
    for (certificates) |der| {
        for (again.certificates) |got| {
            if (std.mem.eql(u8, der, got)) break;
        } else return error.EncryptionFailed;
    }
}

/// Whether `issuer` issued `cert`: its Name is the one `cert` gives, and its key signed it. A CA
/// given a new key keeps its Name, so a file may hold both its certificates. An algorithm cloak
/// does not verify leaves the Name alone to go by.
fn issued(issuer: *const certificate.Certificate, cert: *const certificate.Certificate) bool {
    if (!certificate.Name.equal(issuer.subject, cert.issuer)) return false;
    if (cert.signature_algorithm == .unsupported) return true;
    return signatures.verifies(issuer.public_key, cert.signature_algorithm, cert.tbs, cert.signature);
}

/// Whether two parsed public keys are one key: the same kind, parameters and key bytes.
fn samePublicKey(a: certificate.PublicKey, b: certificate.PublicKey) bool {
    const eql = std.mem.eql;
    return switch (a) {
        .rsa => |x| b == .rsa and eql(u8, x.modulus, b.rsa.modulus) and eql(u8, x.exponent, b.rsa.exponent),
        .ec => |x| b == .ec and x.curve == b.ec.curve and eql(u8, x.bytes, b.ec.bytes),
        .ed25519 => |x| b == .ed25519 and eql(u8, x, b.ed25519),
        .x25519 => |x| b == .x25519 and eql(u8, x, b.x25519),
        .mldsa => |x| b == .mldsa and x.level == b.mldsa.level and eql(u8, x.bytes, b.mldsa.bytes),
    };
}

test {
    _ = @import("Pkcs12_test.zig");
    _ = @import("credentials/Pkcs12.zig");
    _ = @import("credentials/Pkcs12Writer.zig");
    _ = @import("credentials/Write_test.zig");
    _ = Pbe;
}
