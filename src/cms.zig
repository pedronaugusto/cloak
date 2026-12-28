//! A CMS signature (RFC 5652 SignedData) verified: its content, as a signer whose
//! certificate chains to the caller's roots signed it, at the time an RFC 3161 timestamp
//! proves or the caller gives; and one written (`sign`). See docs/design.md "CMS".
//!
//! It fails closed, with no fallback: a digest that is not the content's, a chain or a
//! timestamp it cannot prove, or a signed attribute it must read and cannot. DER only; a BER
//! signature is refused. The roots are the caller's alone: nothing here reads a system store.
//!
//! `verify` takes one signer, `verifyAll` several, and `Options.content` says the content is not
//! in the signature. Unsigned attributes are the signer's to add to and
//! anyone's to strip, so only the timestamp is read among them, and it proves itself: a
//! repository's countersignature (as NuGet adds) is left unread, and changes nothing here.
const std = @import("std");
const aegis = @import("aegis");
const Der = @import("wire/Der.zig");
const certificate = @import("certificate.zig");
const Algorithm = certificate.Algorithm;
const Certificate = certificate.Certificate;
const signatures = @import("verify/signature.zig");
const chains = @import("verify/Verifier.zig");
const Builder = @import("wire/Builder.zig");
const Template = @import("certificate/Template.zig");
const PrivateKey = @import("PrivateKey.zig");
const Identity = @import("Identity.zig");
const T = @import("types.zig");
const Allocator = std.mem.Allocator;

pub const Options = struct {
    /// The content of a detached signature, which carries none. Null: the signature must hold its
    /// own. Each form is asked for: the other one is `error.UnsupportedCms`.
    content: ?[]const u8 = null,
    /// The DER certificates a signer must chain to: any number of them, found by name.
    roots: []const []const u8,
    /// What the signer's certificate must allow.
    purpose: T.Purpose = .code_signing,
    /// What a timestamp's signer must chain to; null: `roots`.
    timestamp_roots: ?[]const []const u8 = null,
    /// The time the chain is checked at when the signature carries no timestamp. Null:
    /// a timestamp is required, and a signature without one is `error.TimestampRequired`.
    time: ?std.Io.Timestamp = null,
    /// How large a signature may be.
    max_bytes: aegis.units.Bytes(usize) = .literal("1MiB"),
};

/// What a signature proved. Slices are of the bytes given to `verify`, and of `Options.content`.
pub const Verified = struct {
    /// The signed content: `encapContentInfo`'s, or `Options.content`.
    content: []const u8,
    /// The DER certificate of the signer.
    signer: []const u8,
    /// The time its chain was checked at.
    time: std.Io.Timestamp,
    /// Whether an RFC 3161 timestamp proved `time`, rather than the caller giving it.
    timestamped: bool,
};

/// The most signers one signature is verified with, or made by.
pub const max_signers = 16;

/// One signer of several, proved.
pub const SignedBy = struct {
    /// The DER certificate of the signer.
    certificate: []const u8,
    /// The time its chain was checked at.
    time: std.Io.Timestamp,
    /// Whether an RFC 3161 timestamp proved `time`, rather than the caller giving it.
    timestamped: bool,
};

/// What a signature of several signers proved. Slices are as `Verified`'s.
pub const VerifiedAll = struct {
    content: []const u8,
    /// Read through `signers`.
    held: [max_signers]SignedBy,
    count: usize,

    /// Every signer, in the signature's order: one at least. A certificate that signed twice is here
    /// twice.
    pub fn signers(all: *const VerifiedAll) []const SignedBy {
        @setRuntimeSafety(true);
        return all.held[0..all.count];
    }
};

pub const Error = chains.VerifyError || Der.Error || Algorithm.Error || signatures.Error || Allocator.Error || error{
    /// Not a SignedData of the shape RFC 5652 lays out.
    InvalidCms,
    /// A form this reader will not vouch for: more signers than asked for, content that is detached
    /// when `Options.content` is null or embedded when it is not, a digest or `signingCertificate` it
    /// does not read.
    UnsupportedCms,
    /// A signed attribute named twice, or with other than one value (RFC 5652 11).
    InvalidAttributes,
    /// No certificate the signature carries is the signer it names.
    SignerNotFound,
    /// `messageDigest` is not the content's, or `contentType` not the content's type.
    DigestMismatch,
    /// `signingCertificateV2` does not name the signer's certificate (RFC 5035).
    SigningCertificateMismatch,
    /// The signature's algorithm is not of its digest, or the signature does not verify.
    SignatureMismatch,
    /// A timestamp that does not cover this signature, or is not a timestamp at all.
    InvalidTimestamp,
    TimestampRequired,
};

const signed_data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
const content_type_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x03";
const message_digest_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";
const signing_certificate_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0c";
const signing_certificate_v2_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x2f";
const timestamp_token_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e";
const tst_info_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";

/// The most certificates one signature may carry.
const max_certificates = 32;

const Parsed = struct {
    content: []const u8,
    content_type: []const u8,
    certificates: [max_certificates][]const u8 = undefined,
    certificate_count: usize = 0,
    signers: [max_signers]SignerInfo = undefined,
    signer_count: usize = 0,
    /// The content's digests, each worked out once however many signers name it.
    digests: std.EnumArray(Algorithm.Hash, ?[max_digest]u8) = .initFill(null),

    fn contentDigest(parsed: *Parsed, hash: Algorithm.Hash) []const u8 {
        @setRuntimeSafety(true);
        const held = parsed.digests.getPtr(hash);
        if (held.* == null) {
            var computed: [max_digest]u8 = @splat(0);
            _ = digest(hash, parsed.content, &computed);
            held.* = computed;
        }
        return held.*.?[0..digestLength(hash)];
    }
};

const SignerInfo = struct {
    /// Exactly one of them names the certificate.
    issuer: ?[]const u8 = null,
    /// Its magnitude, as `Certificate.serial` is: an INTEGER's sign byte is not of it.
    serial: ?[]const u8 = null,
    key_id: ?[]const u8 = null,
    digest: Algorithm.Hash,
    /// The whole `[0]`, its tag rewritten for the signature.
    attributes: Der.Element,
    algorithm: []const u8,
    signature: []const u8,
    unsigned: ?Der.Element,
};

/// Verifies `bytes`, a DER ContentInfo holding a SignedData of one signer.
pub fn verify(gpa: Allocator, bytes: []const u8, options: Options) Error!Verified {
    @setRuntimeSafety(true);
    const parsed = try openSignature(gpa, bytes, options, 1);
    defer gpa.destroy(parsed);
    const by = try prove(gpa, parsed, &parsed.signers[0], options);
    return .{ .content = parsed.content, .signer = by.certificate, .time = by.time, .timestamped = by.timestamped };
}

/// `verify` of a signature by one signer or more, `max_signers` at most. Every one must hold, its
/// chain and its timestamp too: one that does not is an error of the whole. The signers do not sign
/// each other, so anyone can take one out or add their own: a caller that needs a given signer looks
/// for its certificate among `VerifiedAll.signers`.
pub fn verifyAll(gpa: Allocator, bytes: []const u8, options: Options) Error!VerifiedAll {
    @setRuntimeSafety(true);
    const parsed = try openSignature(gpa, bytes, options, max_signers);
    defer gpa.destroy(parsed);
    var all: VerifiedAll = .{ .content = parsed.content, .held = undefined, .count = parsed.signer_count };
    for (parsed.signers[0..parsed.signer_count], all.held[0..parsed.signer_count]) |*signer, *by| by.* = try prove(gpa, parsed, signer, options);
    return all;
}

fn openSignature(gpa: Allocator, bytes: []const u8, options: Options, signers: usize) Error!*Parsed {
    if (aegis.units.Bytes(usize).fromRaw(bytes.len).compare(options.max_bytes) == .gt) return error.DerLimit;
    const parsed = try gpa.create(Parsed);
    errdefer gpa.destroy(parsed);
    parsed.* = try aegis.input.Untrusted([]const u8).init(bytes).parse(Form{ .detached = options.content, .signers = signers }, parseSignedData);
    return parsed;
}

fn prove(gpa: Allocator, parsed: *Parsed, signer: *const SignerInfo, options: Options) Error!SignedBy {
    const proved = try timeOf(gpa, signer, options);
    const der = try checkSigner(gpa, parsed, signer);
    try checkChain(gpa, parsed, der, options.purpose, proved.time, options.roots, options.max_bytes);
    return .{ .certificate = der, .time = proved.time, .timestamped = proved.timestamped };
}

/// The form a SignedData is read in.
const Form = struct {
    /// The content, when the signature is to carry none.
    detached: ?[]const u8 = null,
    /// The most signers it may have.
    signers: usize = 1,
};

fn expectOid(r: *Der.Reader, wanted: []const u8) Error!void {
    if (!std.mem.eql(u8, (try r.expect(6)).value, wanted)) return error.InvalidCms;
}

fn parseSignedData(form: Form, bytes: []const u8) Error!Parsed {
    @setRuntimeSafety(true);
    var info = (try Der.single(bytes, 0x30)).reader();
    try expectOid(&info, signed_data_oid);
    var wrapper = (try info.expect(0xa0)).reader();
    try info.finish();
    var data = (try wrapper.expect(0x30)).reader();
    try wrapper.finish();
    _ = try Der.number((try data.expect(2)).value);
    _ = try data.expect(0x31); // Each signer names its own digest, which is the one used.
    var encapsulated = (try data.expect(0x30)).reader();
    const content_type = (try encapsulated.expect(6)).value;
    const content = if (encapsulated.empty())
        // A detached signature has no content here to prove.
        form.detached orelse return error.UnsupportedCms
    else blk: {
        var explicit = (try encapsulated.expect(0xa0)).reader();
        try encapsulated.finish();
        const embedded = (try explicit.expect(0x04)).value;
        try explicit.finish();
        // Two contents, and no saying which the caller means.
        if (form.detached != null) return error.UnsupportedCms;
        break :blk embedded;
    };
    var out: Parsed = .{ .content = content, .content_type = content_type };
    if (data.peek() == @as(u8, 0xa0)) {
        var certificates = (try data.next()).reader();
        while (!certificates.empty()) {
            if (out.certificate_count == max_certificates) return error.DerLimit;
            // The other CertificateChoices are forms no signer here is named in.
            out.certificates[out.certificate_count] = (try certificates.expect(0x30)).encoded;
            out.certificate_count += 1;
        }
    }
    if (data.peek() == @as(u8, 0xa1)) _ = try data.next(); // Revocation is not checked here.
    var signers = (try data.expect(0x31)).reader();
    try data.finish();
    // One at least: a SignedData nobody signed carries certificates and proves nothing.
    while (true) {
        if (out.signer_count == form.signers) return error.UnsupportedCms;
        out.signers[out.signer_count] = try parseSigner(try signers.expect(0x30));
        out.signer_count += 1;
        if (signers.empty()) return out;
    }
}

fn parseSigner(element: Der.Element) Error!SignerInfo {
    var r = element.reader();
    _ = try Der.number((try r.expect(2)).value);
    var signer: SignerInfo = .{ .digest = undefined, .attributes = undefined, .algorithm = undefined, .signature = undefined, .unsigned = null };
    const id = try r.next();
    switch (id.tag) {
        0x30 => {
            var named = id.reader();
            signer.issuer = (try named.expect(0x30)).encoded;
            signer.serial = try Der.integer((try named.expect(2)).value);
            try named.finish();
        },
        0x80 => signer.key_id = id.value,
        else => return error.InvalidCms,
    }
    signer.digest = try hashOf((try r.expect(0x30)));
    // Without signed attributes the signature is over the content directly, and nothing
    // says what the content is or which certificate was meant: not vouched for.
    if (r.peek() != @as(u8, 0xa0)) return error.UnsupportedCms;
    signer.attributes = try r.next();
    signer.algorithm = (try r.expect(0x30)).encoded;
    signer.signature = (try r.expect(0x04)).value;
    if (r.peek() == @as(u8, 0xa1)) signer.unsigned = try r.next();
    try r.finish();
    return signer;
}

/// The hash an AlgorithmIdentifier names, its parameters absent or NULL.
fn hashOf(element: Der.Element) Error!Algorithm.Hash {
    var r = element.reader();
    const id = (try r.expect(6)).value;
    if (!r.empty()) {
        const parameter = try r.next();
        if (parameter.tag != 5 or parameter.value.len != 0) return error.InvalidCms;
    }
    try r.finish();
    if (std.mem.eql(u8, id, "\x60\x86\x48\x01\x65\x03\x04\x02\x01")) return .sha256;
    if (std.mem.eql(u8, id, "\x60\x86\x48\x01\x65\x03\x04\x02\x02")) return .sha384;
    if (std.mem.eql(u8, id, "\x60\x86\x48\x01\x65\x03\x04\x02\x03")) return .sha512;
    return error.UnsupportedCms;
}

const max_digest = 64;

fn digestLength(hash: Algorithm.Hash) usize {
    return switch (hash) {
        .sha256 => 32,
        .sha384 => 48,
        .sha512 => 64,
    };
}

fn digest(hash: Algorithm.Hash, bytes: []const u8, out: *[max_digest]u8) []const u8 {
    switch (hash) {
        .sha256 => {
            std.crypto.hash.sha2.Sha256.hash(bytes, out[0..32], .{});
            return out[0..32];
        },
        .sha384 => {
            std.crypto.hash.sha2.Sha384.hash(bytes, out[0..48], .{});
            return out[0..48];
        },
        .sha512 => {
            std.crypto.hash.sha2.Sha512.hash(bytes, out[0..64], .{});
            return out[0..64];
        },
    }
}

/// The signer's certificate, among those the signature carries.
fn findSigner(parsed: *const Parsed, signer: *const SignerInfo) Error![]const u8 {
    for (parsed.certificates[0..parsed.certificate_count]) |der| {
        // A carried certificate that does not parse is not the signer's: the next one is tried.
        const cert = (Certificate.parse(der, .{}) catch null) orelse continue;
        if (signer.key_id) |wanted| {
            const key_id = keyIdentifier(&cert) orelse continue;
            if (std.mem.eql(u8, key_id, wanted)) return der;
        } else if (std.mem.eql(u8, cert.issuer, signer.issuer.?) and std.mem.eql(u8, cert.serial, signer.serial.?)) return der;
    }
    return error.SignerNotFound;
}

/// A certificate's subject key identifier; null when it has none, or one that does not parse, which
/// names no signer.
fn keyIdentifier(cert: *const Certificate) ?[]const u8 {
    const extension = cert.x509(14) orelse return null;
    // Whatever is wrong with it, it is no identifier.
    const value = (Der.single(extension.value, 0x04) catch null) orelse return null;
    return value.value;
}

/// The value of an attribute: one, in its SET.
fn onlyValue(values: Der.Element) Error!Der.Element {
    var r = values.reader();
    const value = try r.next();
    if (!r.empty()) return error.InvalidAttributes;
    return value;
}

/// The signature checked, and everything it signs: the attributes it needs say this is the
/// content and this the signer. The signer's DER, of the bytes `verify` was given.
fn checkSigner(gpa: Allocator, parsed: *Parsed, signer: *const SignerInfo) Error![]const u8 {
    const signer_der = try findSigner(parsed, signer);
    const cert = try Certificate.parse(signer_der, .{});
    var content_type: ?Der.Element = null;
    var message_digest: ?Der.Element = null;
    var signing_certificate: ?Der.Element = null;
    var sha1_signing_certificate = false;
    var attributes = signer.attributes.reader();
    while (!attributes.empty()) {
        var attribute = (try attributes.expect(0x30)).reader();
        const id = (try attribute.expect(6)).value;
        const values = try attribute.expect(0x31);
        try attribute.finish();
        const slot: ?*?Der.Element = if (std.mem.eql(u8, id, content_type_oid))
            &content_type
        else if (std.mem.eql(u8, id, message_digest_oid))
            &message_digest
        else if (std.mem.eql(u8, id, signing_certificate_v2_oid))
            &signing_certificate
        else if (std.mem.eql(u8, id, signing_certificate_oid)) blk: {
            if (sha1_signing_certificate) return error.InvalidAttributes;
            sha1_signing_certificate = true;
            break :blk null;
        } else null;
        if (slot) |s| {
            if (s.* != null) return error.InvalidAttributes;
            s.* = try onlyValue(values);
        }
    }
    const named_type = content_type orelse return error.InvalidAttributes;
    if (named_type.tag != 6 or !std.mem.eql(u8, named_type.value, parsed.content_type)) return error.DigestMismatch;
    const named_digest = message_digest orelse return error.InvalidAttributes;
    if (named_digest.tag != 4) return error.InvalidAttributes;
    if (!std.mem.eql(u8, named_digest.value, parsed.contentDigest(signer.digest))) return error.DigestMismatch;
    // RFC 5035's binding is read; SHA-1's (RFC 2634) only beside it, as timestamping
    // authorities write both: alone, it is not a binding to stand on.
    if (signing_certificate) |value| try checkSigningCertificate(value, signer_der) else if (sha1_signing_certificate) return error.UnsupportedCms;

    const algorithm = try signatureAlgorithm(signer);
    // What is signed is the attributes as a SET OF, not as the `[0]` they are written in
    // (RFC 5652 5.4): the one tag byte rewritten.
    const signed = try gpa.dupe(u8, signer.attributes.encoded);
    defer gpa.free(signed);
    signed[0] = 0x31;
    signatures.verify(cert.public_key, algorithm, signed, signer.signature) catch return error.SignatureMismatch;
    return signer_der;
}

/// RFC 5035's binding: the first ESSCertIDv2 names the signer's certificate by its hash.
fn checkSigningCertificate(value: Der.Element, signer: []const u8) Error!void {
    if (value.tag != 0x30) return error.InvalidAttributes;
    var outer = value.reader();
    var ids = (try outer.expect(0x30)).reader();
    var id = (try ids.expect(0x30)).reader();
    var hash: Algorithm.Hash = .sha256; // DEFAULT, RFC 5035 4.
    if (id.peek() == @as(u8, 0x30)) hash = try hashOf(try id.next());
    const named = (try id.expect(0x04)).value;
    var computed: [max_digest]u8 = undefined;
    if (!std.mem.eql(u8, named, digest(hash, signer, &computed))) return error.SigningCertificateMismatch;
}

/// The signature's algorithm, held to the signer's digest. `rsaEncryption` names no hash of
/// its own, as CMS allows: the digest's is the one.
fn signatureAlgorithm(signer: *const SignerInfo) Error!Algorithm.Signature {
    var r = (try Der.single(signer.algorithm, 0x30)).reader();
    if (std.mem.eql(u8, (try r.expect(6)).value, Algorithm.rsa_oid)) return .{ .rsa = signer.digest };
    const algorithm = try Algorithm.signature(signer.algorithm);
    const named: ?Algorithm.Hash = switch (algorithm) {
        .rsa => |h| h,
        .ecdsa => |h| h,
        .pss => |p| p.hash,
        else => null,
    };
    if (named) |h| if (h != signer.digest) return error.SignatureMismatch;
    return algorithm;
}

const Proved = struct { time: std.Io.Timestamp, timestamped: bool };

/// The time the signer's chain is checked at: its timestamp's, proved, or the caller's when
/// it carries none. A timestamp that is there and cannot be proved fails: it is not ignored.
fn timeOf(gpa: Allocator, signer: *const SignerInfo, options: Options) Error!Proved {
    var token: ?Der.Element = null;
    if (signer.unsigned) |unsigned| {
        var attributes = unsigned.reader();
        while (!attributes.empty()) {
            var attribute = (try attributes.expect(0x30)).reader();
            const id = (try attribute.expect(6)).value;
            const values = try attribute.expect(0x31);
            if (!std.mem.eql(u8, id, timestamp_token_oid)) continue;
            if (token != null) return error.InvalidTimestamp;
            token = try onlyValue(values);
        }
    }
    const held = token orelse return .{ .time = options.time orelse return error.TimestampRequired, .timestamped = false };
    return .{ .time = try checkTimestamp(gpa, held.encoded, signer.signature, options), .timestamped = true };
}

/// An RFC 3161 token over `covered`, a signer's signature: a SignedData of a TSTInfo, whose
/// own signer holds a timestamping certificate that chains at the time it states.
fn checkTimestamp(gpa: Allocator, token: []const u8, covered: []const u8, options: Options) Error!std.Io.Timestamp {
    const parsed = try gpa.create(Parsed);
    defer gpa.destroy(parsed);
    parsed.* = try aegis.input.Untrusted([]const u8).init(token).parse(Form{}, parseSignedData);
    if (!std.mem.eql(u8, parsed.content_type, tst_info_oid)) return error.InvalidTimestamp;
    var info = (try Der.single(parsed.content, 0x30)).reader();
    _ = try Der.number((try info.expect(2)).value);
    _ = try info.expect(6); // The authority's policy, which it answers for.
    var imprint = (try info.expect(0x30)).reader();
    const hash = try hashOf(try imprint.expect(0x30));
    const named = (try imprint.expect(0x04)).value;
    try imprint.finish();
    var computed: [max_digest]u8 = undefined;
    if (!std.mem.eql(u8, named, digest(hash, covered, &computed))) return error.InvalidTimestamp;
    _ = try info.expect(2); // The serial number.
    const time = try genTime(try info.expect(0x18));
    const signer = try checkSigner(gpa, parsed, &parsed.signers[0]);
    try checkChain(gpa, parsed, signer, .time_stamping, time, options.timestamp_roots orelse options.roots, options.max_bytes);
    return time;
}

/// A TSTInfo's genTime (RFC 3161 2.4.2): a GeneralizedTime in UTC, to the second or with a
/// fraction of one, which DER ends in a digit other than zero. What a fraction says past the
/// nanosecond is dropped.
fn genTime(element: Der.Element) error{InvalidTimestamp}!std.Io.Timestamp {
    const text = element.value;
    // YYYYMMDDHHMMSS, the fraction if any, Z.
    if (text.len < 15 or text[text.len - 1] != 'Z') return error.InvalidTimestamp;
    var whole: [15]u8 = undefined;
    @memcpy(whole[0..14], text[0..14]);
    whole[14] = 'Z';
    const seconds = Certificate.evidenceTime(.{ .tag = element.tag, .encoded = element.encoded, .value = &whole }) catch return error.InvalidTimestamp;
    const fraction = text[14 .. text.len - 1];
    // The nine digits after the point are the nanoseconds, zeros where the text has fewer.
    var digits: [9]u8 = @splat('0');
    if (fraction.len != 0) {
        if (fraction.len == 1 or fraction[0] != '.' or fraction[fraction.len - 1] == '0') return error.InvalidTimestamp;
        for (fraction[1..], 0..) |c, i| {
            if (!std.ascii.isDigit(c)) return error.InvalidTimestamp;
            if (i < digits.len) digits[i] = c;
        }
    }
    const nanoseconds: T.Nanoseconds = .fromRaw(std.fmt.parseInt(i96, &digits, 10) catch return error.InvalidTimestamp);
    return T.RealSeconds.fromRaw(seconds).toTimestamp().addDuration(nanoseconds.toIoDuration());
}

/// What the path builder may do for one signature: every certificate it carries tried as an
/// issuer at each step of the deepest path, twice (the ones whose key identifier agrees first),
/// each compared with the ones before it.
fn searchLimits(max_bytes: usize) T.Limits {
    const depth = 8;
    const steps = 2 * depth;
    // A root is held to the same bound, and may be larger than the signature it answers for.
    const bytes = @max(max_bytes, 64 * 1024);
    return .{
        .certificates = .fromRaw(max_certificates),
        .chain_bytes = .fromRaw(bytes),
        .depth = .fromRaw(depth),
        .candidates = .fromRaw(steps * max_certificates * max_certificates),
        .parses = .fromRaw(steps * max_certificates),
        .parsed_bytes = .fromRaw(bytes *| steps),
        .rejected = .fromRaw(steps * max_certificates),
    };
}

/// The signer's chain to `roots` at `time`, through the certificates the signature carries. The
/// roots are found by name, so a list of any length is looked through; one that does not parse
/// is no signer's root and stops none of the others.
fn checkChain(gpa: Allocator, parsed: *const Parsed, signer: []const u8, purpose: T.Purpose, time: std.Io.Timestamp, roots: []const []const u8, max_bytes: aegis.units.Bytes(usize)) Error!void {
    var chain: [max_certificates][]const u8 = undefined;
    chain[0] = signer;
    var n: usize = 1;
    for (parsed.certificates[0..parsed.certificate_count]) |der| {
        if (der.ptr == signer.ptr) continue;
        chain[n] = der;
        n += 1;
    }
    // The caller gave these roots: the index takes them all.
    var index = try certificate.Issuers.init(gpa, roots, .{ .anchors = roots.len, .bytes = std.math.maxInt(usize) });
    defer index.deinit();
    var receipt = try chains.indexed(gpa, .{
        .chain = chain[0..n],
        .purpose = purpose,
        .time = time,
        .trust_generation = .fromRaw(1),
        .policy_generation = .fromRaw(1),
        .limits = searchLimits(max_bytes.raw()),
    }, &index);
    receipt.deinit();
}

/// One who signs, and how the signature names its certificate.
pub const Signer = struct {
    /// Certificates and a key cloak holds: a raw public key names nobody here. The whole chain goes
    /// into the signature.
    identity: Identity,
    /// The signature algorithm; null picks the key's (`PrivateKey.defaultAlgorithm`).
    algorithm: ?Algorithm.Signature = null,
    named_by: NamedBy = .issuer_and_serial,

    pub const NamedBy = enum {
        issuer_and_serial,
        /// The certificate's subject key identifier, which it must have.
        key_identifier,
    };
};

pub const SignOptions = struct {
    /// Leaves the content out: who verifies gives it in `Options.content`.
    detached: bool = false,
    /// The time each signer says it signed at (signingTime): its own claim, which proves no time.
    time: ?std.Io.Timestamp = null,
};

/// Why nothing was signed.
pub const SignError = Allocator.Error || std.Io.RandomSecureError || certificate.ParseError || error{
    /// No signer, or more than `max_signers`.
    SignerLimit,
    /// The signers' chains hold more certificates than a reader takes, 32.
    CertificateLimit,
    /// An identity of a raw public key, or one whose key is held elsewhere.
    KeyRequired,
    /// `NamedBy.key_identifier` of a certificate without one.
    KeyIdentifierRequired,
    /// `SignOptions.time` is before 1970 or after 9999.
    InvalidTime,
    /// An algorithm that is not the key's, or that CMS has no name for.
    UnsupportedAlgorithm,
    /// A signature that was not made, or does not verify: a fault of the machine.
    SigningFailed,
};

const data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const signing_time_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x05";

/// Signs `content` as every one of `signers`: a DER ContentInfo holding a SignedData of type data,
/// the caller's. Each signer signs the content's digest and type, its own certificate's hash and
/// `SignOptions.time`. What is returned was read back, and each signature in it verified; whether a
/// signer's chain leads to a root and allows a purpose is for who verifies.
pub fn sign(gpa: Allocator, io: std.Io, content: []const u8, signers: []const Signer, options: SignOptions) SignError![]u8 {
    @setRuntimeSafety(true);
    if (signers.len == 0 or signers.len > max_signers) return error.SignerLimit;
    var hashes: std.EnumArray(Algorithm.Hash, bool) = .initFill(false);
    // RFC 5652 5.1: version 3 when a signer is named by its key identifier, 1 for the rest.
    var version: u8 = 1;
    for (signers) |*signer| {
        if (signer.identity.form() != .x509) return error.KeyRequired;
        const key = signer.identity.heldKey() orelse return error.KeyRequired;
        hashes.set(try hashFor(signer.algorithm orelse key.defaultAlgorithm()), true);
        if (signer.named_by == .key_identifier) version = 3;
    }
    var b = Builder.init(gpa);
    defer b.deinit();
    const info = try b.open(0x30);
    try b.element(0x06, signed_data_oid);
    const wrapper = try b.open(0xa0);
    const data = try b.open(0x30);
    try b.small(version);
    const algorithms = try b.open(0x31);
    for ([_]Algorithm.Hash{ .sha256, .sha384, .sha512 }) |hash| if (hashes.get(hash)) try b.raw(hashAlgorithm(hash));
    try b.closeSetOf(algorithms);
    const encapsulated = try b.open(0x30);
    try b.element(0x06, data_oid);
    if (!options.detached) {
        const explicit = try b.open(0xa0);
        try b.element(0x04, content);
        try b.close(explicit);
    }
    try b.close(encapsulated);
    try writeCertificates(&b, signers);
    const infos = try b.open(0x31);
    for (signers) |*signer| try writeSigner(&b, io, signer, content, options.time);
    try b.closeSetOf(infos);
    try b.close(data);
    try b.close(wrapper);
    try b.close(info);
    const der = try b.toOwnedSlice();
    errdefer gpa.free(der);
    try readsBack(gpa, der, content, signers.len, options);
    return der;
}

/// What leaves is what `verifyAll` reads: every signer there, each signature its certificate's over
/// this content.
fn readsBack(gpa: Allocator, der: []const u8, content: []const u8, count: usize, options: SignOptions) error{ OutOfMemory, SigningFailed }!void {
    @setRuntimeSafety(true);
    const parsed = try gpa.create(Parsed);
    defer gpa.destroy(parsed);
    parsed.* = parseSignedData(.{ .detached = if (options.detached) content else null, .signers = max_signers }, der) catch return error.SigningFailed;
    if (parsed.signer_count != count) return error.SigningFailed;
    for (parsed.signers[0..count]) |*signer| _ = checkSigner(gpa, parsed, signer) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.SigningFailed,
    };
}

/// The certificates of every chain, each once.
fn writeCertificates(b: *Builder, signers: []const Signer) SignError!void {
    @setRuntimeSafety(true);
    var held: [max_certificates][]const u8 = undefined;
    var count: usize = 0;
    for (signers) |*signer| for (signer.identity.chain()) |der| {
        for (held[0..count]) |other| {
            if (std.mem.eql(u8, der, other)) break;
        } else {
            if (count == held.len) return error.CertificateLimit;
            held[count] = der;
            count += 1;
        }
    };
    // [0] IMPLICIT CertificateSet.
    const set = try b.open(0xa0);
    for (held[0..count]) |der| try b.raw(der);
    try b.closeSetOf(set);
}

fn writeSigner(b: *Builder, io: std.Io, signer: *const Signer, content: []const u8, time: ?std.Io.Timestamp) SignError!void {
    @setRuntimeSafety(true);
    const key = signer.identity.heldKey() orelse return error.KeyRequired;
    const algorithm = signer.algorithm orelse key.defaultAlgorithm();
    const algorithm_der = try Template.signatureAlgorithm(algorithm);
    const hash = try hashFor(algorithm);
    const der = signer.identity.chain()[0];
    const cert = try Certificate.parse(der, .{});
    var attributes = Builder.init(b.gpa);
    defer attributes.deinit();
    try writeAttributes(&attributes, hash, content, &cert, time);
    var buffer: [PrivateKey.max_signature]u8 = undefined;
    const signature = try key.signFresh(io, algorithm, attributes.written(), &buffer);
    const info = try b.open(0x30);
    switch (signer.named_by) {
        .issuer_and_serial => {
            try b.small(1);
            const named = try b.open(0x30);
            try b.raw(cert.issuer);
            try b.unsigned(cert.serial);
            try b.close(named);
        },
        .key_identifier => {
            try b.small(3);
            try b.element(0x80, keyIdentifier(&cert) orelse return error.KeyIdentifierRequired);
        },
    }
    try b.raw(hashAlgorithm(hash));
    // Signed as a SET OF, written as the `[0]` that stands for one (RFC 5652 5.4).
    const implicit = try b.gpa.dupe(u8, attributes.written());
    defer b.gpa.free(implicit);
    implicit[0] = 0xa0;
    try b.raw(implicit);
    try b.raw(algorithm_der);
    try b.element(0x04, signature);
    try b.close(info);
}

fn writeAttributes(b: *Builder, hash: Algorithm.Hash, content: []const u8, cert: *const Certificate, time: ?std.Io.Timestamp) SignError!void {
    @setRuntimeSafety(true);
    var computed: [max_digest]u8 = undefined;
    const set = try b.open(0x31);
    const content_type = try b.openAttribute(content_type_oid);
    try b.element(0x06, data_oid);
    try b.closeAttribute(content_type);
    if (time) |at| {
        const signing_time = try b.openAttribute(signing_time_oid);
        Template.time(b, at) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidTime,
        };
        try b.closeAttribute(signing_time);
    }
    const message_digest = try b.openAttribute(message_digest_oid);
    try b.element(0x04, digest(hash, content, &computed));
    try b.closeAttribute(message_digest);
    // SigningCertificateV2 (RFC 5035 section 3): one ESSCertIDv2, its hash named unless it is the
    // default, SHA-256, then the certificate's issuer as GeneralNames and its serial number.
    const signing_certificate = try b.openAttribute(signing_certificate_v2_oid);
    const value = try b.open(0x30);
    const ids = try b.open(0x30);
    const id = try b.open(0x30);
    if (hash != .sha256) try b.raw(hashAlgorithm(hash));
    try b.element(0x04, digest(hash, cert.der, &computed));
    const issuer_serial = try b.open(0x30);
    const names = try b.open(0x30);
    const directory_name = try b.open(0xa4);
    try b.raw(cert.issuer);
    try b.close(directory_name);
    try b.close(names);
    try b.unsigned(cert.serial);
    try b.close(issuer_serial);
    try b.close(id);
    try b.close(ids);
    try b.close(value);
    try b.closeAttribute(signing_certificate);
    try b.closeSetOf(set);
}

/// The digest a signature's algorithm is made with: its own hash, and SHA-512 for the algorithms
/// that take the attributes whole (RFC 8419 section 3.1, RFC 9882 section 3.3).
fn hashFor(algorithm: Algorithm.Signature) error{UnsupportedAlgorithm}!Algorithm.Hash {
    return switch (algorithm) {
        .rsa, .ecdsa => |hash| hash,
        .pss => |pss| pss.hash,
        .ed25519, .mldsa => .sha512,
        .ecdsa_p1363, .unsupported => error.UnsupportedAlgorithm,
    };
}

/// SHA-2's AlgorithmIdentifiers, written without parameters (RFC 5754 section 2).
fn hashAlgorithm(hash: Algorithm.Hash) []const u8 {
    return switch (hash) {
        .sha256 => "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01",
        .sha384 => "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02",
        .sha512 => "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03",
    };
}
