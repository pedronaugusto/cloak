//! CMS against a real signature: Microsoft's on the D3D12 Agility SDK 1.619.6 as nuget.org
//! serves it, its time proved by DigiCert's timestamp; and that signature tampered with,
//! byte by byte where each check stands. Signatures and timestamps made here, by certificates
//! issued here, for the forms that file does not hold. OpenSSL's detached signatures and those of
//! two signers (testdata/cms), and cloak's own, one of them byte for byte OpenSSL's.
const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const cms = @import("cms.zig");
const testdata = @import("testdata");
const Issue = @import("Issue.zig");
const PrivateKey = @import("PrivateKey.zig");
const Template = @import("certificate/Template.zig");
const certificate = @import("certificate.zig");
const Builder = @import("wire/Builder.zig");
const identity = @import("verify/identity.zig");
const Der = @import("wire/Der.zig");
const Identity = @import("Identity.zig");
const NoResize = shakedown.alloc.NoResize;
const inputs = @import("testing/inputs.zig");
const gpa = std.testing.allocator;
const io = std.testing.io;

const real = testdata.file("testdata/nuget-d3d12-1.619.6.p7s");
const root = testdata.file("testdata/digicert-trusted-root-g4.der");
const options: cms.Options = .{ .roots = &.{root} };

test "Microsoft's signature on a real NuGet package verifies, at the time its timestamp proves" {
    const verified = try cms.verify(gpa, real, options);
    try std.testing.expect(verified.timestamped);
    try std.testing.expect(std.mem.startsWith(u8, verified.content, "Version:1\n"));
    try std.testing.expect(std.mem.find(u8, verified.content, "2.16.840.1.101.3.4.2.1-Hash:udU2lh83lVA5akzVKrThcmEDN+iYiiCvjoakW4kAtIY=") != null);
    try std.testing.expect(std.mem.find(u8, verified.signer, "Microsoft Corporation") != null);
    // 2025 at the earliest: the signer's certificate is held to that time, not today's.
    try std.testing.expect(@divFloor(verified.time.toNanoseconds(), std.time.ns_per_s) > 1_700_000_000);
}

fn tampered(at: usize) ![]u8 {
    const copy = try gpa.dupe(u8, real);
    copy[at] ^= 1;
    return copy;
}

fn find(needle: []const u8) usize {
    return std.mem.find(u8, real, needle).?;
}

test "the content changed: the digest it signed is not the content's" {
    const copy = try tampered(find("Version:1"));
    defer gpa.free(copy);
    try expect.failure(error.DigestMismatch, cms.verify(gpa, copy, options));
}

test "the package hash in the signed content changed: refused" {
    const copy = try tampered(find("udU2lh83"));
    defer gpa.free(copy);
    try expect.failure(error.DigestMismatch, cms.verify(gpa, copy, options));
}

test "another root: the chain is not proved, whoever signed" {
    const other = testdata.file("testing/pki/ca.der");
    try expect.failure(error.NoTrustedPath, cms.verify(gpa, real, .{ .roots = &.{other} }));
}

test "a signature no timestamp covers, with no time given, is refused" {
    // The timestamp's attribute OID changed: an attribute nothing reads, so no timestamp.
    const copy = try gpa.dupe(u8, real);
    defer gpa.free(copy);
    const oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e";
    var from: usize = 0;
    while (std.mem.findPos(u8, copy, from, oid)) |at| {
        copy[at + oid.len - 1] = 0x7f;
        from = at + oid.len;
    }
    try expect.failure(error.TimestampRequired, cms.verify(gpa, copy, options));
}

test "a timestamp changed is refused, not ignored" {
    // TSTInfo's content type sits in the token: anything but a timestamp's is refused.
    const copy = try tampered(find("\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04") + 10);
    defer gpa.free(copy);
    if (cms.verify(gpa, copy, options)) |_| return error.TestUnexpectedResult else |_| {}
}

test "every byte flipped is refused or changes nothing it vouches for" {
    // Unsigned attributes (the repository's countersignature) are not vouched for; anything
    // else changed fails. A step keeps this quick: RSA at each byte would take minutes.
    var at: usize = 0;
    var refused: usize = 0;
    const clean = try cms.verify(gpa, real, options);
    while (at < real.len) : (at += 97) {
        const copy = try tampered(at);
        defer gpa.free(copy);
        const got = cms.verify(gpa, copy, options) catch {
            refused += 1;
            continue;
        };
        try std.testing.expectEqualStrings(clean.content, got.content);
        try expect.equal(clean.time.toNanoseconds(), got.time.toNanoseconds());
    }
    try std.testing.expect(refused > 0);
}

test "junk and truncation are refused" {
    try expect.failure(error.InvalidDer, cms.verify(gpa, "not a signature", options));
    if (cms.verify(gpa, real[0 .. real.len / 2], options)) |_| return error.TestUnexpectedResult else |_| {}
}

test "CMS property: any one byte changed is refused, or changes nothing verify vouches for" {
    // verify's promise (docs/design.md "CMS"): it fails closed. A change anywhere in what the
    // signature covers, the chain, or the timestamp is an error; only the unsigned attributes are
    // anyone's to change, and a signature that still verifies gives the same content and time.
    // RSA at each case is slow, so a few dozen positions, drawn anew each seed.
    try shakedown.check(gpa, {}, changedByte, .{ .cases = 48, .seed = 0xc35a });
}
fn changedByte(_: void, case: *shakedown.Case) !void {
    const at = shakedown.gen.intRange(case.source, usize, 0, real.len - 1);
    const copy = try gpa.dupe(u8, real);
    defer gpa.free(copy);
    copy[at] ^= shakedown.gen.intRange(case.source, u8, 1, 255);
    const clean = try cms.verify(gpa, real, options);
    const got = cms.verify(gpa, copy, options) catch return;
    try std.testing.expectEqualStrings(clean.content, got.content);
    try std.testing.expectEqualStrings(clean.signer, got.signer);
    try expect.equal(clean.time.toNanoseconds(), got.time.toNanoseconds());
}

test "CMS property: a signature cut short anywhere is refused" {
    try shakedown.check(gpa, {}, cutShort, .{ .cases = 64, .seed = 0xc35b });
}
fn cutShort(_: void, case: *shakedown.Case) !void {
    const len = shakedown.gen.intRange(case.source, usize, 0, real.len - 1);
    if (cms.verify(gpa, real[0..len], options)) |_| return error.TestUnexpectedResult else |_| {}
}

/// 2026-01-01T00:00:00Z, and a year either side of it.
const now_s: i64 = 1_767_225_600;
const now = instant(now_s);
fn instant(seconds: i64) std.Io.Timestamp {
    return .fromNanoseconds(@as(i96, seconds) * std.time.ns_per_s);
}

/// A key and its certificate.
const Party = struct {
    key: PrivateKey,
    der: []u8,

    /// Issued by `issuer` for `purposes`; a root when there is none.
    fn init(name: []const u8, serial: []const u8, purposes: []const Template.Purpose, issuer: ?*const Party) !Party {
        return of(try PrivateKey.generate(gpa, io, .ed25519), name, serial, purposes, issuer);
    }

    /// `init` for `key`, which it takes.
    fn of(key: PrivateKey, name: []const u8, serial: []const u8, purposes: []const Template.Purpose, issuer: ?*const Party) !Party {
        errdefer key.deinit();
        var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
        const template: Template.Certificate = .{
            .serial = serial,
            .subject = .{ .attributes = &.{.{ .common_name = name }} },
            .not_before = instant(now_s - 365 * 86400),
            .not_after = instant(now_s + 365 * 86400),
            .ca = if (issuer == null) .{} else null,
            .key_usage = if (issuer == null) .{ .key_cert_sign = true } else .{ .digital_signature = true },
            .purposes = purposes,
            .subject_key_identifier = .always,
        };
        const from: Issue.Issuer = if (issuer) |i| .{ .key = i.key, .certificate = i.der } else .{ .key = key };
        return .{ .key = key, .der = try Issue.issue(gpa, io, &template, key.publicKeyInfo(&buffer), from) };
    }

    /// What `cms.sign` takes, its own certificate alone.
    fn identityOf(party: *const Party) !Identity {
        return Identity.init(gpa, &.{party.der}, party.key, .{});
    }

    fn deinit(party: *const Party) void {
        party.key.deinit();
        gpa.free(party.der);
    }
};

const data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const tst_info_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
const sha256_algorithm = "\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";

/// One attribute, its one value `value`'s DER.
fn attribute(b: *Builder, oid: []const u8, value: []const u8) !void {
    const pair = try b.open(0x30);
    try b.element(0x06, oid);
    const values = try b.open(0x31);
    try b.raw(value);
    try b.close(values);
    try b.close(pair);
}

/// `content` of `content_type` signed by `party`, which it names by issuer and serial number,
/// with a timestamp over the signature by `authority` at `time` when there is one.
fn signedData(party: *const Party, content_type: []const u8, content: []const u8, authority: ?*const Party, time: []const u8) anyerror![]u8 {
    return signedDataCarrying(&.{}, party, content_type, content, authority, time);
}

/// `signedData` whose certificates are `others`, then the signer's.
fn signedDataCarrying(others: []const Party, party: *const Party, content_type: []const u8, content: []const u8, authority: ?*const Party, time: []const u8) anyerror![]u8 {
    const cert = try certificate.parse(party.der, .{});
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(content, &digest, .{});
    var type_value = Builder.init(gpa);
    defer type_value.deinit();
    try type_value.element(0x06, content_type);
    var digest_value = Builder.init(gpa);
    defer digest_value.deinit();
    try digest_value.element(0x04, &digest);
    var attributes = Builder.init(gpa);
    defer attributes.deinit();
    const set = try attributes.open(0x31);
    try attribute(&attributes, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x03", type_value.written());
    try attribute(&attributes, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04", digest_value.written());
    try attributes.close(set);
    var buffer: [PrivateKey.max_signature]u8 = undefined;
    const signature = try party.key.sign(.ed25519, attributes.written(), &.{}, &buffer);
    // The SET OF that is signed is written as an implicit [0].
    const implicit = try gpa.dupe(u8, attributes.written());
    defer gpa.free(implicit);
    implicit[0] = 0xa0;

    var b = Builder.init(gpa);
    defer b.deinit();
    const info = try b.open(0x30);
    try b.element(0x06, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02");
    const wrapper = try b.open(0xa0);
    const data = try b.open(0x30);
    try b.small(3);
    const algorithms = try b.open(0x31);
    try b.raw(sha256_algorithm);
    try b.close(algorithms);
    const encapsulated = try b.open(0x30);
    try b.element(0x06, content_type);
    const explicit = try b.open(0xa0);
    try b.element(0x04, content);
    try b.close(explicit);
    try b.close(encapsulated);
    const certificates = try b.open(0xa0);
    for (others) |*other| try b.raw(other.der);
    try b.raw(party.der);
    try b.close(certificates);
    const signers = try b.open(0x31);
    const signer = try b.open(0x30);
    try b.small(1);
    const named = try b.open(0x30);
    try b.raw(cert.issuer);
    try b.unsigned(cert.serial);
    try b.close(named);
    try b.raw(sha256_algorithm);
    try b.raw(implicit);
    try b.raw("\x30\x05\x06\x03\x2b\x65\x70");
    try b.element(0x04, signature);
    if (authority) |tsa| {
        const token = try timestampToken(tsa, signature, time);
        defer gpa.free(token);
        const unsigned = try b.open(0xa1);
        try attribute(&b, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e", token);
        try b.close(unsigned);
    }
    try b.close(signer);
    try b.close(signers);
    try b.close(data);
    try b.close(wrapper);
    try b.close(info);
    return b.toOwnedSlice();
}

/// An RFC 3161 token by `authority` over `covered`, its genTime `time` as written.
fn timestampToken(authority: *const Party, covered: []const u8, time: []const u8) anyerror![]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(covered, &digest, .{});
    var b = Builder.init(gpa);
    defer b.deinit();
    const info = try b.open(0x30);
    try b.small(1);
    try b.element(0x06, "\x2a\x03\x04");
    const imprint = try b.open(0x30);
    try b.raw(sha256_algorithm);
    try b.element(0x04, &digest);
    try b.close(imprint);
    try b.small(7);
    try b.element(0x18, time);
    try b.close(info);
    return signedData(authority, tst_info_oid, b.written(), null, "");
}

test "a signer and a timestamp's are found by issuer and serial number, whatever the serial's top bit" {
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    const roots: []const []const u8 = &.{authority.der};
    for ([_][]const u8{ "\x41\x02", "\x80\x01", "\xff" }) |serial| {
        const signer = try Party.init("cloak test signer", serial, &.{.code_signing}, &authority);
        defer signer.deinit();
        const tsa = try Party.init("cloak test timestamps", serial, &.{.time_stamping}, &authority);
        defer tsa.deinit();
        const plain = try signedData(&signer, data_oid, "content", null, "");
        defer gpa.free(plain);
        const verified = try cms.verify(gpa, plain, .{ .roots = roots, .time = now });
        try expect.equalSlices(u8, "content", verified.content);
        try expect.equalSlices(u8, signer.der, verified.signer);
        const stamped = try signedData(&signer, data_oid, "content", &tsa, "20260101000000Z");
        defer gpa.free(stamped);
        const proved = try cms.verify(gpa, stamped, .{ .roots = roots });
        try std.testing.expect(proved.timestamped);
        try expect.equal(now.toNanoseconds(), proved.time.toNanoseconds());
    }
    // Another certificate of the same issuer is not the signer named.
    const signer = try Party.init("cloak test signer", "\x80\x01", &.{.code_signing}, &authority);
    defer signer.deinit();
    const der = try signedData(&signer, data_oid, "content", null, "");
    defer gpa.free(der);
    const cert = try certificate.parse(signer.der, .{});
    // The signer's name, then its serial number: tag, length, sign byte, 80 01.
    const named = std.mem.findLast(u8, der, cert.issuer).?;
    der[named + cert.issuer.len + 4] ^= 2;
    try expect.failure(error.SignerNotFound, cms.verify(gpa, der, .{ .roots = roots, .time = now }));
}

test "a timestamp's time is read to the fraction of a second it states" {
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    const signer = try Party.init("cloak test signer", "\x02", &.{.code_signing}, &authority);
    defer signer.deinit();
    const tsa = try Party.init("cloak test timestamps", "\x03", &.{.time_stamping}, &authority);
    defer tsa.deinit();
    const Stated = struct { time: []const u8, nanoseconds: i96 };
    for ([_]Stated{
        .{ .time = "20260101000000Z", .nanoseconds = 0 },
        .{ .time = "20260101000000.385Z", .nanoseconds = 385_000_000 },
        .{ .time = "20260101000000.5Z", .nanoseconds = 500_000_000 },
        .{ .time = "20260101000000.05Z", .nanoseconds = 50_000_000 },
        .{ .time = "20260101000000.123456789Z", .nanoseconds = 123_456_789 },
        .{ .time = "20260101000000.99999999999Z", .nanoseconds = 999_999_999 },
    }) |stated| {
        const der = try signedData(&signer, data_oid, "content", &tsa, stated.time);
        defer gpa.free(der);
        const verified = try cms.verify(gpa, der, .{ .roots = &.{authority.der} });
        try std.testing.expect(verified.timestamped);
        try expect.equal(now.toNanoseconds() + stated.nanoseconds, verified.time.toNanoseconds());
    }
    // Not a time in DER's form: no digits, a trailing zero, a comma, a sign, no Z, an offset, no seconds.
    for ([_][]const u8{ "", "Z", "20260101000000.Z", "20260101000000.0Z", "20260101000000.380Z", "20260101000000,385Z", "20260101000000.-5Z", "20260101000000.3.5Z", "20260101000000.385", "20260101000000.385+0000", "202601010000Z", "20260101000060.5Z" }) |time| {
        const der = try signedData(&signer, data_oid, "content", &tsa, time);
        defer gpa.free(der);
        try expect.failure(error.InvalidTimestamp, cms.verify(gpa, der, .{ .roots = &.{authority.der} }));
    }
}

/// `count` parties of distinct names, issued by `issuer` for code signing, or roots without one.
fn parties(count: usize, issuer: ?*const Party) ![]Party {
    const list = try gpa.alloc(Party, count);
    errdefer gpa.free(list);
    var made: usize = 0;
    errdefer for (list[0..made]) |*party| party.deinit();
    while (made < count) : (made += 1) {
        var name: [32]u8 = undefined;
        list[made] = try Party.init(try std.mem.print(&name, "cloak test party {d}", .{made}), "\x01", if (issuer == null) &.{} else &.{.code_signing}, issuer);
    }
    return list;
}
fn release(list: []Party) void {
    for (list) |*party| party.deinit();
    gpa.free(list);
}

test "a signer's root is found among any number of them, and one that is no certificate stops none" {
    const authorities = try parties(40, null);
    defer release(authorities);
    const signer = try Party.init("cloak test signer", "\x02", &.{.code_signing}, &authorities[39]);
    defer signer.deinit();
    const der = try signedData(&signer, data_oid, "content", null, "");
    defer gpa.free(der);
    var roots: [41][]const u8 = undefined;
    roots[0] = "not a certificate";
    for (authorities, roots[1..]) |*authority, *root_der| root_der.* = authority.der;
    const verified = try cms.verify(gpa, der, .{ .roots = &roots, .time = now });
    try expect.equalSlices(u8, "content", verified.content);
    // Without the one that issued the signer, the others prove nothing.
    try expect.failure(error.NoTrustedPath, cms.verify(gpa, der, .{ .roots = roots[0..40], .time = now }));
}

test "a signature may carry 32 certificates, its signer's anywhere among them" {
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    const signer = try Party.init("cloak test signer", "\x02", &.{.code_signing}, &authority);
    defer signer.deinit();
    const others = try parties(32, &authority);
    defer release(others);
    const most = try signedDataCarrying(others[0..31], &signer, data_oid, "content", null, "");
    defer gpa.free(most);
    const verified = try cms.verify(gpa, most, .{ .roots = &.{authority.der}, .time = now });
    try expect.equalSlices(u8, signer.der, verified.signer);
    const past = try signedDataCarrying(others, &signer, data_oid, "content", null, "");
    defer gpa.free(past);
    try expect.failure(error.DerLimit, cms.verify(gpa, past, .{ .roots = &.{authority.der}, .time = now }));
}

test "a timestamp is an authority's whose certificate is for timestamps alone" {
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    const signer = try Party.init("cloak test signer", "\x02", &.{.code_signing}, &authority);
    defer signer.deinit();
    for ([_][]const Template.Purpose{ &.{.any}, &.{ .code_signing, .time_stamping }, &.{ .time_stamping, .any }, &.{.code_signing}, &.{} }) |purposes| {
        const other = try Party.init("cloak test timestamps", "\x03", purposes, &authority);
        defer other.deinit();
        const der = try signedData(&signer, data_oid, "content", &other, "20260101000000Z");
        defer gpa.free(der);
        try expect.failure(error.InvalidPurpose, cms.verify(gpa, der, .{ .roots = &.{authority.der} }));
    }
    // Its certificate says so critically: issued so, and refused otherwise.
    const tsa = try Party.init("cloak test timestamps", "\x03", &.{.time_stamping}, &authority);
    defer tsa.deinit();
    var cert = try certificate.parse(tsa.der, .{});
    try identity.purpose(&cert, .time_stamping, false);
    for (cert.extensions[0..cert.extension_count]) |*extension| if (std.mem.eql(u8, extension.oid, "\x55\x1d\x25")) {
        try std.testing.expect(extension.critical);
        extension.critical = false;
    };
    try expect.failure(error.InvalidPurpose, identity.purpose(&cert, .time_stamping, false));
}

const openssl = "testdata/cms/";
const detached = testdata.file(openssl ++ "detached.p7s");
const two = testdata.file(openssl ++ "two.p7s");
const by_key_id = testdata.file(openssl ++ "keyid.p7s");
const ed25519_signed = testdata.file(openssl ++ "ed25519.p7s");
const openssl_content = "signed by two\n";
const mail: cms.Options = .{ .roots = &.{testdata.file(openssl ++ "root.der")}, .purpose = .email_protection, .time = now };

fn detachedOver(content: []const u8) cms.Options {
    var options_ = mail;
    options_.content = content;
    return options_;
}

test "a detached signature is verified over the content the caller has, and over no other" {
    for ([_][]const u8{ detached, by_key_id }) |der| {
        const verified = try cms.verify(gpa, der, detachedOver(openssl_content));
        try expect.equalSlices(u8, openssl_content, verified.content);
        try std.testing.expect(!verified.timestamped);
        try expect.failure(error.DigestMismatch, cms.verify(gpa, der, detachedOver("signed by one\n")));
        try expect.failure(error.DigestMismatch, cms.verify(gpa, der, detachedOver("")));
        // Without the content there is nothing it could prove.
        try expect.failure(error.UnsupportedCms, cms.verify(gpa, der, mail));
    }
    // One that holds its own content is not asked about another, not even the same.
    try expect.failure(error.UnsupportedCms, cms.verify(gpa, ed25519_signed, detachedOver(openssl_content)));
    const verified = try cms.verify(gpa, ed25519_signed, mail);
    try expect.equalSlices(u8, openssl_content, verified.content);
    try expect.equalSlices(u8, testdata.file(openssl ++ "ed25519.der"), verified.signer);
}

test "a message signer's certificate is for mail, or for nothing in particular" {
    var other = detachedOver(openssl_content);
    for ([_]@TypeOf(mail.purpose){ .code_signing, .client, .time_stamping }) |purpose| {
        other.purpose = purpose;
        try expect.failure(error.InvalidPurpose, cms.verify(gpa, detached, other));
    }
    // RFC 8550 4.4.4: without the extension a certificate is for any use; with it, for those listed.
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    const Case = struct { purposes: []const Template.Purpose, taken: bool };
    for ([_]Case{
        .{ .purposes = &.{}, .taken = true },
        .{ .purposes = &.{.any}, .taken = true },
        .{ .purposes = &.{ .client_auth, .email_protection }, .taken = true },
        .{ .purposes = &.{.client_auth}, .taken = false },
    }) |case| {
        const signer = try Party.init("cloak test signer", "\x02", case.purposes, &authority);
        defer signer.deinit();
        const der = try signedData(&signer, data_oid, "content", null, "");
        defer gpa.free(der);
        const got = cms.verify(gpa, der, .{ .roots = &.{authority.der}, .purpose = .email_protection, .time = now });
        if (case.taken) _ = try got else try expect.failure(error.InvalidPurpose, got);
    }
}

test "a mail signer's key usage allows digitalSignature or nonRepudiation" {
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    const key = try PrivateKey.generate(gpa, io, .p256);
    defer key.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const Case = struct { usage: Template.KeyUsage, mail: bool, code: bool };
    for ([_]Case{
        .{ .usage = .{ .digital_signature = true }, .mail = true, .code = true },
        .{ .usage = .{ .content_commitment = true }, .mail = true, .code = false },
        .{ .usage = .{ .key_agreement = true }, .mail = false, .code = false },
    }) |case| {
        const template: Template.Certificate = .{
            .subject = .{ .attributes = &.{.{ .common_name = "cloak test signer" }} },
            .not_before = instant(now_s - 86400),
            .not_after = instant(now_s + 86400),
            .key_usage = case.usage,
            .purposes = &.{ .email_protection, .code_signing },
        };
        const der = try Issue.issue(gpa, io, &template, key.publicKeyInfo(&buffer), .{ .key = authority.key, .certificate = authority.der });
        defer gpa.free(der);
        const cert = try certificate.parse(der, .{});
        if (case.mail) try identity.purpose(&cert, .email_protection, false) else try expect.failure(error.InvalidPurpose, identity.purpose(&cert, .email_protection, false));
        if (case.code) try identity.purpose(&cert, .code_signing, false) else try expect.failure(error.InvalidPurpose, identity.purpose(&cert, .code_signing, false));
    }
}

test "every signer of several is proved, or none is" {
    const all = try cms.verifyAll(gpa, two, mail);
    try expect.equalSlices(u8, openssl_content, all.content);
    try expect.equal(@as(usize, 2), all.signers().len);
    for ([_][]const u8{ "cloak cms signer 1", "cloak cms signer 2" }) |name| {
        var found: usize = 0;
        for (all.signers()) |by| {
            try expect.equal(now.toNanoseconds(), by.time.toNanoseconds());
            found += @intFromBool(std.mem.find(u8, by.certificate, name) != null);
        }
        try expect.equal(@as(usize, 1), found);
    }
    // One signer was asked for.
    try expect.failure(error.UnsupportedCms, cms.verify(gpa, two, mail));
    // The last bytes are the last signer's signature: the first still holds, and that is not enough.
    const altered = try gpa.dupe(u8, two);
    defer gpa.free(altered);
    altered[altered.len - 1] ^= 1;
    try expect.failure(error.SignatureMismatch, cms.verifyAll(gpa, altered, mail));
    // One signer is several too.
    const one = try cms.verifyAll(gpa, ed25519_signed, mail);
    try expect.equal(@as(usize, 1), one.signers().len);
}

/// `ed25519_signed` with its one SignerInfo written `count` times.
fn repeated(count: usize) ![]u8 {
    var info = (try Der.single(ed25519_signed, 0x30)).reader();
    const id = try info.next();
    var data = (try Der.single((try info.next()).value, 0x30)).reader();
    var b = Builder.init(gpa);
    defer b.deinit();
    const outer = try b.open(0x30);
    try b.raw(id.encoded);
    const wrapper = try b.open(0xa0);
    const inner = try b.open(0x30);
    // Version, digest algorithms, content and certificates, as they are.
    for (0..4) |_| try b.raw((try data.next()).encoded);
    const signers = try b.open(0x31);
    const one = (try data.expect(0x31)).value;
    for (0..count) |_| try b.raw(one);
    try b.close(signers);
    try b.close(inner);
    try b.close(wrapper);
    try b.close(outer);
    return b.toOwnedSlice();
}

test "a signature has one signer at least and sixteen at most" {
    for ([_]usize{ 1, 2, cms.max_signers }) |count| {
        const der = try repeated(count);
        defer gpa.free(der);
        const all = try cms.verifyAll(gpa, der, mail);
        try expect.equal(count, all.signers().len);
    }
    const past = try repeated(cms.max_signers + 1);
    defer gpa.free(past);
    try expect.failure(error.UnsupportedCms, cms.verifyAll(gpa, past, mail));
    // Nobody signed it: it is no signature, whatever it carries.
    const none = try repeated(0);
    defer gpa.free(none);
    try expect.failure(error.InvalidDer, cms.verifyAll(gpa, none, mail));
    try expect.failure(error.InvalidDer, cms.verify(gpa, none, mail));
}

test "CMS property: a signature of several, a byte changed or cut short, proves nothing new" {
    try shakedown.check(gpa, {}, changedSeveral, .{ .cases = 48, .seed = 0xc35c });
}
fn changedSeveral(_: void, case: *shakedown.Case) !void {
    const copy = try gpa.dupe(u8, two);
    defer gpa.free(copy);
    copy[shakedown.gen.intRange(case.source, usize, 0, two.len - 1)] ^= shakedown.gen.intRange(case.source, u8, 1, 255);
    if (cms.verifyAll(gpa, copy, mail)) |got| {
        try expect.equalSlices(u8, openssl_content, got.content);
        try expect.equal(@as(usize, 2), got.signers().len);
    } else |_| {}
    const len = shakedown.gen.intRange(case.source, usize, 0, two.len - 1);
    if (cms.verifyAll(gpa, two[0..len], mail)) |_| return error.TestUnexpectedResult else |_| {}
}

test "fuzz CMS signatures of one signer and several, embedded and detached" {
    try shakedown.check(gpa, {}, fuzzCms, .{ .cases = 64 });
}
fn fuzzCms(_: void, case: *shakedown.Case) !void {
    var buffer: [3 * 1024]u8 = undefined;
    const input = inputs.draw(case, &buffer, &.{ detached, by_key_id, two, ed25519_signed }, 256);
    for ([_]cms.Options{ mail, detachedOver(openssl_content) }) |asked| {
        // What is taken is the content that was signed, whatever else changed.
        if (cms.verifyAll(gpa, input, asked)) |got| try expect.equalSlices(u8, openssl_content, got.content) else |_| {}
    }
}

test "a signature cloak makes is OpenSSL's, byte for byte" {
    // `openssl cms -sign -cades -md sha512`: Ed25519 is the same signature every time.
    const key = try PrivateKey.parse(gpa, testdata.file("certificate/testdata/crl/key.pkcs8.der"), .{});
    defer key.deinit();
    const signer = try Identity.init(gpa, &.{testdata.file(openssl ++ "ed25519.der")}, key, .{});
    defer signer.deinit();
    // 2026-12-28T19:59:00Z.
    const der = try cms.sign(gpa, io, openssl_content, &.{.{ .identity = signer }}, .{ .time = instant(1_798_487_940) });
    defer gpa.free(der);
    try expect.equalSlices(u8, ed25519_signed, der);
}

test "a key of every kind signs what verify reads" {
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    const Case = struct { key: PrivateKey, algorithm: ?certificate.Algorithm.Signature = null };
    for ([_]Case{
        .{ .key = try .generate(gpa, io, .p256) },
        .{ .key = try .generate(gpa, io, .p384) },
        .{ .key = try .generate(gpa, io, .p521) },
        .{ .key = try .generate(gpa, io, .p256), .algorithm = .{ .ecdsa = .sha512 } },
        .{ .key = try .generate(gpa, io, .ed25519) },
        .{ .key = try .generate(gpa, io, .mldsa44) },
        .{ .key = try .parse(gpa, testdata.file("crypto/testdata/rsa2049.der"), .{}) },
        .{ .key = try .parse(gpa, testdata.file("crypto/testdata/rsa2049.der"), .{}), .algorithm = .{ .pss = .{ .hash = .sha384, .mgf_hash = .sha384, .salt_length = 48 } } },
    }) |case| {
        const signer = try Party.of(case.key, "cloak test signer", "\x80\x02", &.{.email_protection}, &authority);
        defer signer.deinit();
        const held = try signer.identityOf();
        defer held.deinit();
        for ([_]bool{ false, true }) |apart| for ([_]cms.Signer.NamedBy{ .issuer_and_serial, .key_identifier }) |named_by| {
            const der = try cms.sign(gpa, io, "content", &.{.{ .identity = held, .algorithm = case.algorithm, .named_by = named_by }}, .{ .detached = apart });
            defer gpa.free(der);
            try Der.validate(der, .{});
            try expect.equal(!apart, std.mem.find(u8, der, "\x04\x07content") != null);
            const asked: cms.Options = .{ .roots = &.{authority.der}, .purpose = .email_protection, .time = now, .content = if (apart) "content" else null };
            const verified = try cms.verify(gpa, der, asked);
            try expect.equalSlices(u8, "content", verified.content);
            try expect.equalSlices(u8, signer.der, verified.signer);
        };
    }
}

test "several sign one content, their shared issuer's certificate carried once" {
    const authority = try Party.init("cloak test root", "\x01", &.{}, null);
    defer authority.deinit();
    var signers: [3]cms.Signer = undefined;
    var ders: [3][]const u8 = undefined;
    var made: [3]Party = undefined;
    for (&made, &signers, &ders, [_]PrivateKey.Kind{ .p384, .ed25519, .p256 }, 0..) |*party, *signer, *der, kind, i| {
        const serial: [1]u8 = .{@intCast(i + 2)}; // three signers
        party.* = try Party.of(try PrivateKey.generate(gpa, io, kind), "cloak test signer", &serial, &.{.code_signing}, &authority);
        der.* = party.der;
        signer.* = .{ .identity = try Identity.init(gpa, &.{ party.der, authority.der }, party.key, .{}), .named_by = if (i == 1) .key_identifier else .issuer_and_serial };
    }
    defer for (&made, &signers) |*party, *signer| {
        signer.identity.deinit();
        party.deinit();
    };
    const signed = try cms.sign(gpa, io, "content", &signers, .{ .time = now });
    defer gpa.free(signed);
    try Der.validate(signed, .{});
    const all = try cms.verifyAll(gpa, signed, .{ .roots = &.{authority.der}, .time = now });
    try expect.equal(@as(usize, 3), all.signers().len);
    for (ders) |der| {
        var found: usize = 0;
        for (all.signers()) |by| found += @intFromBool(std.mem.eql(u8, der, by.certificate));
        try expect.equal(@as(usize, 1), found);
    }
    try expect.equal(@as(usize, 1), std.mem.count(u8, signed, authority.der));
    // Version 3 for the signer named by its key (RFC 5652 5.1), the three digests in DER's order,
    // and the time each says it signed at (UTCTime, 11.3).
    var info = (try Der.single(signed, 0x30)).reader();
    _ = try info.expect(6);
    var data = (try Der.single((try info.expect(0xa0)).value, 0x30)).reader();
    try expect.equalSlices(u8, "\x03", (try data.expect(2)).value);
    var hashes = (try data.expect(0x31)).reader();
    for ([_]u8{ 1, 2, 3 }) |id| {
        const encoded = (try hashes.expect(0x30)).encoded;
        try expect.equalSlices(u8, "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02", encoded[0 .. encoded.len - 1]);
        try expect.equal(id, encoded[encoded.len - 1]);
    }
    try hashes.finish();
    try expect.equal(@as(usize, 3), std.mem.count(u8, signed, "\x31\x0f\x17\x0d260101000000Z"));
}

test "a time past 2049 is a GeneralizedTime, and one with no form is refused" {
    const party = try Party.init("cloak test root", "\x01", &.{}, null);
    defer party.deinit();
    const held = try party.identityOf();
    defer held.deinit();
    // 2050-01-01T00:00:00Z.
    const der = try cms.sign(gpa, io, "content", &.{.{ .identity = held }}, .{ .time = instant(2_524_608_000) });
    defer gpa.free(der);
    try expect.equal(@as(usize, 1), std.mem.count(u8, der, "\x31\x11\x18\x0f20500101000000Z"));
    for ([_]i64{ -1, 253_402_300_800 }) |seconds| {
        try expect.failure(error.InvalidTime, cms.sign(gpa, io, "content", &.{.{ .identity = held }}, .{ .time = instant(seconds) }));
    }
}

test "signing refuses a signer that cannot be, or too many" {
    const party = try Party.init("cloak test root", "\x01", &.{}, null);
    defer party.deinit();
    const held = try party.identityOf();
    defer held.deinit();
    try expect.failure(error.SignerLimit, cms.sign(gpa, io, "content", &.{}, .{}));
    const many: [cms.max_signers + 1]cms.Signer = @splat(.{ .identity = held });
    try expect.failure(error.SignerLimit, cms.sign(gpa, io, "content", &many, .{}));
    try expect.failure(error.UnsupportedAlgorithm, cms.sign(gpa, io, "content", &.{.{ .identity = held, .algorithm = .{ .ecdsa = .sha256 } }}, .{}));
    // Its certificate has no key identifier to be named by.
    var info: [PrivateKey.max_public_key_info]u8 = undefined;
    const template: Template.Certificate = .{
        .subject = .{ .attributes = &.{.{ .common_name = "cloak test signer" }} },
        .not_before = instant(now_s - 86400),
        .not_after = instant(now_s + 86400),
    };
    const unnamed_der = try Issue.issue(gpa, io, &template, party.key.publicKeyInfo(&info), .{ .key = party.key, .certificate = party.der });
    defer gpa.free(unnamed_der);
    const unnamed = try Identity.init(gpa, &.{unnamed_der}, party.key, .{});
    defer unnamed.deinit();
    try expect.failure(error.KeyIdentifierRequired, cms.sign(gpa, io, "content", &.{.{ .identity = unnamed, .named_by = .key_identifier }}, .{}));
    const elsewhere = try Identity.initExternal(gpa, &.{party.der}, .{});
    defer elsewhere.deinit();
    try expect.failure(error.KeyRequired, cms.sign(gpa, io, "content", &.{.{ .identity = elsewhere }}, .{}));
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const raw = try Identity.initRawKey(gpa, party.key.publicKeyInfo(&buffer), party.key, .{});
    defer raw.deinit();
    try expect.failure(error.KeyRequired, cms.sign(gpa, io, "content", &.{.{ .identity = raw }}, .{}));
}

test "signing and verifying several release what they took, whichever allocation fails" {
    const party = try Party.init("cloak test root", "\x01", &.{}, null);
    defer party.deinit();
    const held = try party.identityOf();
    defer held.deinit();
    var no_resize = NoResize.init(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), struct {
        fn run(allocator: std.mem.Allocator, signer: Identity) !void {
            const der = try cms.sign(allocator, io, "content", &.{ .{ .identity = signer }, .{ .identity = signer, .named_by = .key_identifier } }, .{ .time = now });
            allocator.free(der);
        }
    }.run, .{held});
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), struct {
        fn run(allocator: std.mem.Allocator) !void {
            _ = try cms.verifyAll(allocator, two, mail);
        }
    }.run, .{});
}
