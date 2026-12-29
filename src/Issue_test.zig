//! Certificates and requests issued, read back by cloak and verified as a path: a root, an
//! intermediate and a leaf; a CSR signed, parsed and issued from; and what an issuer refuses.
const std = @import("std");
const expect = @import("shakedown").expect;
const Issue = @import("Issue.zig");
const PrivateKey = @import("PrivateKey.zig");
const certificate = @import("certificate.zig");
const Template = @import("certificate/Template.zig");
const Builder = @import("wire/Builder.zig");
const Der = @import("wire/Der.zig");
const Request = @import("certificate/Request.zig");
const Verifier = @import("verify/Verifier.zig");
const revocation = @import("verify/revocation.zig");
const Trust = @import("Trust.zig");
const Pem = @import("credentials/Pem.zig");
const T = @import("types.zig");
const testdata = @import("testdata");

const gpa = std.testing.allocator;
const io = std.testing.io;

/// 2026-01-01T00:00:00Z, and a year either side of it.
const now_s: i64 = 1_767_225_600;
const now: std.Io.Timestamp = .fromNanoseconds(@as(i96, now_s) * std.time.ns_per_s);
const year_before: std.Io.Timestamp = .fromNanoseconds(@as(i96, now_s - 365 * 86400) * std.time.ns_per_s);
const year_after: std.Io.Timestamp = .fromNanoseconds(@as(i96, now_s + 365 * 86400) * std.time.ns_per_s);

fn spki(key: PrivateKey, buffer: *[PrivateKey.max_public_key_info]u8) []const u8 {
    return key.publicKeyInfo(buffer);
}

const Chain = struct {
    root_key: PrivateKey,
    middle_key: PrivateKey,
    leaf_key: PrivateKey,
    root: []u8,
    middle: []u8,
    leaf: []u8,

    fn deinit(c: *Chain) void {
        gpa.free(c.root);
        gpa.free(c.middle);
        gpa.free(c.leaf);
        c.root_key.deinit();
        c.middle_key.deinit();
        c.leaf_key.deinit();
    }
};

/// A root on `root_kind`, an intermediate on P-384 and a server leaf on `leaf_kind` for
/// example.com.
fn chain(root_kind: PrivateKey.Kind, leaf_kind: PrivateKey.Kind) !Chain {
    var c: Chain = undefined;
    c.root_key = try PrivateKey.generate(gpa, io, root_kind);
    errdefer c.root_key.deinit();
    c.middle_key = try PrivateKey.generate(gpa, io, .p384);
    errdefer c.middle_key.deinit();
    c.leaf_key = try PrivateKey.generate(gpa, io, leaf_kind);
    errdefer c.leaf_key.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const ca_usage: Template.KeyUsage = .{ .key_cert_sign = true, .crl_sign = true, .digital_signature = true };
    c.root = try Issue.issue(gpa, io, &.{
        .subject = .{ .attributes = &.{ .{ .organization = "cloak tests" }, .{ .common_name = "cloak test root" } } },
        .not_before = year_before,
        .not_after = year_after,
        .ca = .{},
        .key_usage = ca_usage,
    }, spki(c.root_key, &buffer), .{ .key = c.root_key });
    errdefer gpa.free(c.root);
    c.middle = try Issue.issue(gpa, io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = "cloak test intermediate" }} },
        .not_before = year_before,
        .not_after = year_after,
        .ca = .{ .path_length = 0 },
        .key_usage = ca_usage,
    }, spki(c.middle_key, &buffer), .{ .key = c.root_key, .certificate = c.root });
    errdefer gpa.free(c.middle);
    c.leaf = try Issue.issue(gpa, io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = "example.com" }} },
        .not_before = year_before,
        .not_after = year_after,
        .names = &.{ .{ .dns = "example.com" }, .{ .dns = "www.example.com" } },
        .key_usage = .{ .digital_signature = true },
        .purposes = &.{.server_auth},
    }, spki(c.leaf_key, &buffer), .{ .key = c.middle_key, .certificate = c.middle });
    return c;
}

/// A server request for `name` over `path`, the leaf and its intermediate.
fn request(path: *const [2][]const u8, name: []const u8) T.Request {
    return .{ .chain = path, .identity = .{ .dns = name }, .time = now, .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
}

test "a root, an intermediate and a leaf issued here verify as a path, on every key kind" {
    const roots = .{ PrivateKey.Kind.ed25519, PrivateKey.Kind.p256, PrivateKey.Kind.p521, PrivateKey.Kind.mldsa65, PrivateKey.Kind{ .rsa = .@"2048" } };
    inline for (roots) |root_kind| {
        var c = try chain(root_kind, .p256);
        defer c.deinit();
        const path: [2][]const u8 = .{ c.leaf, c.middle };
        var verified = try Verifier.verify(gpa, request(&path, "www.example.com"), &.{c.root});
        verified.deinit();
        // Another name, another root: no path.
        try expect.failure(error.IdentityMismatch, Verifier.verify(gpa, request(&path, "example.org"), &.{c.root}));
        var other = try chain(.ed25519, .ed25519);
        defer other.deinit();
        try std.testing.expect(std.meta.isError(Verifier.verify(gpa, request(&path, "example.com"), &.{other.root})));
    }
}

test "what an issued certificate says is what its template asked" {
    var c = try chain(.ed25519, .ed25519);
    defer c.deinit();
    const root = try certificate.parse(c.root, .{});
    const middle = try certificate.parse(c.middle, .{});
    const leaf = try certificate.parse(c.leaf, .{});
    // Self-signed: issuer and subject one Name; each child's issuer its parent's subject.
    try expect.equalSlices(u8, root.subject, root.issuer);
    try expect.equalSlices(u8, root.subject, middle.issuer);
    try expect.equalSlices(u8, middle.subject, leaf.issuer);
    try expect.equal(now_s - 365 * 86400, leaf.not_before);
    try expect.equal(now_s + 365 * 86400, leaf.not_after);
    // A CA's key identifier is RFC 7093 method 1 over its key; the leaf's authority key
    // identifier is its issuer's.
    const ski = middle.x509(14).?;
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const method1 = try Template.keyIdentifier(spki(c.middle_key, &buffer));
    try expect.equalSlices(u8, &method1, ski.value[2..]);
    try std.testing.expect(std.mem.find(u8, leaf.x509(35).?.value, &method1) != null);
    // A random serial: positive, sixteen bytes, two certificates never one.
    try expect.equal(@as(usize, 16), leaf.serial.len);
    try std.testing.expect(leaf.serial[0] & 0x80 == 0 and leaf.serial[0] & 0x40 != 0);
    try std.testing.expect(!std.mem.eql(u8, leaf.serial, middle.serial));
}

test "a certificate and a request give the names their templates were written with" {
    const Names = certificate.Names;
    const key = try PrivateKey.generate(gpa, io, .ed25519);
    defer key.deinit();
    const subject: Template.Subject = .{ .attributes = &.{ .{ .country = "PT" }, .{ .organization = "Exemplo, Lda" }, .{ .common_name = "example.com" } } };
    const names: []const Template.AltName = &.{ .{ .dns = "example.com" }, .{ .ip = &.{ 192, 0, 2, 1 } }, .{ .email = "a@example.com" }, .{ .uri = "spiffe://example.com/a" } };
    var key_buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const der = try Issue.issue(gpa, io, &.{ .subject = subject, .not_before = year_before, .not_after = year_after, .names = names }, spki(key, &key_buffer), .{ .key = key });
    defer gpa.free(der);
    const issued = try certificate.parse(der, .{});
    const asked = try Issue.request(gpa, io, &.{ .subject = subject, .names = names }, key, null);
    defer gpa.free(asked);
    const asking = try Request.parse(asked, .{});
    for ([_][]const u8{ issued.subject, issued.issuer, asking.subject }) |name| {
        var buffer: [128]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&buffer);
        try Names.write(&writer, name);
        try std.testing.expectEqualStrings("CN=example.com,O=Exemplo\\, Lda,C=PT", writer.buffered());
    }
    for ([_]Names.AltNames{ try issued.altNames(), try asking.altNames() }) |found| {
        var each = found;
        try expect.equalSlices(u8, "example.com", (try each.next()).?.dns);
        try expect.equal([4]u8{ 192, 0, 2, 1 }, (try each.next()).?.ip.v4);
        try expect.equalSlices(u8, "a@example.com", (try each.next()).?.email);
        try expect.equalSlices(u8, "spiffe://example.com/a", (try each.next()).?.uri);
        try std.testing.expect(try each.next() == null);
    }
    var attributes = try issued.subjectName();
    try expect.equal(Names.Kind.country, (try attributes.next()).?.kind);
    var of_request = try asking.subjectName();
    try expect.equal(Names.Kind.country, (try of_request.next()).?.kind);
    var issuer = try issued.issuerName();
    try expect.equal(Names.Kind.country, (try issuer.next()).?.kind);
}

/// `der` with `value` in place of its basicConstraints. Its own signature no longer holds, which
/// nothing asks of a trust anchor.
fn withBasic(der: []const u8, value: []const u8) ![]u8 {
    const cert = try certificate.parse(der, .{});
    var b = Builder.init(gpa);
    defer b.deinit();
    try rewrite(&b, der, cert.x509(19).?.value, value);
    return b.toOwnedSlice();
}

/// Writes the elements of `encoded` again, `new` as the contents of the one that holds `old`, which
/// lies in `encoded`.
fn rewrite(b: *Builder, encoded: []const u8, old: []const u8, new: []const u8) !void {
    var r: Der.Reader = .{ .bytes = encoded };
    while (!r.empty()) {
        const e = try r.next();
        if (e.value.ptr == old.ptr and e.value.len == old.len) {
            try b.element(e.tag, new);
        } else if (e.tag & 0x20 != 0) {
            const mark = try b.open(e.tag);
            try rewrite(b, e.value, old, new);
            try b.close(mark);
        } else try b.raw(e.encoded);
    }
}

test "a trust anchor whose basicConstraints says it is no CA is good for itself and vouches for no other certificate" {
    var root_key = try PrivateKey.generate(gpa, io, .ed25519);
    defer root_key.deinit();
    var leaf_key = try PrivateKey.generate(gpa, io, .ed25519);
    defer leaf_key.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    // One subject and key, three certificates: a CA's, one without basicConstraints, one that says
    // it is no CA. None states key usage.
    var template: Template.Certificate = .{
        .subject = .{ .attributes = &.{.{ .common_name = "root.example" }} },
        .not_before = year_before,
        .not_after = year_after,
        .names = &.{.{ .dns = "root.example" }},
        .ca = .{},
    };
    const ca = try Issue.issue(gpa, io, &template, spki(root_key, &buffer), .{ .key = root_key });
    defer gpa.free(ca);
    template.ca = null;
    const silent = try Issue.issue(gpa, io, &template, spki(root_key, &buffer), .{ .key = root_key });
    defer gpa.free(silent);
    const no_ca = try withBasic(ca, "\x30\x00");
    defer gpa.free(no_ca);
    const leaf = try Issue.issue(gpa, io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = "leaf.example" }} },
        .not_before = year_before,
        .not_after = year_after,
        .names = &.{.{ .dns = "leaf.example" }},
    }, spki(leaf_key, &buffer), .{ .key = root_key, .certificate = ca });
    defer gpa.free(leaf);

    for ([_]struct { anchor: []const u8, vouches: bool }{
        .{ .anchor = ca, .vouches = true },
        .{ .anchor = silent, .vouches = true },
        .{ .anchor = no_ca, .vouches = false },
    }) |case| {
        try everyWay(leaf, "leaf.example", case.anchor, case.vouches);
        try everyWay(case.anchor, "root.example", case.anchor, true);
    }
}

/// Holds `leaf` to `anchor` by each of the verifier's ways: found among the anchors, in an index the
/// caller keeps, and as a path the system chose.
fn everyWay(leaf: []const u8, name: []const u8, anchor: []const u8, accepted: bool) !void {
    const asked: T.Request = .{ .chain = &.{leaf}, .identity = .{ .dns = name }, .time = now, .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    const chosen: []const []const u8 = if (std.mem.eql(u8, leaf, anchor)) &.{leaf} else &.{ leaf, anchor };
    var index = try certificate.Issuers.init(gpa, &.{anchor}, .{});
    defer index.deinit();
    try verdict(Verifier.verify(gpa, asked, &.{anchor}), asked, accepted);
    try verdict(Verifier.indexed(gpa, asked, &index), asked, accepted);
    try verdict(Verifier.nativePath(gpa, asked, chosen), asked, accepted);
}

/// Holds one answer to a receipt for `asked`, or to no path found.
fn verdict(result: Verifier.VerifyError!T.Verification, asked: T.Request, accepted: bool) !void {
    if (!accepted) return expect.failure(error.NoTrustedPath, result);
    var receipt = try result;
    defer receipt.deinit();
    try receipt.check(asked);
}

/// `der` with `algorithm`, an AlgorithmIdentifier's contents, for its signature's, where the
/// certificate names it and where its signed part does. Its own signature no longer holds.
fn withAlgorithm(der: []const u8, algorithm: []const u8) ![]u8 {
    var b = Builder.init(gpa);
    defer b.deinit();
    var outer = (try Der.single(der, 0x30)).reader();
    var signed = (try outer.expect(0x30)).reader();
    const whole = try b.open(0x30);
    const part = try b.open(0x30);
    try b.raw((try signed.expect(0xa0)).encoded);
    try b.raw((try signed.expect(2)).encoded);
    try b.element((try signed.expect(0x30)).tag, algorithm);
    while (!signed.empty()) try b.raw((try signed.next()).encoded);
    try b.close(part);
    try b.element((try outer.expect(0x30)).tag, algorithm);
    try b.raw((try outer.expect(3)).encoded);
    try outer.finish();
    try b.close(whole);
    return b.toOwnedSlice();
}

test "a trust anchor is read whatever algorithm it was signed with, and an intermediate is held to its own" {
    var c = try chain(.ed25519, .p256);
    defer c.deinit();
    // RSASSA-PSS with every parameter at its default, SHA-1 among them (RFC 4055 section 3.1).
    const defaults = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x00";
    const anchor = try withAlgorithm(c.root, defaults);
    defer gpa.free(anchor);
    const path: [2][]const u8 = .{ c.leaf, c.middle };
    {
        var trust = Trust.init(gpa);
        defer trust.deinit();
        try trust.addDer(anchor, .{});
        var verified = try Verifier.verify(gpa, request(&path, "example.com"), trust.roots.items);
        verified.deinit();
    }
    // A bundle that holds it beside another is read whole.
    {
        var bundle: std.Io.Writer.Allocating = .init(gpa);
        defer bundle.deinit();
        for ([_][]const u8{ c.root, anchor }) |der| try Pem.write(&bundle.writer, "CERTIFICATE", der);
        var trust = Trust.init(gpa);
        defer trust.deinit();
        try trust.addPem(bundle.written(), .{});
        try expect.equal(@as(usize, 2), trust.roots.items.len);
    }
    // An intermediate's signature is verified, and that algorithm verifies nothing.
    const middle = try withAlgorithm(c.middle, defaults);
    defer gpa.free(middle);
    try expect.failure(error.NoTrustedPath, Verifier.verify(gpa, request(&.{ c.leaf, middle }, "example.com"), &.{c.root}));
}

test "sixteen certificates in any order are within the default limits" {
    // A leaf under six intermediates and a root, the most a depth of eight holds, and nine more that
    // lead nowhere. Each intermediate comes after all that a pass looks at in vain.
    const steps = 6;
    const most = 16;
    var key = try PrivateKey.generate(gpa, io, .ed25519);
    defer key.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const own = spki(key, &buffer);
    var made: [most][]u8 = undefined;
    var count: usize = 0;
    defer for (made[0..count]) |der| gpa.free(der);
    // The root, then each CA below it, then the ones that lead nowhere, issued by themselves.
    for (0..made.len) |i| {
        var name: [32]u8 = undefined;
        const under: ?[]const u8 = if (i == 0 or i > steps) null else made[i - 1];
        made[i] = try Issue.issue(gpa, io, &.{
            .subject = .{ .attributes = &.{.{ .common_name = try std.mem.print(&name, "authority {d}", .{i}) }} },
            .not_before = year_before,
            .not_after = year_after,
            .ca = .{},
        }, own, .{ .key = key, .certificate = under });
        count += 1;
    }
    const leaf = try Issue.issue(gpa, io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = "example.com" }} },
        .not_before = year_before,
        .not_after = year_after,
        .names = &.{.{ .dns = "example.com" }},
    }, own, .{ .key = key, .certificate = made[steps] });
    defer gpa.free(leaf);
    var presented: [most][]const u8 = undefined;
    presented[0] = leaf;
    for (made[steps + 1 ..], presented[1..][0 .. most - 1 - steps]) |der, *slot| slot.* = der;
    for (made[1 .. steps + 1], presented[most - steps ..]) |der, *slot| slot.* = der;
    var asked: T.Request = .{ .chain = &presented, .identity = .{ .dns = "example.com" }, .time = now, .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var receipt = try Verifier.verify(gpa, asked, &.{made[0]});
    defer receipt.deinit();
    try expect.equal(@as(usize, steps + 2), receipt.path.len);
    try receipt.check(asked);
    // The other way round, and one presented over and over in place of the rest.
    std.mem.reverse([]const u8, presented[1..]);
    var turned = try Verifier.verify(gpa, asked, &.{made[0]});
    defer turned.deinit();
    try turned.check(asked);
    @memset(presented[1 + steps ..], made[1]);
    var repeated = try Verifier.verify(gpa, asked, &.{made[0]});
    defer repeated.deinit();
    try repeated.check(asked);
    // The passes are still charged.
    asked.limits.candidates = .fromRaw(most);
    try expect.failure(error.VerificationLimit, Verifier.verify(gpa, asked, &.{made[0]}));
}

test "a path the system chose names each certificate's issuer by its subject" {
    var c = try chain(.ed25519, .ed25519);
    defer c.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    // The root's key under another name: it signed the intermediate, which does not name it.
    const renamed = try Issue.issue(gpa, io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = "another root" }} },
        .not_before = year_before,
        .not_after = year_after,
        .ca = .{},
    }, spki(c.root_key, &buffer), .{ .key = c.root_key });
    defer gpa.free(renamed);
    const path: [2][]const u8 = .{ c.leaf, c.middle };
    const asked = request(&path, "example.com");
    var receipt = try Verifier.nativePath(gpa, asked, &.{ c.leaf, c.middle, c.root });
    defer receipt.deinit();
    try receipt.check(asked);
    try expect.failure(error.InvalidCa, Verifier.nativePath(gpa, asked, &.{ c.leaf, c.middle, renamed }));
}

test "a certificate with an extension cloak does not read parses and verifies, its value given back as bytes" {
    var c = try chain(.ed25519, .ed25519);
    defer c.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const oid = "\x2a\x03\x04\x05";
    // [701] EXPLICIT NULL: a tag number in the long form.
    const value = "\xbf\x85\x3d\x02\x05\x00";
    var extension: Template.Extension = .{ .oid = oid, .value = value };
    var template: Template.Certificate = .{
        .subject = .{ .attributes = &.{.{ .common_name = "example.com" }} },
        .not_before = year_before,
        .not_after = year_after,
        .names = &.{.{ .dns = "example.com" }},
        .extensions = &.{extension},
    };
    const issuer: Issue.Issuer = .{ .key = c.middle_key, .certificate = c.middle };
    const leaf = try Issue.issue(gpa, io, &template, spki(c.leaf_key, &buffer), issuer);
    defer gpa.free(leaf);
    const read = (try certificate.parse(leaf, .{})).extension(oid).?;
    try std.testing.expect(!read.critical);
    try expect.equalSlices(u8, value, read.value);
    const path: [2][]const u8 = .{ leaf, c.middle };
    var verified = try Verifier.verify(gpa, request(&path, "example.com"), &.{c.root});
    verified.deinit();
    extension.critical = true;
    template.extensions = &.{extension};
    try expect.failure(error.UnknownCriticalExtension, Issue.issue(gpa, io, &template, spki(c.leaf_key, &buffer), issuer));
}

test "a request signed here parses, proves its key, and a leaf issued from it verifies" {
    var c = try chain(.p256, .p256);
    defer c.deinit();
    var key = try PrivateKey.generate(gpa, io, .{ .rsa = .@"2048" });
    defer key.deinit();
    const der = try Issue.request(gpa, io, &.{
        .subject = .{ .attributes = &.{ .{ .country = "PT" }, .{ .common_name = "api.example.com" } } },
        .names = &.{.{ .dns = "api.example.com" }},
        .key_usage = .{ .digital_signature = true, .key_encipherment = true },
        .purposes = &.{ .server_auth, .client_auth },
    }, key, null);
    defer gpa.free(der);
    const parsed = try Request.parse(der, .{});
    try Issue.verifyRequest(&parsed);
    try std.testing.expect(parsed.extension("\x55\x1d\x11") != null);
    try std.testing.expect(parsed.extension("\x55\x1d\x0f") != null);
    // A CA issues what the request asks, under its subject Name and key.
    const leaf = try Issue.issue(gpa, io, &.{
        .subject = .{ .der = parsed.subject },
        .not_before = year_before,
        .not_after = year_after,
        .names = &.{.{ .dns = "api.example.com" }},
        .purposes = &.{.server_auth},
    }, parsed.spki, .{ .key = c.middle_key, .certificate = c.middle });
    defer gpa.free(leaf);
    var verified = try Verifier.verify(gpa, .{ .chain = &.{ leaf, c.middle }, .identity = .{ .dns = "api.example.com" }, .time = now, .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) }, &.{c.root});
    verified.deinit();
    // A request whose signature is changed proves nothing.
    const broken = try gpa.dupe(u8, der);
    defer gpa.free(broken);
    broken[broken.len - 1] ^= 1;
    const tampered = try Request.parse(broken, .{});
    try expect.failure(error.InvalidSignature, Issue.verifyRequest(&tampered));
}

test "a request's template is held to what a request's reader takes, as a certificate's is" {
    var key = try PrivateKey.generate(gpa, io, .p256);
    defer key.deinit();
    const plain: Template.Certificate = .{ .subject = .{ .attributes = &.{.{ .common_name = "x" }} }, .not_before = year_before, .not_after = year_after };
    for ([_]Template.AltName{
        // A wildcard stands before two labels at least.
        .{ .dns = "*.localhost" },
        .{ .dns = "*.com" },
        // An A-label that encodes nothing.
        .{ .dns = "xn--.example.com" },
        // The root's dot, which a certificate's names are written without.
        .{ .dns = "example.com." },
        // No mailbox is at a wildcard.
        .{ .email = "a@*.example.com" },
        // A port is a number.
        .{ .uri = "https://example.com:port/" },
    }) |name| {
        const names: []const Template.AltName = &.{name};
        var template = plain;
        template.names = names;
        try expect.failure(error.InvalidName, Template.checkCertificate(&template));
        try expect.failure(error.InvalidName, Issue.request(gpa, io, &.{ .subject = plain.subject, .names = names }, key, null));
    }
    for ([_]Template.KeyUsage{ .{}, .{ .digital_signature = true, .encipher_only = true }, .{ .decipher_only = true } }) |usage| {
        var template = plain;
        template.key_usage = usage;
        try expect.failure(error.InvalidTemplate, Template.checkCertificate(&template));
        try expect.failure(error.InvalidTemplate, Issue.request(gpa, io, &.{ .subject = plain.subject, .key_usage = usage }, key, null));
    }
    // What only the reader looks at is refused by the reader's own error: a purpose stated twice.
    try expect.failure(error.InvalidCertificate, Issue.request(gpa, io, &.{ .subject = plain.subject, .purposes = &.{ .server_auth, .server_auth } }, key, null));
    // Beside them, what the reader takes.
    const der = try Issue.request(gpa, io, &.{
        .subject = plain.subject,
        .names = &.{ .{ .dns = "*.example.com" }, .{ .dns = "xn--bcher-kva.example" }, .{ .email = "a@example.com" }, .{ .uri = "https://example.com:443/" } },
        .key_usage = .{ .key_agreement = true, .encipher_only = true },
    }, key, null);
    gpa.free(der);
}

test "an issuer refuses a key not its certificate's, a certificate that is no CA, and a template a verifier would" {
    var c = try chain(.p256, .p256);
    defer c.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const subject = spki(c.leaf_key, &buffer);
    const plain: Template.Certificate = .{ .subject = .{ .attributes = &.{.{ .common_name = "x" }} }, .not_before = year_before, .not_after = year_after, .names = &.{.{ .dns = "x.example" }} };
    // The root's key with the intermediate's certificate.
    try expect.failure(error.KeyMismatch, Issue.issue(gpa, io, &plain, subject, .{ .key = c.root_key, .certificate = c.middle }));
    // A leaf for an issuer.
    try expect.failure(error.IssuerNotCa, Issue.issue(gpa, io, &plain, subject, .{ .key = c.leaf_key, .certificate = c.leaf }));
    // Self-signed over another key.
    try expect.failure(error.KeyMismatch, Issue.issue(gpa, io, &plain, subject, .{ .key = c.root_key }));
    // Validity backwards; keyCertSign on no CA; a zero serial; an empty subject with no names.
    var backwards = plain;
    backwards.not_after = year_before;
    backwards.not_before = year_after;
    try expect.failure(error.InvalidValidity, Issue.issue(gpa, io, &backwards, subject, .{ .key = c.middle_key, .certificate = c.middle }));
    var signer = plain;
    signer.key_usage = .{ .key_cert_sign = true };
    try expect.failure(error.InvalidTemplate, Issue.issue(gpa, io, &signer, subject, .{ .key = c.middle_key, .certificate = c.middle }));
    var zero = plain;
    zero.serial = &.{0};
    try expect.failure(error.InvalidSerial, Issue.issue(gpa, io, &zero, subject, .{ .key = c.middle_key, .certificate = c.middle }));
    var nameless = plain;
    nameless.subject = .{ .attributes = &.{} };
    nameless.names = &.{};
    try expect.failure(error.InvalidName, Issue.issue(gpa, io, &nameless, subject, .{ .key = c.middle_key, .certificate = c.middle }));
    // A key that only signs, stated to encipher or agree: a verifier refuses any certificate of it.
    var ed = try PrivateKey.generate(gpa, io, .ed25519);
    defer ed.deinit();
    var ed_buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    for ([_]Template.KeyUsage{ .{ .digital_signature = true, .key_encipherment = true }, .{ .digital_signature = true, .key_agreement = true } }) |usage| {
        var enciphers = plain;
        enciphers.key_usage = usage;
        try expect.failure(error.InvalidTemplate, Issue.issue(gpa, io, &enciphers, spki(ed, &ed_buffer), .{ .key = c.middle_key, .certificate = c.middle }));
        const der = try Issue.issue(gpa, io, &enciphers, subject, .{ .key = c.middle_key, .certificate = c.middle });
        gpa.free(der);
        // Nor does a request ask for one.
        try expect.failure(error.InvalidTemplate, Issue.request(gpa, io, &.{ .subject = plain.subject, .names = plain.names, .key_usage = usage }, ed, null));
    }
    // An agreement key signs nothing.
    const d: [32]u8 = @splat(7);
    var agree = try PrivateKey.fromComponents(gpa, .{ .x25519 = .{ .d = &d } });
    defer agree.deinit();
    var own: [PrivateKey.max_public_key_info]u8 = undefined;
    try expect.failure(error.UnsupportedAlgorithm, Issue.issue(gpa, io, &plain, spki(agree, &own), .{ .key = agree }));
    // Nor is it stated to: its usage is keyAgreement, with one of the two bits that narrow it at most.
    for ([_]Template.KeyUsage{
        .{ .digital_signature = true },
        .{ .digital_signature = true, .key_agreement = true },
        .{ .key_encipherment = true, .key_agreement = true },
        .{ .key_agreement = true, .encipher_only = true, .decipher_only = true },
    }) |usage| {
        var signs = plain;
        signs.key_usage = usage;
        try expect.failure(error.InvalidTemplate, Issue.issue(gpa, io, &signs, spki(agree, &own), .{ .key = c.middle_key, .certificate = c.middle }));
    }
    for ([_]Template.KeyUsage{ .{ .key_agreement = true }, .{ .key_agreement = true, .encipher_only = true }, .{ .key_agreement = true, .decipher_only = true } }) |usage| {
        var agrees = plain;
        agrees.key_usage = usage;
        const der = try Issue.issue(gpa, io, &agrees, spki(agree, &own), .{ .key = c.middle_key, .certificate = c.middle });
        gpa.free(der);
    }
}

fn at(seconds: i64) std.Io.Timestamp {
    return .fromNanoseconds(@as(i96, seconds) * std.time.ns_per_s);
}

/// The bytes of a signed structure through its signature's algorithm, which no signature changes.
fn unsigned(der: []const u8, signature_length: usize) []const u8 {
    return der[0 .. der.len - signature_length];
}

test "a revocation list is byte for byte the one Go writes" {
    const day = 86400;
    const key = try PrivateKey.parse(gpa, testdata.file("certificate/testdata/crl/key.pkcs8.der"), .{});
    defer key.deinit();
    const issuer: Issue.Issuer = .{ .key = key, .certificate = testdata.file("certificate/testdata/crl/ca.der") };
    const list = try Issue.issueCrl(gpa, io, &.{
        .number = &.{ 0x12, 0x34 },
        .this_update = at(now_s + 31 * day),
        .next_update = at(now_s + 38 * day),
        .revoked = &.{
            .{ .serial = &.{0x9a}, .at = at(now_s + 3 * day) },
            .{ .serial = &.{ 1, 2 }, .at = at(now_s + 4 * day), .reason = .key_compromise, .invalid_since = at(now_s + 2 * day) },
        },
    }, issuer);
    defer gpa.free(list);
    // Ed25519's 64 bytes end both; they are the signer's own.
    try expect.equalSlices(u8, unsigned(testdata.file("certificate/testdata/crl/list.crl"), 64), unsigned(list, 64));
    // Nothing revoked, the number zero, and a date from 2050.
    const empty = try Issue.issueCrl(gpa, io, &.{ .number = &.{0}, .this_update = now, .next_update = at(2_524_608_000) }, issuer);
    defer gpa.free(empty);
    try expect.equalSlices(u8, unsigned(testdata.file("certificate/testdata/crl/empty.crl"), 64), unsigned(empty, 64));
}

test "a revocation list signed by each kind of key says of a certificate what it lists" {
    for ([_]PrivateKey.Kind{ .p256, .p384, .p521, .ed25519, .mldsa65 }) |kind| {
        var c = try chain(kind, .p256);
        defer c.deinit();
        const middle = try certificate.parse(c.middle, .{});
        const path = [_]certificate.Certificate{ middle, try certificate.parse(c.root, .{}) };
        const policy: T.RevocationPolicy = .{ .mode = .required };
        const issuer: Issue.Issuer = .{ .key = c.root_key, .certificate = c.root };
        const other = try Issue.issueCrl(gpa, io, &.{ .number = &.{1}, .this_update = year_before, .next_update = year_after, .revoked = &.{.{ .serial = &.{ 0x7f, 1 }, .at = year_before, .reason = .superseded }} }, issuer);
        defer gpa.free(other);
        try expect.equal(.good, (try revocation.check(&path, now_s, policy, .{ .crls = &.{other} })).status);
        const listed = try Issue.issueCrl(gpa, io, &.{ .number = &.{2}, .this_update = year_before, .next_update = year_after, .revoked = &.{ .{ .serial = &.{0x80}, .at = year_before }, .{ .serial = middle.serial, .at = year_before, .reason = .certificate_hold } } }, issuer);
        defer gpa.free(listed);
        try expect.failure(error.Revoked, revocation.check(&path, now_s, policy, .{ .crls = &.{listed} }));
        // Past the next update it says nothing.
        try expect.failure(error.StaleRevocation, revocation.check(&path, now_s + 366 * 86400, .{ .mode = .required, .clock_skew = .zero }, .{ .crls = &.{other} }));
    }
}

test "a revocation list names an issuer without a key identifier by its certificate" {
    const key = try PrivateKey.generate(gpa, io, .p256);
    defer key.deinit();
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const root = try Issue.issue(gpa, io, &.{ .serial = &.{ 0x9b, 2 }, .subject = .{ .attributes = &.{.{ .common_name = "plain" }} }, .not_before = year_before, .not_after = year_after, .ca = .{}, .subject_key_identifier = .none }, spki(key, &buffer), .{ .key = key });
    defer gpa.free(root);
    const issuer: Issue.Issuer = .{ .key = key, .certificate = root };
    const leaf = try Issue.issue(gpa, io, &.{ .subject = .{ .attributes = &.{.{ .common_name = "leaf" }} }, .not_before = year_before, .not_after = year_after }, spki(key, &buffer), issuer);
    defer gpa.free(leaf);
    const list = try Issue.issueCrl(gpa, io, &.{ .number = &.{1}, .this_update = year_before, .next_update = year_after }, issuer);
    defer gpa.free(list);
    // authorityCertIssuer [1] { [4] { Name } } and authorityCertSerialNumber [2], positive: a Name of
    // "plain" is 18 bytes.
    const parsed = try certificate.parse(root, .{});
    try expect.equal(@as(usize, 18), parsed.issuer.len);
    const wanted = try std.mem.concat(gpa, u8, &.{ "\x30\x1b\xa1\x14\xa4\x12", parsed.issuer, "\x82\x03\x00\x9b\x02" });
    defer gpa.free(wanted);
    try std.testing.expect(std.mem.find(u8, list, wanted) != null);
    const path = [_]certificate.Certificate{ try certificate.parse(leaf, .{}), parsed };
    try expect.equal(.good, (try revocation.check(&path, now_s, .{ .mode = .required }, .{ .crls = &.{list} })).status);
}

test "a revocation list a verifier would refuse is refused before anything is signed" {
    var c = try chain(.p256, .p256);
    defer c.deinit();
    const issuer: Issue.Issuer = .{ .key = c.root_key, .certificate = c.root };
    const good: Template.Crl = .{ .number = &.{1}, .this_update = now, .next_update = year_after };
    // Who signs: a certificate is needed, the key's own, a CA's, and one that may sign lists.
    try expect.failure(error.IssuerRequired, Issue.issueCrl(gpa, io, &good, .{ .key = c.root_key }));
    try expect.failure(error.KeyMismatch, Issue.issueCrl(gpa, io, &good, .{ .key = c.middle_key, .certificate = c.root }));
    try expect.failure(error.IssuerNotCa, Issue.issueCrl(gpa, io, &good, .{ .key = c.leaf_key, .certificate = c.leaf }));
    var buffer: [PrivateKey.max_public_key_info]u8 = undefined;
    const certs_only = try Issue.issue(gpa, io, &.{ .subject = .{ .attributes = &.{.{ .common_name = "x" }} }, .not_before = year_before, .not_after = year_after, .ca = .{}, .key_usage = .{ .key_cert_sign = true } }, spki(c.root_key, &buffer), .{ .key = c.root_key });
    defer gpa.free(certs_only);
    try expect.failure(error.IssuerCannotSignCrls, Issue.issueCrl(gpa, io, &good, .{ .key = c.root_key, .certificate = certs_only }));
    try expect.failure(error.UnsupportedAlgorithm, Issue.issueCrl(gpa, io, &good, .{ .key = c.root_key, .certificate = c.root, .algorithm = .ed25519 }));
    // The dates: the next update after this one, neither before 1970, and no revocation still to come.
    for ([_][2]std.Io.Timestamp{ .{ now, now }, .{ now, year_before }, .{ at(-1), now } }) |dates| {
        try expect.failure(error.InvalidValidity, Issue.issueCrl(gpa, io, &.{ .number = &.{1}, .this_update = dates[0], .next_update = dates[1] }, issuer));
    }
    try expect.failure(error.InvalidValidity, Issue.issueCrl(gpa, io, &.{ .number = &.{1}, .this_update = now, .next_update = year_after, .revoked = &.{.{ .serial = &.{1}, .at = at(now_s + 1) }} }, issuer));
    // The numbers: at most 20 octets as an INTEGER, and a list's is there.
    const long: [21]u8 = @splat(1);
    var high: [20]u8 = @splat(0);
    high[0] = 0x80;
    for ([_][]const u8{ "", &long, &high }) |number| {
        try expect.failure(error.InvalidTemplate, Issue.issueCrl(gpa, io, &.{ .number = number, .this_update = now, .next_update = year_after }, issuer));
    }
    for ([_][]const u8{ "", "\x00", &long, &high }) |serial| {
        try expect.failure(error.InvalidSerial, Issue.issueCrl(gpa, io, &.{ .number = &.{1}, .this_update = now, .next_update = year_after, .revoked = &.{.{ .serial = serial, .at = now }} }, issuer));
    }
    // One certificate twice, a leading zero apart.
    try expect.failure(error.InvalidSerial, Issue.issueCrl(gpa, io, &.{ .number = &.{1}, .this_update = now, .next_update = year_after, .revoked = &.{ .{ .serial = &.{5}, .at = now }, .{ .serial = &.{6}, .at = now }, .{ .serial = &.{ 0, 5 }, .at = now } } }, issuer));
}

test "a revocation list may be longer than the default limits of a parser" {
    const key = try PrivateKey.parse(gpa, testdata.file("certificate/testdata/crl/key.pkcs8.der"), .{});
    defer key.deinit();
    const revoked = try gpa.alloc(Template.Revoked, 5000);
    defer gpa.free(revoked);
    const serials = try gpa.alloc([4]u8, revoked.len);
    defer gpa.free(serials);
    for (revoked, serials, 1..) |*entry, *serial, i| {
        std.mem.writeInt(u32, serial, @intCast(i), .big);
        entry.* = .{ .serial = serial, .at = now };
    }
    const list = try Issue.issueCrl(gpa, io, &.{ .number = &.{1}, .this_update = now, .next_update = year_after, .revoked = revoked }, .{ .key = key, .certificate = testdata.file("certificate/testdata/crl/ca.der") });
    defer gpa.free(list);
    // Each entry is at least a SEQUENCE of a one-byte INTEGER and a UTCTime.
    try std.testing.expect(list.len > 5000 * 20);
}

test "writing a revocation list releases what it took, whichever allocation fails" {
    const issuer_key = try PrivateKey.parse(gpa, testdata.file("certificate/testdata/crl/key.pkcs8.der"), .{});
    defer issuer_key.deinit();
    var no_resize = @import("shakedown").alloc.NoResize.init(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), struct {
        fn run(allocator: std.mem.Allocator, key: PrivateKey) !void {
            const list = try Issue.issueCrl(allocator, io, &.{ .number = &.{1}, .this_update = now, .next_update = year_after, .revoked = &.{ .{ .serial = &.{5}, .at = now, .reason = .superseded }, .{ .serial = &.{6}, .at = now } } }, .{ .key = key, .certificate = testdata.file("certificate/testdata/crl/ca.der") });
            allocator.free(list);
        }
    }.run, .{issuer_key});
}
