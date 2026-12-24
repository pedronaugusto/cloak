//! Offline evidence only. Invalid supplied evidence is never silently ignored.
const std = @import("std");
const aegis = @import("aegis");
const C = @import("../certificate.zig");
const T = @import("../types.zig");
const Der = @import("../wire/Der.zig");
const signatures = @import("signature.zig");
pub const Error = C.ParseError || signatures.Error || error{ Revoked, MissingRevocation, UnknownRevocation, InvalidRevocation, StaleRevocation, UnsupportedRevocation, VerificationLimit, NotApplicableRevocation };
pub const Result = struct {
    status: T.RevocationStatus,
    expires: ?i64 = null,
    /// The SignedCertificateTimestampList the first OCSP response for the leaf carries (RFC 6962
    /// section 3.3, a singleExtension), borrowed from the evidence: read with the response, so
    /// only when the response is (any mode but `.off`), and only from one that validated.
    scts: ?[]const u8 = null,
};
const EvidenceResult = struct { covered: usize, mask: u16 = 0, expires: i64, scts: ?[]const u8 = null };
/// An OCSP singleExtension carrying the SCTs of the certificate it answers for
/// (1.3.6.1.4.1.11129.2.4.5, RFC 6962 section 3.3).
const sct_list_oid = "\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x05";
pub fn check(path: []const C.Certificate, now: i64, policy: T.RevocationPolicy, evidence: T.Evidence) Error!Result {
    @setRuntimeSafety(true);
    if (policy.mode == .off) return .{ .status = .unchecked };
    if (path.len == 0 or path.len > 16 or evidence.crls.len > 64 or evidence.ocsp.len > 64 - evidence.crls.len) return error.VerificationLimit;
    var covered: [16]bool = @splat(false);
    var stapled = false;
    var expires: ?i64 = null;
    var scts: ?[]const u8 = null;
    var bytes: usize = 0;
    for (evidence.crls) |der| {
        bytes = (aegis.int.Checked(usize).init(bytes).add(der.len) catch return error.VerificationLimit).raw();
        if (bytes > 262144) return error.VerificationLimit;
        const result = crl(path, now, policy, der) catch |err| {
            if (err == error.NotApplicableRevocation) continue;
            return err;
        };
        for (covered[0..path.len], 0..) |*ok, index| if (result.mask & bit(index) != 0) {
            ok.* = true;
        };
        expires = if (expires) |e| @min(e, result.expires) else result.expires;
    }
    for (evidence.ocsp) |der| {
        bytes = (aegis.int.Checked(usize).init(bytes).add(der.len) catch return error.VerificationLimit).raw();
        if (bytes > 262144) return error.VerificationLimit;
        const result = ocsp(path, now, policy, evidence, der) catch |err| {
            if (err == error.NotApplicableRevocation) continue;
            return err;
        };
        covered[result.covered] = true;
        stapled = stapled or result.covered == 0;
        if (scts == null) scts = result.scts;
        expires = if (expires) |e| @min(e, result.expires) else result.expires;
    }
    if (path[0].extension("\x2b\x06\x01\x05\x05\x07\x01\x18")) |feature| {
        var r = try C.Extensions.sequence(feature.value);
        while (!r.empty()) {
            const f = try Der.number((try r.expect(2)).value);
            if ((f == 5 or f == 17) and !stapled) return error.MissingRevocation;
        }
    }
    const count = if (policy.coverage == .whole_path) path.len -| 1 else @min(path.len, 1);
    // Evidence for another certificate of the path is validated and bounds the receipt, and says
    // nothing of the ones the policy covers.
    const complete = count != 0 and std.mem.allEqual(bool, covered[0..count], true);
    if (policy.mode == .required and count != 0 and !complete) return error.MissingRevocation;
    return .{ .status = if (complete) .good else .not_present, .expires = expires, .scts = scts };
}
fn fresh(this: i64, next: ?i64, now: i64, policy: T.RevocationPolicy) Error!i64 {
    @setRuntimeSafety(true);
    const skew = try span(policy.clock_skew, 86400);
    const age = try span(policy.max_age, 365 * 86400);
    if (this > now +| skew) return error.StaleRevocation;
    const expires = next orelse (this +| age);
    if (expires < this or expires < now -| skew) return error.StaleRevocation;
    return expires;
}
fn crl(path: []const C.Certificate, now: i64, policy: T.RevocationPolicy, der: []const u8) Error!EvidenceResult {
    @setRuntimeSafety(true);
    try Der.validate(der, .{});
    var outer = (try Der.single(der, 0x30)).reader();
    const tbs = try outer.expect(0x30);
    const algorithm = try outer.expect(0x30);
    const sig = try Der.octetBits((try outer.expect(3)).value);
    try outer.finish();
    var r = tbs.reader();
    var version: usize = 0;
    if (r.peek() == 2) {
        version = try Der.number((try r.next()).value);
        if (version != 1) return error.InvalidRevocation;
    }
    if (!std.mem.eql(u8, (try r.expect(0x30)).encoded, algorithm.encoded)) return error.InvalidRevocation;
    const issuer = (try r.expect(0x30)).encoded;
    try C.Name.validate(issuer);
    const this = try C.Certificate.evidenceTime(try r.next());
    const next: ?i64 = if (r.peek() == 0x17 or r.peek() == 0x18) try C.Certificate.evidenceTime(try r.next()) else null;
    const expires = try fresh(this, next, now, policy);
    const entries = if (r.peek() == 0x30) (try r.next()).value else &.{};
    var aki: ?[]const u8 = null;
    var has_number = false;
    if (r.peek() == 0xa0) {
        if (version != 1) return error.InvalidRevocation;
        var exts = try C.Extensions.sequence((try r.next()).value);
        var ids: [64][]const u8 = undefined;
        var count: usize = 0;
        while (!exts.empty()) {
            const e = try extension(try exts.expect(0x30));
            try unique(&ids, &count, e.oid);
            if (std.mem.eql(u8, e.oid, "\x55\x1d\x23")) {
                var a = try C.Extensions.sequence(e.value);
                if (a.peek() == 0x80) aki = (try a.next()).value;
            } else if (std.mem.eql(u8, e.oid, "\x55\x1d\x14")) {
                if (e.critical) return error.InvalidRevocation;
                has_number = true;
                // Its order among the issuer's CRLs: a verifier takes up to 20 octets (RFC 5280
                // section 5.2.3).
                if ((try Der.integer((try Der.single(e.value, 2)).value)).len > 20) return error.InvalidRevocation;
            } else if (std.mem.eql(u8, e.oid, "\x55\x1d\x1b") or std.mem.eql(u8, e.oid, "\x55\x1d\x1c")) return error.UnsupportedRevocation else if (e.critical) return error.UnsupportedRevocation;
        }
    }
    try r.finish();
    if (version == 1 and !has_number) return error.InvalidRevocation;
    var applicable = false;
    for (path[0..path.len -| 1]) |*cert| if (C.Name.equal(cert.issuer, issuer)) {
        applicable = true;
    };
    if (!applicable) return error.NotApplicableRevocation;
    var mask: u16 = 0;
    for (path[0..path.len -| 1], 0..) |*cert, i| {
        if (!C.Name.equal(cert.issuer, issuer)) continue;
        const ca = &path[i + 1];
        if (!C.Name.equal(ca.subject, issuer)) continue;
        if (ca.x509(15)) |ku| if (try C.Extensions.keyUsage(ku.value) & (1 << 6) == 0) continue;
        if (aki) |id| {
            const ski = ca.x509(14) orelse continue;
            if (!std.mem.eql(u8, id, (try Der.single(ski.value, 4)).value)) continue;
        }
        // A candidate issuer whose signature does not verify the response is not its signer.
        if (!signatures.verifies(ca.public_key, try C.Algorithm.signature(algorithm.encoded), tbs.encoded, sig)) continue;
        mask |= bit(i);
    }
    if (mask == 0) return error.InvalidRevocation;
    try crlEntries(path, mask, entries, version);
    return .{ .covered = 0, .mask = mask, .expires = deadline(expires, policy) };
}
fn crlEntries(path: []const C.Certificate, mask: u16, entries: []const u8, version: usize) Error!void {
    @setRuntimeSafety(true);
    // A full direct CRL covers all serials issued by this issuer. Validate every
    // entry, even unrelated ones, so unknown critical entry semantics fail closed.
    var revoked = false;
    var entries_reader: Der.Reader = .{ .bytes = entries };
    // Public DER offsets keep duplicate detection bounded without a 64 KiB
    // slice table on the stack; binary search retains every serial.
    var serials: [4096]u32 = undefined;
    var serial_count: usize = 0;
    while (!entries_reader.empty()) {
        const offset = entries_reader.offset;
        var entry = (try entries_reader.expect(0x30)).reader();
        const serial = try Der.integer((try entry.expect(2)).value);
        try addSerial(entries, serial, &serials, &serial_count, offset);
        // An authoritative listed serial is revoked regardless of its entry date.
        // Unrelated entry dates still require canonical calendar encoding.
        _ = try C.Certificate.evidenceTime(try entry.next());
        if (!entry.empty()) {
            if (version != 1) return error.InvalidRevocation;
            var exts = (try entry.expect(0x30)).reader();
            var ids: [64][]const u8 = undefined;
            var count: usize = 0;
            while (!exts.empty()) {
                const e = try extension(try exts.expect(0x30));
                try unique(&ids, &count, e.oid);
                if (std.mem.eql(u8, e.oid, "\x55\x1d\x15")) {
                    const reason = try Der.number((try Der.single(e.value, 10)).value);
                    if (reason > 10 or reason == 7) return error.InvalidRevocation;
                    // removeFromCRL is meaningful only in delta CRLs, which this
                    // direct-full-CRL profile rejects rather than treating as good.
                    if (reason == 8) return error.UnsupportedRevocation;
                } else if (std.mem.eql(u8, e.oid, "\x55\x1d\x18")) {
                    _ = try C.Certificate.evidenceTime(try Der.single(e.value, 0x18));
                } else if (e.critical or std.mem.eql(u8, e.oid, "\x55\x1d\x1d")) return error.UnsupportedRevocation;
            }
        }
        try entry.finish();
        for (path[0..path.len -| 1], 0..) |*cert, index| {
            if (mask & bit(index) != 0 and std.mem.eql(u8, serial, cert.serial)) revoked = true;
        }
    }
    if (revoked) return error.Revoked;
}
fn addSerial(entries: []const u8, serial: []const u8, offsets: []u32, count: *usize, offset: usize) Error!void {
    @setRuntimeSafety(true);
    if (count.* == offsets.len or offset > std.math.maxInt(u32)) return error.VerificationLimit;
    var start: usize = 0;
    var end = count.*;
    while (start < end) {
        const middle = start + (end - start) / 2;
        var reader: Der.Reader = .{ .bytes = entries, .offset = offsets[middle] };
        var old_entry = (try reader.expect(0x30)).reader();
        const old = try Der.integer((try old_entry.expect(2)).value);
        switch (std.mem.order(u8, old, serial)) {
            .eq => return error.InvalidRevocation,
            .lt => start = middle + 1,
            .gt => end = middle,
        }
    }
    @memmove(offsets[start + 1 .. count.* + 1], offsets[start..count.*]);
    offsets[start] = @intCast(offset); // the public byte offset is bounded above by maxInt(u32).
    count.* += 1;
}
fn bit(index: usize) u16 {
    @setRuntimeSafety(true);
    return @as(u16, 1) << @intCast(index); // all path indices are bounded below 16.
}
/// A policy span in whole seconds, refused when negative or above `max` seconds.
fn span(d: std.Io.Duration, comptime max: i64) Error!i64 {
    @setRuntimeSafety(true);
    const ns = T.Nanoseconds.fromIoDuration(d, .exact);
    if (ns.compare(.fromRaw(0)) == .lt or ns.compare(T.Seconds.fromRaw(max).convert(.nanosecond, i96, .exact)) == .gt) return error.InvalidRevocation;
    return T.Seconds.fromIoDurationClamped(d, .down).raw();
}
/// The configured skew in whole seconds, clamped to 0..86400 where it only widens a bound.
fn skewSeconds(policy: T.RevocationPolicy) i64 {
    @setRuntimeSafety(true);
    return std.math.clamp(T.Seconds.fromIoDurationClamped(policy.clock_skew, .down).raw(), 0, 86400);
}
fn deadline(expires: i64, policy: T.RevocationPolicy) i64 {
    @setRuntimeSafety(true);
    // Acceptance and receipt expiry use the same explicitly configured skew.
    return expires +| skewSeconds(policy);
}
fn extension(e: Der.Element) Error!C.Certificate.Extension {
    @setRuntimeSafety(true);
    var r = e.reader();
    const id = (try r.expect(6)).value;
    var critical = false;
    if (r.peek() == 1) {
        critical = try Der.boolean((try r.next()).value);
        if (!critical) return error.InvalidDer;
    }
    const value = (try r.expect(4)).value;
    try r.finish();
    try Der.validate(value, .{});
    return .{ .oid = id, .critical = critical, .value = value };
}
fn unique(ids: *[64][]const u8, count: *usize, id: []const u8) Error!void {
    @setRuntimeSafety(true);
    if (count.* == ids.len) return error.VerificationLimit;
    for (ids[0..count.*]) |old| if (std.mem.eql(u8, old, id)) return error.InvalidRevocation;
    ids[count.*] = id;
    count.* += 1;
}
fn ocsp(path: []const C.Certificate, now: i64, policy: T.RevocationPolicy, evidence: T.Evidence, der: []const u8) Error!EvidenceResult {
    @setRuntimeSafety(true);
    try Der.validate(der, .{});
    var r = (try Der.single(der, 0x30)).reader();
    if (try Der.number((try r.expect(10)).value) != 0) return error.UnknownRevocation;
    var response = (try Der.single((try r.expect(0xa0)).value, 0x30)).reader();
    try r.finish();
    if (!std.mem.eql(u8, (try response.expect(6)).value, "\x2b\x06\x01\x05\x05\x07\x30\x01\x01")) return error.UnsupportedRevocation;
    const bytes = (try response.expect(4)).value;
    try response.finish();
    try Der.validate(bytes, .{});
    var basic = (try Der.single(bytes, 0x30)).reader();
    const tbs = try basic.expect(0x30);
    const algorithm = try basic.expect(0x30);
    const sig = try Der.octetBits((try basic.expect(3)).value);
    const certs = if (basic.peek() == 0xa0) (try Der.single((try basic.next()).value, 0x30)).value else &.{};
    try basic.finish();
    var data = tbs.reader();
    if (data.peek() == 0xa0) return error.InvalidDer; // v1 DEFAULT must be absent.
    const responder = try data.next();
    if (responder.tag != 0xa1 and responder.tag != 0xa2) return error.InvalidRevocation;
    const produced = try C.Certificate.evidenceTime(try data.expect(0x18));
    if (produced > now +| skewSeconds(policy)) return error.StaleRevocation;
    const responses = (try data.expect(0x30)).value;
    if (data.peek() == 0xa1) _ = try ocspExtensions((try data.next()).value);
    try data.finish();
    var selected = try responsesFor(path, responses, now, policy, produced);
    const issuer = &path[selected.covered + 1];
    var authority = try authorized(issuer, responder, issuer, now, policy, evidence, algorithm.encoded, tbs.encoded, sig);
    if (authority == null) {
        var supplied: Der.Reader = .{ .bytes = certs };
        var count: usize = 0;
        while (!supplied.empty()) {
            count += 1;
            if (count > 16) return error.VerificationLimit;
            const delegated = try C.parse((try supplied.expect(0x30)).encoded, .{});
            if (try authorized(&delegated, responder, issuer, now, policy, evidence, algorithm.encoded, tbs.encoded, sig)) |expiry| {
                authority = if (authority) |old| @min(old, expiry) else expiry;
            }
        }
        if (authority == null) return error.InvalidRevocation;
    }
    selected.expires = @min(selected.expires, authority.?);
    return selected;
}
fn responsesFor(path: []const C.Certificate, responses: []const u8, now: i64, policy: T.RevocationPolicy, produced: i64) Error!EvidenceResult {
    @setRuntimeSafety(true);
    var r: Der.Reader = .{ .bytes = responses };
    var selected: ?EvidenceResult = null;
    var ids: [64][]const u8 = undefined;
    var count: usize = 0;
    while (!r.empty()) {
        var single = (try r.expect(0x30)).reader();
        const cert_id = try single.expect(0x30);
        try unique(&ids, &count, cert_id.encoded);
        const status = try single.next();
        if (status.tag != 0x80 and status.tag != 0xa1 and status.tag != 0x82) return error.InvalidRevocation;
        if ((status.tag == 0x80 or status.tag == 0x82) and status.value.len != 0) return error.InvalidRevocation;
        const this = try C.Certificate.evidenceTime(try single.expect(0x18));
        const next: ?i64 = if (single.peek() == 0xa0) try C.Certificate.evidenceTime(try Der.single((try single.next()).value, 0x18)) else null;
        const scts = if (single.peek() == 0xa1) try ocspExtensions((try single.next()).value) else null;
        try single.finish();
        const expires = try fresh(this, next, now, policy);
        if (produced < this -| skewSeconds(policy) or produced > expires +| skewSeconds(policy)) return error.StaleRevocation;
        for (path[0..path.len -| 1], 0..) |*cert, index| {
            if (!try certId(cert_id, cert, &path[index + 1])) continue;
            if (status.tag == 0xa1) return error.Revoked;
            if (status.tag == 0x82) return error.UnknownRevocation;
            if (selected != null) return error.InvalidRevocation;
            selected = .{ .covered = index, .expires = deadline(expires, policy), .scts = if (index == 0) scts else null };
        }
    }
    // A leaf that is its own anchor has no issuer in the path to answer for it.
    if (path.len == 1) return error.NotApplicableRevocation;
    return selected orelse error.InvalidRevocation;
}
fn certId(e: Der.Element, cert: *const C.Certificate, issuer: *const C.Certificate) Error!bool {
    @setRuntimeSafety(true);
    var r = e.reader();
    var hash = (try r.expect(0x30)).reader();
    const id = (try hash.expect(6)).value;
    if (!hash.empty()) if ((try hash.expect(5)).value.len != 0) return error.InvalidDer;
    try hash.finish();
    const name = (try r.expect(4)).value;
    const key = (try r.expect(4)).value;
    const serial = try Der.integer((try r.expect(2)).value);
    try r.finish();
    if (!std.mem.eql(u8, serial, cert.serial)) return false;
    if (std.mem.eql(u8, id, "\x2b\x0e\x03\x02\x1a")) return hashes(std.crypto.hash.Sha1, cert.issuer, issuer.spki, name, key);
    if (std.mem.eql(u8, id, "\x60\x86\x48\x01\x65\x03\x04\x02\x01")) return hashes(std.crypto.hash.sha2.Sha256, cert.issuer, issuer.spki, name, key);
    return error.UnsupportedRevocation;
}
/// Whether `name` and `key` are the hashes of the issuer the checked certificate names, by the
/// bytes it names it with (RFC 6960 section 4.1.1), and of its issuer's key: the issuer's own
/// certificate may spell the name in another string type.
fn hashes(comptime H: type, issuer_name: []const u8, issuer_spki: []const u8, name: []const u8, key: []const u8) Error!bool {
    @setRuntimeSafety(true);
    var spki = (try Der.single(issuer_spki, 0x30)).reader();
    _ = try spki.expect(0x30);
    const bytes = try Der.octetBits((try spki.expect(3)).value);
    var n: [H.digest_length]u8 = undefined;
    var k: [H.digest_length]u8 = undefined;
    H.hash(issuer_name, &n, .{});
    H.hash(bytes, &k, .{});
    return std.mem.eql(u8, name, &n) and std.mem.eql(u8, key, &k);
}
fn authorized(cert: *const C.Certificate, responder: Der.Element, issuer: *const C.Certificate, now: i64, policy: T.RevocationPolicy, evidence: T.Evidence, algorithm: []const u8, message: []const u8, sig: []const u8) Error!?i64 {
    @setRuntimeSafety(true);
    var expiry: i64 = std.math.maxInt(i64);
    if (responder.tag == 0xa1) {
        if (!C.Name.equal(cert.subject, responder.value)) return null;
    } else {
        var spki = (try Der.single(cert.spki, 0x30)).reader();
        _ = try spki.expect(0x30);
        const key = try Der.octetBits((try spki.expect(3)).value);
        var digest: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(key, &digest, .{});
        if (!std.mem.eql(u8, (try Der.single(responder.value, 4)).value, &digest)) return null;
    }
    if (!std.mem.eql(u8, cert.der, issuer.der)) {
        if (!C.Name.equal(cert.issuer, issuer.subject) or cert.not_before > now or cert.not_after < now) return null;
        const eku = cert.x509(37) orelse return null;
        var r = try C.Extensions.sequence(eku.value);
        var signing = false;
        while (!r.empty()) if (std.mem.eql(u8, (try r.expect(6)).value, "\x2b\x06\x01\x05\x05\x07\x03\x09")) {
            signing = true;
        };
        if (!signing) return null;
        if (cert.x509(15)) |ku| if (try C.Extensions.keyUsage(ku.value) & 1 == 0) return null;
        signatures.verify(issuer.public_key, cert.signature_algorithm, cert.tbs, cert.signature) catch return null;
        expiry = cert.not_after;
        if (cert.extension("\x2b\x06\x01\x05\x05\x07\x30\x01\x05")) |no_check| {
            const value = try Der.single(no_check.value, 5);
            if (value.value.len != 0) return error.InvalidRevocation;
        } else {
            // A delegated responder is itself checked against supplied direct CRLs.
            // Its OCSP response cannot establish its own non-revocation.
            expiry = @min(expiry, try responderCrl(cert, issuer, now, policy, evidence.crls));
        }
    }
    signatures.verify(cert.public_key, try C.Algorithm.signature(algorithm), message, sig) catch return null;
    return expiry;
}
fn responderCrl(cert: *const C.Certificate, issuer: *const C.Certificate, now: i64, policy: T.RevocationPolicy, crls: []const []const u8) Error!i64 {
    @setRuntimeSafety(true);
    var expiry: ?i64 = null;
    for (crls) |der| {
        const result = crl(&.{ cert.*, issuer.* }, now, policy, der) catch |err| {
            if (err == error.NotApplicableRevocation) continue;
            return err;
        };
        expiry = if (expiry) |old| @min(old, result.expires) else result.expires;
    }
    return expiry orelse error.MissingRevocation;
}
/// Checks OCSP extensions (none critical, none twice) and returns the SCT list one carries.
fn ocspExtensions(encoded: []const u8) Error!?[]const u8 {
    @setRuntimeSafety(true);
    var r = try C.Extensions.sequence(encoded);
    var ids: [64][]const u8 = undefined;
    var count: usize = 0;
    var scts: ?[]const u8 = null;
    while (!r.empty()) {
        const e = try extension(try r.expect(0x30));
        try unique(&ids, &count, e.oid);
        if (e.critical) return error.UnsupportedRevocation;
        // The list, a TLS structure, inside an OCTET STRING, as in a certificate.
        if (std.mem.eql(u8, e.oid, sct_list_oid)) scts = (try Der.single(e.value, 4)).value;
    }
    return scts;
}
test {
    _ = @import("revocation_test.zig");
}
