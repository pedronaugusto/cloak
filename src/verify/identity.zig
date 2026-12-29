const std = @import("std");
const aegis = @import("aegis");
const C = @import("../certificate.zig");
const T = @import("../types.zig");
pub const Error = C.ParseError || error{ IdentityRequired, IdentityMismatch, PinMismatch, InvalidPurpose };
pub fn validate(reference: T.Identity, desired: T.Purpose) Error!void {
    @setRuntimeSafety(true);
    switch (reference) {
        .none => if (desired == .server) return error.IdentityRequired,
        .dns => |s| {
            _ = try C.Name.canonicalDns(s, false);
        },
        else => {},
    }
}
pub fn check(cert: *const C.Certificate, reference: T.Identity) Error!void {
    @setRuntimeSafety(true);
    if (reference == .none) return;
    const san = cert.x509(17) orelse return error.IdentityMismatch;
    var names = try C.Extensions.sequence(san.value);
    var matched = false;
    while (!names.empty()) {
        const name = try names.next();
        matched = matched or switch (reference) {
            .none => true,
            .dns => |s| name.tag == 0x82 and C.Name.dnsMatch(s, name.value),
            .ipv4 => |ip| name.tag == 0x87 and std.mem.eql(u8, &ip, name.value),
            .ipv6 => |ip| name.tag == 0x87 and std.mem.eql(u8, &ip, name.value),
        };
    }
    if (!matched) return error.IdentityMismatch;
}
pub fn pins(cert: *const C.Certificate, set: []const [32]u8) Error!void {
    @setRuntimeSafety(true);
    if (set.len == 0) return;
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cert.spki, &hash, .{});
    // Every pin is compared; only whether one matched is released.
    var matches = aegis.secret.equal(32, &hash, &set[0]);
    for (set[1..]) |*pin| matches = matches.@"or"(aegis.secret.equal(32, &hash, pin));
    if (!matches.declassify("a pin mismatch is refused")) return error.PinMismatch;
}
/// Whether a certificate of `key` may state `usage` (`Extensions.keyUsage`'s bits). A
/// signature-only key (Ed25519, RFC 8410 section 5; ML-DSA, RFC 9881 section 5) asserts no
/// encipherment or agreement: keyEncipherment, dataEncipherment, keyAgreement, encipherOnly,
/// decipherOnly. An X25519 key only agrees: keyAgreement, alone or with one of encipherOnly and
/// decipherOnly (RFC 8410 section 5).
pub fn usageFits(key: C.PublicKey, usage: u16) bool {
    return switch (key) {
        .ed25519, .mldsa => usage & 0x19c == 0,
        .x25519 => usage == 0x10 or usage == 0x90 or usage == 0x110,
        else => true,
    };
}
const time_stamping_oid = "\x2b\x06\x01\x05\x05\x07\x03\x08";
pub fn purpose(cert: *const C.Certificate, desired: T.Purpose, ca: bool) Error!void {
    @setRuntimeSafety(true);
    if (cert.x509(15)) |ku| {
        const usage = try C.Extensions.keyUsage(ku.value);
        if (!usageFits(cert.public_key, usage)) return error.InvalidPurpose;
        if (!ca and usage & (1 << 5) != 0) {
            const bc = cert.x509(19) orelse return error.InvalidPurpose;
            if (!(try C.Extensions.basic(bc.value)).ca) return error.InvalidPurpose;
        }
        const needed: u16 = if (ca) 1 << 5 else switch (desired) {
            .server, .client, .code_signing, .time_stamping => 1,
            // digitalSignature or nonRepudiation, either (RFC 8550 4.4.2).
            .email_protection => 3,
        };
        if (usage & needed == 0) return error.InvalidPurpose;
    }
    if (cert.x509(37)) |eku| {
        var r = try C.Extensions.sequence(eku.value);
        if (!ca and desired == .time_stamping) {
            // RFC 3161 2.3: a timestamp's key is for timestamps alone, and its certificate says so
            // critically. One that also signs code could date its own signatures.
            const only = (try r.expect(6)).value;
            if (!eku.critical or !r.empty() or !std.mem.eql(u8, only, time_stamping_oid)) return error.InvalidPurpose;
            return;
        }
        var allowed = false;
        const wanted: []const u8 = switch (desired) {
            .server => "\x2b\x06\x01\x05\x05\x07\x03\x01",
            .client => "\x2b\x06\x01\x05\x05\x07\x03\x02",
            .code_signing => "\x2b\x06\x01\x05\x05\x07\x03\x03",
            .time_stamping => time_stamping_oid,
            .email_protection => "\x2b\x06\x01\x05\x05\x07\x03\x04",
        };
        while (!r.empty()) {
            const id = (try r.expect(6)).value;
            allowed = allowed or std.mem.eql(u8, id, wanted) or std.mem.eql(u8, id, "\x55\x1d\x25\x00");
        }
        if (!allowed) return error.InvalidPurpose;
    } else if (!ca and (desired == .code_signing or desired == .time_stamping)) {
        // Unlike a web certificate, no such key is one by having no list.
        return error.InvalidPurpose;
    }
}
