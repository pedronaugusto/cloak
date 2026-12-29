const std = @import("std");
const aegis = @import("aegis");
const C = @import("../certificate.zig");
const Der = @import("../wire/Der.zig");
const Work = @import("Work.zig");
pub const Error = C.ParseError || Work.ChargeError || error{NameConstraintViolation};
pub fn check(path: []const C.Certificate, anchor_constraints: []const u8, work: *Work) Error!void {
    @setRuntimeSafety(true);
    if (anchor_constraints.len != 0) {
        try work.charge(anchor_constraints.len);
        try C.Extensions.nameConstraints(anchor_constraints);
        for (path[0 .. path.len - 1], 0..) |*sub, i| if (i == 0 or !sub.selfIssued()) try imposed(sub, anchor_constraints, work);
    }
    for (path, 0..) |*issuer, index| {
        if (issuer.x509(30)) |e| {
            if (index == 0) return error.NameConstraintViolation;
            for (path[0..index], 0..) |*sub, i| if (i == 0 or !sub.selfIssued()) try imposed(sub, e.value, work);
        }
    }
}
fn imposed(cert: *const C.Certificate, encoded: []const u8, work: *Work) Error!void {
    @setRuntimeSafety(true);
    try work.charge(encoded.len);
    var r = try C.Extensions.sequence(encoded);
    const permitted = if (r.peek() == 0xa0) (try r.next()).value else &.{};
    const excluded = if (r.peek() == 0xa1) (try r.next()).value else &.{};
    try r.finish();
    // RFC 5280 section 4.2.1.10: a directoryName subtree applies to the subject of a certificate
    // whose subject is not empty; an empty one names nothing.
    if ((try Der.single(cert.subject, 0x30)).value.len != 0) try checkName(.{ .tag = 0xa4, .encoded = &.{}, .value = cert.subject }, permitted, excluded, work);
    if (cert.x509(17)) |san| {
        var names = try C.Extensions.sequence(san.value);
        while (!names.empty()) try checkName(try names.next(), permitted, excluded, work);
    } else {
        // Legacy emailAddress attributes are constrained too; never used for identity. A mail
        // constraint holds them to the address a subjectAltName would (`email`).
        var dn = (try Der.single(cert.subject, 0x30)).reader();
        while (!dn.empty()) {
            var set = (try dn.expect(0x31)).reader();
            while (!set.empty()) {
                var attr = (try set.expect(0x30)).reader();
                const id = (try attr.expect(6)).value;
                const value = try attr.next();
                if (std.mem.eql(u8, id, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01")) try checkName(.{ .tag = 0x81, .encoded = &.{}, .value = asciiBytes(value) }, permitted, excluded, work);
            }
        }
    }
}
/// The bytes of a string whose ASCII characters are its bytes: UTF8String, TeletexString, IA5String
/// and VisibleString. Any other value is no address, and is given as an empty one.
fn asciiBytes(value: Der.Element) []const u8 {
    return switch (value.tag) {
        12, 20, 22, 26 => value.value,
        else => "",
    };
}
fn checkName(name: Der.Element, permitted: []const u8, excluded: []const u8, work: *Work) Error!void {
    @setRuntimeSafety(true);
    try work.charge(1);
    const form = try subtreeForm(name);
    var r: Der.Reader = .{ .bytes = excluded };
    while (!r.empty()) {
        var s = (try r.expect(0x30)).reader();
        const base = try s.next();
        try work.charge(1);
        try work.charge(base.encoded.len);
        if (base.tag == form and try matches(name, base.value, true, work)) return error.NameConstraintViolation;
    }
    r = .{ .bytes = permitted };
    var constrained = false;
    var allowed = false;
    while (!r.empty()) {
        var s = (try r.expect(0x30)).reader();
        const base = try s.next();
        try work.charge(1);
        try work.charge(base.encoded.len);
        if (base.tag == form) {
            constrained = true;
            allowed = allowed or try matches(name, base.value, false, work);
        }
    }
    if (constrained and !allowed) return error.NameConstraintViolation;
}
/// The form of the subtrees a name answers to: its own, and for a SmtpUTF8Mailbox the rfc822Name's
/// (RFC 9598 section 6). No other otherName answers to a form cloak takes in a constraint.
fn subtreeForm(name: Der.Element) Error!u8 {
    @setRuntimeSafety(true);
    if (name.tag != 0xa0) return name.tag;
    var other = name.reader();
    return if (std.mem.eql(u8, (try other.expect(6)).value, smtp_utf8_mailbox)) 0x81 else name.tag;
}
/// id-on-SmtpUTF8Mailbox, 1.3.6.1.5.5.7.8.9 (RFC 9598 section 3).
const smtp_utf8_mailbox = "\x2b\x06\x01\x05\x05\x07\x08\x09";
fn matches(name: Der.Element, base: []const u8, excluded: bool, work: *Work) Error!bool {
    @setRuntimeSafety(true);
    try work.charge(name.value.len);
    try work.charge(base.len);
    // A validated DN has at most 128 attributes. Each RDN set may rescan
    // those attributes; reserve its conservative byte-work bound before matching.
    if (name.tag == 0xa4) {
        const bytes = (aegis.int.Checked(usize).init(name.value.len).add(base.len) catch return error.VerificationLimit).raw();
        try work.charge((aegis.int.Checked(usize).init(bytes).mul(128) catch return error.VerificationLimit).raw());
    }
    return switch (name.tag) {
        0x82 => dns(name.value, base, excluded),
        0x87 => ip(name.value, base),
        0xa4 => C.Name.within(name.value, base),
        0x81 => email(name.value, base),
        0xa0 => utf8Mailbox(name, base),
        0x86 => if (base.len != 0 and base[0] == '.') dns(try uriHost(name.value), base, excluded) else sameHost(try uriHost(name.value), base),
        else => error.UnsupportedName,
    };
}
/// Whether two hosts are one: a final dot, which every checked name may carry, is no part of it.
fn sameHost(a: []const u8, b: []const u8) bool {
    @setRuntimeSafety(true);
    return std.ascii.eqlIgnoreCase(undotted(a), undotted(b));
}
fn undotted(host: []const u8) []const u8 {
    @setRuntimeSafety(true);
    return if (std.mem.endsWith(u8, host, ".")) host[0 .. host.len - 1] else host;
}
fn dns(input: []const u8, constraint: []const u8, excluded: bool) bool {
    @setRuntimeSafety(true);
    if (constraint.len == 0) return true; // No labels: every DNS name is under it.
    const name = C.Name.canonicalDns(input, true) catch return false;
    const leading = constraint[0] == '.';
    const base = C.Name.canonicalDns(if (leading) constraint[1..] else constraint, false) catch return false;
    if (!leading and std.ascii.eqlIgnoreCase(name, base)) return true;
    if (name.len > base.len and name[name.len - base.len - 1] == '.' and std.ascii.eqlIgnoreCase(name[name.len - base.len ..], base)) return true;
    // An excluded individual host also intersects a whole-label wildcard SAN.
    if (excluded and !leading and std.mem.startsWith(u8, name, "*.")) {
        const dot = std.mem.findScalar(u8, base, '.') orelse return false;
        return std.ascii.eqlIgnoreCase(base[dot + 1 ..], name[2..]);
    }
    return false;
}
fn ip(name: []const u8, base: []const u8) bool {
    @setRuntimeSafety(true);
    if (base.len != name.len * 2) return false;
    for (name, base[0..name.len], base[name.len..]) |n, b, mask| if (n & mask != b & mask) return false;
    return true;
}
/// Whether an address is under a mail constraint. One that a subjectAltName could not hold, its host
/// no DNS name or its bytes no printable ASCII, answers to no constraint and is refused.
fn email(name: []const u8, base: []const u8) Error!bool {
    @setRuntimeSafety(true);
    C.Extensions.general(.{ .tag = 0x81, .encoded = &.{}, .value = name }, false) catch return error.NameConstraintViolation;
    return mailbox(name, base);
}
/// Whether a SmtpUTF8Mailbox is under a mail constraint, its host held to it as an rfc822Name's is
/// (RFC 9598 section 6). A value that is no UTF8String of one mailbox at a DNS name answers to no
/// constraint and is refused.
fn utf8Mailbox(name: Der.Element, base: []const u8) Error!bool {
    @setRuntimeSafety(true);
    var other = name.reader();
    _ = try other.expect(6);
    const text = (Der.single((try other.expect(0xa0)).value, 12) catch return error.NameConstraintViolation).value;
    if (!std.unicode.utf8ValidateSlice(text)) return error.NameConstraintViolation;
    const at = std.mem.findScalar(u8, text, '@') orelse return error.NameConstraintViolation;
    if (at == 0 or std.mem.findScalarLast(u8, text, '@').? != at) return error.NameConstraintViolation; // safe: `at` is one
    _ = C.Name.canonicalDns(text[at + 1 ..], false) catch return error.NameConstraintViolation;
    return mailbox(text, base);
}
/// Whether `local@host` is the address `base` names, at the host it names, or under its `.domain`.
fn mailbox(name: []const u8, base: []const u8) Error!bool {
    @setRuntimeSafety(true);
    const at = std.mem.findScalar(u8, name, '@') orelse return error.NameConstraintViolation;
    if (std.mem.findScalar(u8, base, '@')) |b| return std.mem.eql(u8, name[0..at], base[0..b]) and sameHost(name[at + 1 ..], base[b + 1 ..]);
    if (base.len != 0 and base[0] == '.') return dns(name[at + 1 ..], base, false);
    return sameHost(name[at + 1 ..], base);
}
/// The host of a URI's authority; one without an authority, or whose host is no DNS name, answers
/// to no constraint and is refused (RFC 5280 section 4.2.1.10).
fn uriHost(uri: []const u8) Error![]const u8 {
    @setRuntimeSafety(true);
    // The scheme ends at the first colon, and an authority follows it at once (RFC 3986 section 3).
    const colon_at = std.mem.findScalar(u8, uri, ':') orelse return error.NameConstraintViolation;
    const rest = uri[colon_at + 1 ..];
    if (!std.mem.startsWith(u8, rest, "//")) return error.NameConstraintViolation;
    const authority = rest[2..];
    const end = std.mem.findAny(u8, authority, "/?#") orelse authority.len;
    var host = authority[0..end];
    if (std.mem.findScalarLast(u8, host, '@')) |at| host = host[at + 1 ..];
    if (std.mem.findScalar(u8, host, ':')) |colon| host = host[0..colon];
    _ = C.Name.canonicalDns(host, false) catch return error.NameConstraintViolation;
    return host;
}
test {
    _ = @import("constraints_test.zig");
}
