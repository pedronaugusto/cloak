const std = @import("std");
const expect = @import("shakedown").expect;
const N = @import("Name.zig");
test "F17 catalogue_nul_san_and_no_cn_fallback (SAN DNS identity uses complete labels and normalized A-labels; NUL and malformed labels are refused)" {
    try std.testing.expect(N.dnsMatch("a.example.com.", "*.EXAMPLE.com"));
    for ([_][]const u8{ "example.com", "a.b.example.com", "example.com.attacker", "xn--bcher-kva.a.example.com" }) |name| try std.testing.expect(!N.dnsMatch(name, "*.example.com"));
    for ([_][]const u8{ "", "a..b", "-a.com", "a-.com", "xn--.com", "xn--abc-.com", "a\x00.com", "*.example.com" }) |name| try expect.failure(error.InvalidName, N.canonicalDns(name, false));
    _ = try N.canonicalDns("xn--bcher-kva.example", false);
}

test "a wildcard's label stands for an A-label as for any other, and is never part of one" {
    try std.testing.expect(N.dnsMatch("xn--bcher-kva.example.com", "*.example.com"));
    try std.testing.expect(N.dnsMatch("XN--BCHER-KVA.example.com.", "*.example.com"));
    for ([_][]const u8{ "xn--*-kva.example.com", "xn--*.example.com", "*bcher-kva.example.com" }) |san| try std.testing.expect(!N.dnsMatch("xn--bcher-kva.example.com", san));
}

test "a host name keeps hyphens in a label's third and fourth places" {
    for ([_][]const u8{ "r1---sn-ab5l6nrk.example.com", "v2--mysite.example.com", "ab--c.example.com" }) |name| {
        try expect.equalSlices(u8, name, try N.canonicalDns(name, false));
        try std.testing.expect(N.dnsMatch(name, name));
        try std.testing.expect(N.dnsMatch(name, "*.example.com"));
    }
    // The label length and edge rules hold for them as for any other.
    for ([_][]const u8{ "ab--.example.com", "--ab.example.com", "ab--cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.example.com" }) |name| try expect.failure(error.InvalidName, N.canonicalDns(name, false));
}

test "an A-label may hold a zero-width non-joiner or joiner, as Persian and Indic names do" {
    // UTS 46's own example of each: a Persian name's U+200C, a Sinhala one's U+200D.
    for ([_][]const u8{ "xn--mgba3gch31f060k.com", "xn--10cl1a0b660p.com" }) |name| {
        try expect.equalSlices(u8, name, try N.canonicalDns(name, false));
        try std.testing.expect(N.dnsMatch(name, name));
    }
}
