//! What a ClientHello offers, for a server that chooses its credentials or its settings by it
//! (`Options.choose`): views into the hello this end holds until the choice is made.
const std = @import("std");
const ClientHello = @import("ClientHello.zig");
const Group = @import("../crypto/Group.zig").Group;
const Hello = @import("Hello.zig");
const Suite = @import("../crypto/Suite.zig").Suite;

const Offer = @This();

/// The host name the client asks for, as it sent it (letters of either case), the inner one where
/// Encrypted Client Hello was opened; empty when it sent none. Where one was offered and not opened
/// it is the public name of the client's config, whose certificate a client needs to take the
/// server's own configs (RFC 9849 section 6.1.6). A name is a claim of the peer's.
server_name: []const u8,
/// The application protocols, in the client's order.
protocols: Protocols,
/// The signature schemes the client takes, in its order; what signs the server's
/// CertificateVerify is one of them.
schemes: List(Hello.SignatureScheme),
suites: List(Suite),
groups: List(Group),
/// The versions the client speaks (in a datagram, DTLS's of the same number), of the two cloak does.
tls13: bool,
tls12: bool,

/// Of a hello that was parsed, borrowed from it.
pub fn init(hello: *const ClientHello) Offer {
    return .{
        .server_name = hello.server_name,
        .protocols = .{ .rest = hello.alpn },
        .schemes = .{ .rest = hello.schemes },
        .suites = .{ .rest = hello.suites },
        .groups = .{ .rest = hello.groups },
        .tls13 = hello.offers13(),
        .tls12 = hello.offers12(),
    };
}

/// Whether the client asks for a name of `pattern`: the name itself but for letter case, or `*.` plus
/// a domain for one label, as a `Credential`'s names are matched.
pub fn asksFor(offer: *const Offer, pattern: []const u8) bool {
    return nameMatches(pattern, offer.server_name);
}

/// Exact, ASCII case-insensitive, or `*.` plus a domain standing for exactly one leftmost label.
pub fn nameMatches(pattern: []const u8, name: []const u8) bool {
    @setRuntimeSafety(true);
    if (name.len == 0) return false;
    if (std.mem.startsWith(u8, pattern, "*.")) {
        const dot = std.mem.findScalar(u8, name, '.') orelse return false;
        return dot != 0 and std.ascii.eqlIgnoreCase(pattern[1..], name[dot..]);
    }
    return std.ascii.eqlIgnoreCase(pattern, name);
}

/// Two-byte code points in the client's order. A client may send ones cloak has no name for,
/// GREASE's among them.
pub fn List(comptime T: type) type {
    return struct {
        /// Private: the code points not yet read, in network order.
        rest: []const u8,

        const Self = @This();

        pub fn next(list: *Self) ?T {
            @setRuntimeSafety(true);
            if (list.rest.len < 2) return null;
            defer list.rest = list.rest[2..];
            return @fromBackingInt(std.mem.readInt(u16, list.rest[0..2], .big));
        }

        /// Whether `wanted` is among those not yet read: all of them, in an offer as it is given.
        pub fn contains(list: Self, wanted: T) bool {
            var each = list;
            while (each.next()) |found| if (found == wanted) return true;
            return false;
        }
    };
}

/// Protocol names (RFC 7301) in the client's order.
pub const Protocols = struct {
    /// Private: the names not yet read, each behind its length byte.
    rest: []const u8,

    pub fn next(protocols: *Protocols) ?[]const u8 {
        @setRuntimeSafety(true);
        if (protocols.rest.len == 0) return null;
        // The hello's parser read every name of the list: each length is within it.
        const end = 1 + @as(usize, protocols.rest[0]);
        if (end > protocols.rest.len) return null;
        defer protocols.rest = protocols.rest[end..];
        return protocols.rest[1..end];
    }

    /// Whether `wanted` is among those not yet read: all of them, in an offer as it is given.
    pub fn contains(protocols: Protocols, wanted: []const u8) bool {
        var each = protocols;
        while (each.next()) |found| if (std.mem.eql(u8, found, wanted)) return true;
        return false;
    }
};

test {
    _ = @import("Offer_test.zig");
}
