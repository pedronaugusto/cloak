//! A peer's certificates kept past the handshake: its leaf (`keep_peer_leaf`), and what it presented
//! with the path the verifier accepted (`keep_peer_chain`). The connection's own copy, held by one
//! pointer: a connection that keeps nothing pays that pointer.
const std = @import("std");
const aegis = @import("aegis");

const PeerChain = @This();

/// The certificates a peer proved itself with, DER, lent by the connection.
pub const View = struct {
    /// What the peer presented, in its order: its leaf, then what it sent with it.
    presented: []const []const u8,
    /// The path trust rests on, from the leaf to the anchor, as the verifier's receipt gives it. It
    /// may leave out what was presented and hold what was not. Empty where no path was checked: no
    /// verification, or a leaf trusted by its key's pin.
    verified: []const []const u8,
};

/// What a connection is asked to keep of its peer.
pub const Keep = struct {
    leaf: bool,
    chain: bool,

    pub fn any(keep: Keep) bool {
        return keep.leaf or keep.chain;
    }
};

/// Private: what was presented, then the verified path, each entry a part of `bytes`.
entries: [][]const u8,
/// Private.
bytes: []u8,
/// Private: how many of the entries were presented.
presented: usize,
/// Private.
keep: Keep,

/// A copy of what `keep` asks for: of the leaf alone, the first presented, or of both lists. The
/// peer's limits and the receipt's bound them.
pub fn init(gpa: std.mem.Allocator, keep: Keep, presented: []const []const u8, verified: []const []const u8) std.mem.Allocator.Error!*PeerChain {
    @setRuntimeSafety(true);
    aegis.assert.invariant(presented.len != 0, "a peer that proved a certificate presented it");
    const lists: [2][]const []const u8 = if (keep.chain) .{ presented, verified } else .{ presented[0..1], &.{} };
    var size = aegis.int.Checked(usize).init(0);
    for (lists) |list| for (list) |der| {
        size = size.add(der.len) catch return error.OutOfMemory;
    };
    const chain = try gpa.create(PeerChain);
    errdefer gpa.destroy(chain);
    const entries = try gpa.alloc([]const u8, lists[0].len + lists[1].len);
    errdefer gpa.free(entries);
    chain.* = .{ .entries = entries, .bytes = try gpa.alloc(u8, size.raw()), .presented = lists[0].len, .keep = keep };
    var left = chain.bytes;
    for (lists, [_]usize{ 0, lists[0].len }) |list, first| for (list, entries[first..][0..list.len]) |der, *entry| {
        @memcpy(left[0..der.len], der);
        entry.* = left[0..der.len];
        left = left[der.len..];
    };
    return chain;
}

/// The peer's leaf, where it was asked for; valid until `deinit`.
pub fn leaf(chain: *const PeerChain) ?[]const u8 {
    return if (chain.keep.leaf) chain.entries[0] else null;
}

/// Both lists, where they were asked for; valid until `deinit`.
pub fn view(chain: *const PeerChain) ?View {
    if (!chain.keep.chain) return null;
    return .{ .presented = chain.entries[0..chain.presented], .verified = chain.entries[chain.presented..] };
}

pub fn deinit(chain: *PeerChain, gpa: std.mem.Allocator) void {
    gpa.free(chain.bytes);
    gpa.free(chain.entries);
    gpa.destroy(chain);
}

/// Releases the chain `kept` holds, when it holds one.
pub fn release(gpa: std.mem.Allocator, kept: *?*PeerChain) void {
    if (kept.*) |chain| chain.deinit(gpa);
    kept.* = null;
}

/// The peer's leaf signed: `candidate`, made when its path was verified, is what `kept` holds from
/// now on; with none (no path was checked, or the leaf alone is asked for) what `keep` asks of
/// `presented`. A raw public key (RFC 7250) is no certificate, and keeps none.
pub fn prove(gpa: std.mem.Allocator, keep: Keep, kept: *?*PeerChain, candidate: *?*PeerChain, presented: []const []const u8, raw: bool) std.mem.Allocator.Error!void {
    if (raw or !keep.any()) return;
    const proved = candidate.* orelse try init(gpa, keep, presented, &.{});
    candidate.* = null;
    release(gpa, kept);
    kept.* = proved;
}

test "a peer's chain is one copy of both lists, in their order, and frees what it held" {
    const expect = @import("shakedown").expect;
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            var kept: ?*PeerChain = null;
            defer release(gpa, &kept);
            const both: Keep = .{ .leaf = true, .chain = true };
            var candidate: ?*PeerChain = try init(gpa, both, &.{ "leaf", "extra", "middle" }, &.{ "leaf", "middle", "root" });
            defer release(gpa, &candidate);
            try prove(gpa, both, &kept, &candidate, &.{"unused"}, false);
            try std.testing.expect(candidate == null);
            for ([_][]const u8{ "leaf", "extra", "middle" }, kept.?.view().?.presented) |want, got| try expect.equalSlices(u8, want, got);
            for ([_][]const u8{ "leaf", "middle", "root" }, kept.?.view().?.verified) |want, got| try expect.equalSlices(u8, want, got);
            // Another proof without a path replaces it, and a raw key leaves it.
            try prove(gpa, both, &kept, &candidate, &.{"second"}, false);
            try prove(gpa, both, &kept, &candidate, &.{"key"}, true);
            try expect.equal(@as(usize, 0), kept.?.view().?.verified.len);
            try expect.equal(@as(usize, 1), kept.?.view().?.presented.len);
            try expect.equalSlices(u8, "second", kept.?.view().?.presented[0]);
            try expect.equalSlices(u8, "second", kept.?.leaf().?);
            // One alone is one alone.
            try prove(gpa, .{ .leaf = true, .chain = false }, &kept, &candidate, &.{ "third", "extra" }, false);
            try expect.equalSlices(u8, "third", kept.?.leaf().?);
            try std.testing.expect(kept.?.view() == null);
            try prove(gpa, .{ .leaf = false, .chain = true }, &kept, &candidate, &.{ "fourth", "extra" }, false);
            try std.testing.expect(kept.?.leaf() == null);
            try expect.equal(@as(usize, 2), kept.?.view().?.presented.len);
        }
    }.run, .{});
}
