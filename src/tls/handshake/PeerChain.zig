//! A peer's certificates kept past the handshake (`keep_peer_chain`): what it presented and the path
//! the verifier accepted, copied into one allocation of the connection's.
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

/// Private: the entries of both lists, then the bytes they point at.
storage: []align(@alignOf([]const u8)) u8,
/// Private: how many entries each list has.
presented: u32,
verified: u32,

/// A copy of both; the peer's limits and the receipt's bound them.
pub fn init(gpa: std.mem.Allocator, presented: []const []const u8, verified: []const []const u8) std.mem.Allocator.Error!PeerChain {
    @setRuntimeSafety(true);
    // At most `Messages.max_certificates` presented and a receipt's depth verified.
    if (presented.len > std.math.maxInt(u16) or verified.len > std.math.maxInt(u16)) return error.OutOfMemory;
    const table = (presented.len + verified.len) * @sizeOf([]const u8);
    var size = aegis.int.Checked(usize).init(table);
    for ([_][]const []const u8{ presented, verified }) |list| for (list) |der| {
        size = size.add(der.len) catch return error.OutOfMemory;
    };
    const storage = try gpa.alignedAlloc(u8, .of([]const u8), size.raw());
    // safe: the storage is aligned for the entries, and `table` is a whole number of them.
    const entries: [][]const u8 = @ptrCast(storage[0..table]);
    var at = table;
    for ([_][]const []const u8{ presented, verified }, [_]usize{ 0, presented.len }) |list, first| for (list, entries[first..][0..list.len]) |der, *entry| {
        entry.* = storage[at..][0..der.len];
        @memcpy(storage[at..][0..der.len], der);
        at += der.len;
    };
    // Both were held to a u16 above.
    return .{ .storage = storage, .presented = @intCast(presented.len), .verified = @intCast(verified.len) };
}

/// Both lists, valid until `deinit`.
pub fn view(chain: PeerChain) View {
    // safe: `init` laid the entries at the start of the storage, which is aligned for them.
    const entries: [*]const []const u8 = @ptrCast(chain.storage.ptr);
    return .{ .presented = entries[0..chain.presented], .verified = entries[chain.presented..][0..chain.verified] };
}

pub fn deinit(chain: *PeerChain, gpa: std.mem.Allocator) void {
    gpa.free(chain.storage);
    chain.* = undefined;
}

/// Releases the chain `kept` holds, when it holds one.
pub fn release(gpa: std.mem.Allocator, kept: *?PeerChain) void {
    if (kept.*) |*chain| chain.deinit(gpa);
    kept.* = null;
}

/// The peer's leaf signed: `candidate`, made when its path was verified, is what `kept` holds from
/// now on; with none (no path was checked) `presented` alone. A raw public key (RFC 7250) is no
/// certificate, and keeps none.
pub fn prove(gpa: std.mem.Allocator, kept: *?PeerChain, candidate: *?PeerChain, presented: []const []const u8, raw: bool) std.mem.Allocator.Error!void {
    if (raw) return;
    const proved = candidate.* orelse try init(gpa, presented, &.{});
    candidate.* = null;
    release(gpa, kept);
    kept.* = proved;
}

test "a peer's chain is one copy of both lists, in their order, and frees what it held" {
    const expect = @import("shakedown").expect;
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            var kept: ?PeerChain = null;
            defer release(gpa, &kept);
            var candidate: ?PeerChain = try init(gpa, &.{ "leaf", "extra", "middle" }, &.{ "leaf", "middle", "root" });
            defer release(gpa, &candidate);
            try prove(gpa, &kept, &candidate, &.{"unused"}, false);
            try std.testing.expect(candidate == null);
            for ([_][]const u8{ "leaf", "extra", "middle" }, kept.?.view().presented) |want, got| try expect.equalSlices(u8, want, got);
            for ([_][]const u8{ "leaf", "middle", "root" }, kept.?.view().verified) |want, got| try expect.equalSlices(u8, want, got);
            // Another proof without a path replaces it, and a raw key leaves it.
            try prove(gpa, &kept, &candidate, &.{"second"}, false);
            try prove(gpa, &kept, &candidate, &.{"key"}, true);
            try expect.equal(@as(usize, 0), kept.?.view().verified.len);
            try expect.equal(@as(usize, 1), kept.?.view().presented.len);
            try expect.equalSlices(u8, "second", kept.?.view().presented[0]);
        }
    }.run, .{});
}
