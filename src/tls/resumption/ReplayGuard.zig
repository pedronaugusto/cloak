//! What a server takes early data by: a record of the first messages it took some with, so that a copy
//! of one is refused (RFC 9846 sections 8.2 and 8.3).
//!
//! Early data comes in the first message a client sends, before the server has said anything, so
//! whoever saw it can send it again. The guard admits a first message once. It looks at the age of the
//! ticket first: the client says how long it has had it, the ticket says when it was issued, and the two
//! together say when the message was sent. Only one sent within `window` of now is admitted, so only
//! those have to be remembered, each by its PSK binder, a proof over the whole message that nobody can
//! make another of without the session's key.
//!
//! In every doubt the answer is no, and the handshake goes on without the early data: the table has no
//! room, the guard has not stood for a whole window yet, the clock stands before a moment the guard has
//! forgotten messages for, or the ticket was issued beside another guard. **One guard keeps out the
//! copies sent to it.** Servers that share their ticket keys and not a guard each refuse the early data
//! of the others' tickets, by the guard's mark in them; a guard made anew has a mark of its own too.
//!
//! All its memory is taken by `init`. It is one for as many handshakes at once as there are, from any
//! thread, and stays at one address while they use it.
const std = @import("std");
const bound = @import("../../limit.zig");
const aegis = @import("aegis");
const types = @import("../../types.zig");

pub const Options = struct {
    /// First messages remembered at once. Each is remembered for up to twice the window, so this many
    /// in that time is the most early data is taken from; the rest go on without it. An entry takes 24
    /// bytes. Rounded up to a multiple of 16, at most 2^24.
    max_entries: types.Limit(.max_entries) = .fromRaw(1 << 16),
    /// How far the time a client's message was sent, as its ticket's age tells it, may lie from the
    /// time it is judged at: the way it took, and what the two clocks gained on each other since the
    /// ticket was issued. From a millisecond to a minute.
    window: std.Io.Duration = .fromSeconds(10),
};

/// A moment of the calendar clock, as ticket ages count.
pub const Moment = types.RealMilliseconds;
/// A span as ticket ages count.
pub const Span = aegis.units.Duration(.millisecond, i64);

/// Bytes of a binder kept: enough that no two messages share them but by the work of finding a
/// collision, which costs whoever does it their own early data.
pub const proof_length = 16;
/// Bytes of a guard's mark.
pub const mark_length = 16;

/// The places one message may be remembered in; the most one call reads.
const ways = 16;

/// A first message, as `admit` judges it. Its binder was checked: before that nothing in it is known
/// to be the client's.
pub const Claim = struct {
    /// The mark in the ticket.
    mark: [mark_length]u8,
    /// When the ticket was issued, by the server's clock.
    issued: Moment,
    /// How long ago the client says it got the ticket: its obfuscated_ticket_age without the ticket's
    /// obfuscator. Whatever the client put there.
    age: Span,
    /// The start of the binder.
    proof: [proof_length]u8,
    now: Moment,
};

/// `admitted`, or why not. Every other answer means the same to the handshake.
pub const Verdict = enum {
    admitted,
    /// The ticket was issued beside another guard.
    other_guard,
    /// The ticket's age puts the message outside the window.
    out_of_window,
    /// The guard has not stood for a whole window yet, or the message could have been sent before it did.
    just_started,
    /// The clock stands before a moment for which the guard has forgotten messages already.
    clock_went_back,
    /// Every place for it is taken.
    full,
    /// It was admitted before.
    repeated,
};

const Slot = struct {
    proof: [proof_length]u8 = @splat(0),
    /// The last moment the message is in the window: remembered until then.
    closes: Moment = .fromRaw(std.math.minInt(i64)),
};

const Table = struct {
    slots: []Slot,
    /// The latest moment any message was judged at. What closed before it may be gone.
    latest: Moment,
};

const ReplayGuard = @This();

/// Private.
gpa: std.mem.Allocator,
/// Private: this guard's name, in the tickets issued beside it. Drawn, so that no two share it.
mark: [mark_length]u8,
/// Private: spreads messages over the table in a way no client can foresee.
spread: [16]u8,
/// Private.
window: Span,
/// Private: when the guard began to remember.
started: Moment,
/// Private.
table: aegis.Guarded(Table),

pub const InitError = std.mem.Allocator.Error || error{InvalidOptions};

/// A guard that remembers from `now` on, by the clock whose time the handshakes are given. `random` is
/// 32 fresh random bytes (`std.Io.randomSecure`); all zeros, missing ones' usual stand-in, are
/// `InvalidOptions`. It admits nothing for its first window: what was sent just before it stood may
/// have been taken by the guard before it.
pub fn init(gpa: std.mem.Allocator, options: Options, random: *const [32]u8, now: std.Io.Timestamp) InitError!ReplayGuard {
    @setRuntimeSafety(true);
    const window: Span = .fromIoDurationClamped(options.window, .down);
    if (!window.isPositive() or window.compare(.fromRaw(60 * 1000)) == .gt) return error.InvalidOptions;
    if (bound.none(options.max_entries) or bound.above(options.max_entries, 1 << 24)) return error.InvalidOptions;
    if (std.mem.allEqual(u8, random, 0)) return error.InvalidOptions;
    const slots = try gpa.alloc(Slot, std.mem.alignForward(usize, options.max_entries.raw(), ways)); // at most 2^24
    @memset(slots, .{});
    const at: Moment = .fromTimestampClamped(now, .down);
    return .{ .gpa = gpa, .mark = random[0..mark_length].*, .spread = random[mark_length..32].*, .window = window, .started = at, .table = .init(.{ .slots = slots, .latest = at }) };
}

/// Gives the memory back. No handshake may be using the guard.
pub fn deinit(self: *ReplayGuard) void {
    @setRuntimeSafety(true);
    self.gpa.free(self.table.teardown().slots);
    self.* = undefined;
}

/// Whether early data may be taken with this message, which is remembered if so. For the handshake,
/// which asks once it checked the binder. It allocates nothing and reads a fixed number of places.
///
/// Why a message is never admitted twice: when it was sent, `sent` below, is a sum of what the ticket and
/// the message say, both under the binder, so a copy's is the same. It is admitted only while `latest`
/// has not passed `closes`, and forgotten only once it has; and `latest` never goes back.
pub fn admit(self: *ReplayGuard, claim: *const Claim) Verdict {
    @setRuntimeSafety(true);
    if (!std.mem.eql(u8, &claim.mark, &self.mark)) return .other_guard;
    const sent = claim.issued.saturatingAdd(claim.age);
    const opens = sent.saturatingSub(self.window);
    const closes = sent.saturatingAdd(self.window);
    if (claim.now.compare(opens) == .lt or claim.now.compare(closes) == .gt) return .out_of_window;
    // Nothing in the first window (RFC 8446 section 8.2), whatever a message says of its age; and after it
    // only what no guard before this one can have admitted, by its age and its window.
    if (claim.now.saturatingSub(self.window).compare(self.started) == .lt) return .just_started;
    if (opens.compare(self.started) == .lt) return .just_started;
    const hash = std.crypto.auth.siphash.SipHash64(1, 3).toInt(&claim.proof, &self.spread);
    var guard = self.table.acquire();
    defer guard.deinit();
    const table = guard.value();
    if (claim.now.compare(table.latest) == .gt) table.latest = claim.now;
    if (closes.compare(table.latest) == .lt) return .clock_went_back;
    const first: usize = @intCast((hash % (table.slots.len / ways)) * ways); // below the table's length
    var free: ?*Slot = null;
    for (table.slots[first..][0..ways]) |*slot| {
        if (slot.closes.compare(table.latest) == .lt) {
            if (free == null) free = slot;
        } else if (std.mem.eql(u8, &slot.proof, &claim.proof)) return .repeated;
    }
    const slot = free orelse return .full;
    slot.* = .{ .proof = claim.proof, .closes = closes };
    return .admitted;
}

test {
    _ = @import("ReplayGuard_test.zig");
}
