//! Early data (0-RTT) through both ends of a handshake: when it is offered, taken and refused, that both
//! ends say the same, and that a first message is taken once.
//!
//! What the RFCs ask of an endpoint, and where it is held. "The driver" is the QUIC implementation that
//! drives a `Handshake` and owns packets, streams and frames.
//!
//! RFC 9001 section 9.2:
//! - Implement and use the replay protections of TLS: "a first message is taken once at a guard" and the
//!   tests after it, and `ReplayGuard_test.zig`. A server has no way to take early data but by a guard.
//! - Tokens carry no application semantics, and a client treats them as opaque: a ticket is sealed under
//!   the server's keys, a client keeps it as bytes, and what it remembers is configuration by the
//!   contract of `EarlyData.remembered`.
//! - An application protocol describes its use of 0-RTT and what guards it; extensions say how a replay
//!   affects them: the driver's caller's. Neither end meets early data without its option.
//!
//! RFC 9001 sections 4.6 and 5.6, as far as the handshake goes:
//! - Only 0xffffffff in a ticket, and any other value ends the connection: "the tickets of a server that
//!   takes early data say so", and `Handshake_test.zig`.
//! - None after a HelloRetryRequest: "a retry request refuses".
//! - Not for application data unless the application asks: `Options.early_data`, "early data is offered
//!   only".
//! - A server writes nothing under the early keys, and none are written under after the later ones: a
//!   server is given the secret to read alone; when to stop is the driver's.
//!
//! RFC 9846 section 8:
//! - A client sends only what is safe to replay: the caller's, said at `Options.early_data`.
//! - Any instance takes the same first message at most once: "a first message is taken once at a guard",
//!   "over many threads", and "at most by one of two guards" for instances that share ticket keys.
//! - The second class of replay, a client's own retries, is the application's: a refused verdict is told
//!   and nothing is sent again here.
//! - Section 8.2, the storage key comes only from what was validated: the first identity's binder, after
//!   it was checked, "a changed binder is refused before the guard is asked".
//! - Section 8.2, a data store with false positives does not abort: the guard's never does either,
//!   "refused early data leaves the handshake as it was".
//! - Section 8.2, none while the window overlaps the start: "a server that started again".
//! - Section 8.3 and 4.3.10, the ticket's age within a tolerance: "a ticket's age".
//! - Section 4.3.10, the first identity, the same version, suite and protocol: "another suite", "another
//!   protocol", "only with the first ticket offered"; the version is TLS 1.3 alone in QUIC, and a client
//!   offers one ticket and no other key beside it.
const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const Handshake = @import("Handshake.zig");
const Keys = @import("Keys.zig");
const Version = @import("version.zig").Version;
const suites = @import("../crypto/Suite.zig");
const Hello = @import("../handshake/Hello.zig");
const Schedule = @import("../handshake/Schedule.zig").Schedule(.aes_128_gcm_sha256);
const Alert = @import("../wire/Alert.zig").Alert;
const ReplayGuard = @import("../resumption/ReplayGuard.zig");
const SessionCache = @import("../resumption/SessionCache.zig");
const TicketKeys = @import("../resumption/TicketKeys.zig");
const loop_module = @import("../../testing/QuicLoop.zig");
const EchKeys = @import("../../testing/EchKeys.zig");
const QuicLoop = loop_module.QuicLoop;
const Loop = QuicLoop(.aes_128_gcm_sha256);
const pki = loop_module.pki;

const gpa = std.testing.allocator;
/// Seconds: when the guards here start, a session's first connection, and the one that resumes it.
const started: i64 = pki.time - 60;
const later: i64 = pki.time + 100;
/// The guard's window, in milliseconds.
const window: i64 = 10_000;

fn moment(seconds: i64) std.Io.Timestamp {
    return ReplayGuard.Moment.fromRaw(seconds * 1000).toTimestamp();
}

fn guardAt(seed: u8, seconds: i64) !ReplayGuard {
    return ReplayGuard.init(gpa, .{ .max_entries = .fromRaw(1 << 10) }, &@as([32]u8, @splat(seed)), moment(seconds));
}

fn ticketKeys(seed: u8) !TicketKeys {
    var keys = try TicketKeys.init(gpa, .{});
    errdefer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(seed)), moment(pki.time));
    return keys;
}

/// A client's sessions, and what a server keeps from one connection to the next.
const Bench = struct {
    cache: SessionCache,
    keys: TicketKeys,
    guard: ReplayGuard,

    fn init(bench: *Bench) !void {
        bench.cache = try SessionCache.init(gpa, .{});
        errdefer bench.cache.deinit();
        bench.keys = try ticketKeys(0x11);
        errdefer bench.keys.deinit();
        bench.guard = try guardAt(1, started);
    }

    fn deinit(bench: *Bench) void {
        bench.guard.deinit();
        bench.keys.deinit();
        bench.cache.deinit();
    }

    /// A session's first connection, both ends with early data.
    fn first(bench: *Bench) loop_module.Options {
        return .{ .cache = &bench.cache, .tickets = &bench.keys, .guard = &bench.guard, .client_remembers = "client's bytes" };
    }

    /// The connection that resumes it.
    fn second(bench: *Bench) loop_module.Options {
        var options = bench.first();
        options.seed = 2;
        options.time = later;
        return options;
    }
};

/// A whole connection that leaves its sessions in the cache, with no early data in it.
fn leave(options: loop_module.Options) !void {
    const pair = try Loop.init(gpa, options);
    defer pair.deinit();
    try pair.run();
    try expectNone(pair);
}

/// Neither end met early data.
fn expectNone(pair: *const Loop) !void {
    for ([_]*const loop_module.Side{ &pair.client, &pair.server }) |side| {
        try expect.equal(null, side.early);
        try expect.equal(null, side.early_suite);
        for (side.secrets.items) |*secret| try std.testing.expect(secret.level != .early);
    }
}

/// A whole connection whose client offers early data and whose server refuses it: both say so, no key
/// opens it, and the handshake completes, resumed or not. `told` is the message the client learns it by.
fn expectRefused(options: loop_module.Options, resumed: bool, told: enum { server_hello, encrypted_extensions }) !void {
    const pair = try Loop.init(gpa, options);
    defer pair.deinit();
    try pair.run();
    try expectRefusal(pair, resumed);
    // The handshake secrets come between the two.
    try std.testing.expect(std.mem.startsWith(u8, pair.client.events.items, switch (told) {
        .server_hello => "downrw",
        .encrypted_extensions => "dowrwn",
    }));
}

fn expectRefusal(pair: *const Loop, resumed: bool) !void {
    try std.testing.expect(pair.client.secretOf(.early, .write) != null);
    try expect.equal(.refused, pair.client.early.?);
    try expect.equal(.refused, pair.server.early.?);
    try expect.equal(null, pair.server.secretOf(.early, .read));
    try expect.equal(resumed, pair.client.hs.info().?.resumed);
    try expect.equal(resumed, pair.server.hs.info().?.resumed);
}

/// The client's first message, in the server's inbox.
fn firstMessage(pair: *Loop) ![]const u8 {
    _ = try pair.service(&pair.client);
    _ = try pair.drain(&pair.client, &pair.server);
    return pair.server.inbox[@backingInt(Handshake.Level.initial)].items;
}

/// What `pair`'s server says of the early data of a first message handed to it.
fn judge(pair: *Loop, message: []const u8) !Handshake.EarlyVerdict {
    try expect.equal(message.len, try pair.server.hs.receive(.initial, message));
    _ = try pair.service(&pair.server);
    _ = try pair.drain(&pair.server, &pair.client);
    return pair.server.early orelse error.NoVerdict;
}

/// A packet sealed under one end's early secret opens under the other's.
fn expectCrosses(version: Version, suite: Keys.Suite, write: []const u8, read: []const u8) !void {
    var sealing: Keys = undefined;
    sealing.init(version, suite, write);
    defer sealing.deinit();
    var opening: Keys = undefined;
    opening.init(version, suite, read);
    defer opening.deinit();
    const text = "a request that may come twice";
    var packet: [text.len + Keys.tag_length]u8 = undefined;
    packet[0..text.len].* = text.*;
    sealing.seal(.{ .number = 0, .header = "header", .payload = packet[0..text.len], .tag = packet[text.len..] });
    try std.testing.expect(!std.mem.eql(u8, text, packet[0..text.len]));
    try expect.equalSlices(u8, text, try opening.open(.{ .number = 0, .header = "header", .sealed = &packet }));
}

test "early data is taken with a resumed session, under one secret at both ends, for every suite and QUIC version" {
    inline for (std.enums.values(suites.Suite13)) |suite| {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        {
            const pair = try QuicLoop(suite).init(gpa, bench.first());
            defer pair.deinit();
            try pair.run();
        }
        const pair = try QuicLoop(suite).init(gpa, bench.second());
        defer pair.deinit();
        try pair.run();
        try expect.equal(.taken, pair.client.early.?);
        try expect.equal(.taken, pair.server.early.?);
        try std.testing.expect(pair.client.hs.info().?.resumed and pair.server.hs.info().?.resumed);
        const write = pair.client.secretOf(.early, .write).?;
        const read = pair.server.secretOf(.early, .read).?;
        try expect.equalSlices(u8, write, read);
        for (std.enums.values(Version)) |version| try expectCrosses(version, suite, write, read);
        // The early secret has one direction, and is no other level's.
        try expect.equal(null, pair.client.secretOf(.early, .read));
        try expect.equal(null, pair.server.secretOf(.early, .write));
        for (pair.client.secrets.items) |*secret| if (secret.level != .early) try std.testing.expect(!std.mem.eql(u8, write, secret.bytes[0..secret.len]));
    }
}

test "each end is told what the session remembers, and in what order" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    try pair.run();
    for ([_]*const loop_module.Side{ &pair.client, &pair.server }, [_][]const u8{ "client's bytes", "server's limits" }) |side, remembered| {
        try expect.equalSlices(u8, "h3", side.early_alpn.items);
        try expect.equalSlices(u8, remembered, side.early_remembered.items);
        try expect.equal(.aes_128_gcm_sha256, side.early_suite.?);
    }
    // Client: the hello, the offer and the secret to write with; the handshake secrets, the verdict, the
    // server's parameters; the rest. Server: the parameters, the offer, the verdict and the secret to
    // read with, before its own first byte.
    try expect.equalSlices(u8, "dowrwyprdwa", pair.client.events.items);
    try std.testing.expect(std.mem.startsWith(u8, pair.server.events.items, "poyrd"));
}

test "early data is offered only where both ends asked for it, and something is remembered" {
    const Case = struct { client_first: ?[]const u8 = "bytes", server_first: bool = true, client_second: ?[]const u8 = "bytes" };
    for ([_]Case{
        // The client did not ask in the connection that left the session, or in this one.
        .{ .client_first = null },
        .{ .client_second = null },
        // It gave the session nothing to remember.
        .{ .client_first = "" },
        // The server's tickets did not permit it.
        .{ .server_first = false },
    }) |case| {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        var first = bench.first();
        first.client_remembers = case.client_first;
        if (!case.server_first) first.guard = null;
        try leave(first);
        var second = bench.second();
        second.client_remembers = case.client_second;
        const pair = try Loop.init(gpa, second);
        defer pair.deinit();
        try pair.run();
        try std.testing.expect(pair.client.hs.info().?.resumed);
        try expectNone(pair);
    }
}

test "the tickets of a server that takes early data say so, with the one value QUIC gives it, and no other's do" {
    for ([_]bool{ true, false }) |takes| {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        var options = bench.first();
        if (!takes) options.guard = null;
        const pair = try Loop.init(gpa, options);
        defer pair.deinit();
        const tickets = &pair.client.inbox[@backingInt(Handshake.Level.application)];
        while (tickets.items.len == 0) try std.testing.expect(try pair.step());
        // RFC 9001 section 4.6.1: early_data with 0xffffffff, or no extension.
        try std.testing.expect(std.mem.endsWith(u8, tickets.items, if (takes) "\x00\x08\x00\x2a\x00\x04\xff\xff\xff\xff" else "\x00\x00"));
    }
}

test "a client's sessions remember the last bytes it gave, those that came before them too" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    {
        var options = bench.first();
        options.client_remembers = "";
        const pair = try Loop.init(gpa, options);
        defer pair.deinit();
        try pair.run();
        // Two tickets came with nothing to remember for them.
        try pair.client.hs.remember("limits");
        try pair.client.hs.remember("limits and settings");
        const longest: [Handshake.max_remembered + 1]u8 = @splat('x');
        try expect.failure(error.TooLong, pair.client.hs.remember(&longest));
        // A server keeps what its options say.
        try pair.server.hs.remember("nothing");
    }
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    try pair.run();
    try expect.equal(.taken, pair.client.early.?);
    try expect.equalSlices(u8, "limits and settings", pair.client.early_remembered.items);
    try expect.equalSlices(u8, "server's limits", pair.server.early_remembered.items);
}

test "refused early data leaves the handshake as it was, whoever refuses it" {
    // The server's caller, who finds its limits lower than the ticket's.
    {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        try leave(bench.first());
        var options = bench.second();
        options.refuse_early = true;
        const pair = try Loop.init(gpa, options);
        defer pair.deinit();
        const message = try gpa.dupe(u8, try firstMessage(pair));
        defer gpa.free(message);
        try pair.run();
        try expectRefusal(pair, true);
        // The guard was not asked: the message is new to it.
        var again = bench.second();
        again.cache = null;
        again.client_remembers = null;
        const other = try Loop.init(gpa, again);
        defer other.deinit();
        try expect.equal(.taken, try judge(other, message));
    }
    // A server that takes none any more, though its tickets permitted it.
    {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        try leave(bench.first());
        var options = bench.second();
        options.guard = null;
        const pair = try Loop.init(gpa, options);
        defer pair.deinit();
        try pair.run();
        try expect.equal(.refused, pair.client.early.?);
        try expect.equal(null, pair.server.early);
        try std.testing.expect(pair.client.hs.info().?.resumed);
    }
}

test "a retry request refuses early data at both ends, before the second hello" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    var options = bench.second();
    options.client_groups = &.{ .x25519, .p256 };
    options.server_groups = &.{.p256};
    const pair = try Loop.init(gpa, options);
    defer pair.deinit();
    try pair.run();
    try expectRefusal(pair, true);
    try std.testing.expect(std.mem.startsWith(u8, pair.client.events.items, "downd"));
    try std.testing.expect(std.mem.startsWith(u8, pair.server.events.items, "nd"));
}

test "early data is refused with a session the server cannot open, under another suite, and in another protocol" {
    // Its ticket keys are others: a full handshake.
    {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        try leave(bench.first());
        var keys = try ticketKeys(0x22);
        defer keys.deinit();
        var options = bench.second();
        options.tickets = &keys;
        try expectRefused(options, false, .server_hello);
    }
    // Another suite of the same hash: the session resumes all the same.
    {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        const both = [_]suites.Suite{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
        var first = bench.first();
        first.client_suites = &both;
        first.server_suites = both[0..1];
        try leave(first);
        var second = bench.second();
        second.client_suites = &both;
        second.server_suites = both[1..];
        try expectRefused(second, true, .server_hello);
    }
    // Another protocol, for which no session of the first resumes.
    {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        var first = bench.first();
        first.client_alpn = &.{ "h3", "other" };
        try leave(first);
        var second = bench.second();
        second.client_alpn = &.{ "h3", "other" };
        second.server_alpn = &.{"other"};
        try expectRefused(second, false, .server_hello);
    }
}

test "a client ends the handshake when a server takes early data that is not on offer, or in another protocol" {
    const Offer = enum { never, before_retry, refused };
    for ([_]Offer{ .never, .before_retry, .refused }) |offer| {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        try leave(bench.first());
        var others = try ticketKeys(0x22);
        defer others.deinit();
        var options = bench.second();
        switch (offer) {
            .never => options.client_remembers = null,
            // The second hello offers none.
            .before_retry => {
                options.client_groups = &.{ .x25519, .p256 };
                options.server_groups = &.{.p256};
            },
            // The server cannot open the ticket, so its ServerHello refuses the early data too.
            .refused => options.tickets = &others,
        }
        const pair = try Loop.init(gpa, options);
        defer pair.deinit();
        const message = try gpa.dupe(u8, try firstMessage(pair));
        defer gpa.free(message);
        if (offer == .never) try expect.failure(error.NoVerdict, judge(pair, message)) else try expect.equal(.refused, try judge(pair, message));
        pair.server.inbox[@backingInt(Handshake.Level.initial)].clearRetainingCapacity();
        // Its EncryptedExtensions say all the same that it takes them.
        pair.server.hs.hs.state.server.scratch.?.early_taken = true;
        // RFC 8446 section 4.2: unsupported_extension where the hello did not ask.
        try expect.failure(@as(anyerror, if (offer == .refused) error.InvalidHello else error.UnsolicitedExtension), pair.run());
        try expect.equal(@as(?Alert, if (offer == .refused) .illegal_parameter else .unsupported_extension), pair.client.alert);
        try std.testing.expect(!pair.client.authenticated);
    }
    // It takes what was offered, and answers with another protocol than the early data's.
    {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        var first = bench.first();
        first.client_alpn = &.{ "h3", "other" };
        try leave(first);
        var second = bench.second();
        second.client_alpn = &.{ "h3", "other" };
        const pair = try Loop.init(gpa, second);
        defer pair.deinit();
        const message = try gpa.dupe(u8, try firstMessage(pair));
        defer gpa.free(message);
        try expect.equal(.taken, try judge(pair, message));
        pair.server.inbox[@backingInt(Handshake.Level.initial)].clearRetainingCapacity();
        pair.server.hs.hs.state.server.alpn = "other";
        try expect.failure(error.IllegalParameter, pair.run());
        try expect.equal(@as(?Alert, .illegal_parameter), pair.client.alert);
        try expect.equal(null, pair.client.early);
    }
}

test "a ticket's age off by up to the window is taken, and one further off refused" {
    for ([_]struct { ahead: i64, taken: bool }{
        .{ .ahead = 0, .taken = true },
        .{ .ahead = 40, .taken = true },
        .{ .ahead = -40, .taken = true },
        .{ .ahead = window, .taken = true },
        .{ .ahead = -window, .taken = true },
        .{ .ahead = window + 1, .taken = false },
        .{ .ahead = -window - 1, .taken = false },
        .{ .ahead = 60 * 60 * 1000, .taken = false },
        .{ .ahead = -50 * 1000, .taken = false },
    }) |case| {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        try leave(bench.first());
        // The server's clock has gone further than the client's since the ticket was issued, or less far.
        var options = bench.second();
        options.server_ahead_ms = case.ahead;
        if (!case.taken) {
            try expectRefused(options, true, .encrypted_extensions);
            continue;
        }
        const pair = try Loop.init(gpa, options);
        defer pair.deinit();
        try pair.run();
        try expect.equal(.taken, pair.client.early.?);
        try expect.equal(.taken, pair.server.early.?);
    }
}

/// Another server handshake with what `bench` keeps, for a message that comes again.
fn serverOf(bench: *Bench, guard: *ReplayGuard, seed: u64) !*Loop {
    var options = bench.second();
    options.seed = seed;
    options.cache = null;
    options.client_remembers = null;
    options.guard = guard;
    return Loop.init(gpa, options);
}

test "a first message is taken once at a guard, however often it comes" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    const message = try gpa.dupe(u8, try firstMessage(pair));
    defer gpa.free(message);
    try pair.run();
    try expect.equal(.taken, pair.server.early.?);
    for (3..6) |seed| {
        const again = try serverOf(&bench, &bench.guard, seed);
        defer again.deinit();
        try expect.equal(.refused, try judge(again, message));
        try expect.equal(null, again.server.secretOf(.early, .read));
        // It resumes all the same, and goes on in 1-RTT.
        try std.testing.expect(again.server.hs.hs.state.server.resumed);
    }
    // The client's next message is its own.
    var next = bench.second();
    next.seed = 7;
    const other = try Loop.init(gpa, next);
    defer other.deinit();
    try other.run();
    try expect.equal(.taken, other.server.early.?);
}

test "a first message is taken at most by one of two guards with the same ticket keys" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    var elsewhere = try guardAt(2, started);
    defer elsewhere.deinit();
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    const message = try firstMessage(pair);
    // Wherever it comes first, it is the ticket's guard that takes it.
    const other = try serverOf(&bench, &elsewhere, 3);
    defer other.deinit();
    try expect.equal(.refused, try judge(other, message));
    const own = try serverOf(&bench, &bench.guard, 4);
    defer own.deinit();
    try expect.equal(.taken, try judge(own, message));
}

test "a server that started again takes no first message from before, and none of its own first window" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    const message = try firstMessage(pair);
    // Its guard is another one, by its random bytes.
    var restarted = try guardAt(3, later);
    defer restarted.deinit();
    const again = try serverOf(&bench, &restarted, 3);
    defer again.deinit();
    try expect.equal(.refused, try judge(again, message));
    // Were the bytes the same, the window it has not yet stood for refuses it.
    var same = try guardAt(1, later);
    defer same.deinit();
    const twin = try serverOf(&bench, &same, 4);
    defer twin.deinit();
    try expect.equal(.refused, try judge(twin, message));
}

test "a changed binder is refused before the guard is asked" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    const message = try gpa.dupe(u8, try firstMessage(pair));
    defer gpa.free(message);
    // The binder ends the hello.
    message[message.len - 1] ^= 1;
    const changed = try serverOf(&bench, &bench.guard, 3);
    defer changed.deinit();
    try std.testing.expect(std.meta.isError(judge(changed, message)));
    try expect.equal(null, changed.server.early);
    message[message.len - 1] ^= 1;
    const whole = try serverOf(&bench, &bench.guard, 4);
    defer whole.deinit();
    try expect.equal(.taken, try judge(whole, message));
}

/// A first message that offers early data, a ticket no server opens, and one of `entry`'s session,
/// which comes first or second.
fn twoTickets(out: []u8, entry: *const SessionCache.Entry, own_first: bool) ![]const u8 {
    const x: [32]u8 = @splat(7);
    const unknown: [64]u8 = @splat(5);
    const age = @as(u32, @intCast(later * 1000 - entry.received_ms)) +% entry.age_add;
    const own: Hello.PskOffer = .{ .identity = entry.ticket, .age = age, .binder_len = 32 };
    const other: Hello.PskOffer = .{ .identity = &unknown, .binder_len = 32 };
    const offers = if (own_first) [_]Hello.PskOffer{ own, other } else [_]Hello.PskOffer{ other, own };
    const wire = try Hello.client(out, &@as([32]u8, @splat(9)), "", "", &.{.{ .group = .x25519, .bytes = &x }}, "", .{ .sni = "example.com", .alpn = &.{"h3"}, .transport = .quic, .parameters = "client-params" }, .{ .modes = true, .offers = &offers, .early = true });
    // The list's length, then each binder behind its own; they cover all before them.
    const list = wire[wire.len - 2 - 2 * 33 ..];
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(wire[0 .. wire.len - list.len], &digest, .{});
    const at: usize = if (own_first) 0 else 1;
    @memset(list[2 + 1 + 33 * (1 - at) ..][0..32], 0xbb);
    Schedule.binderOf(suites.Transport.quic.prefix(), .resumption, entry.secretBytes()[0..32], &digest, list[2 + 1 + 33 * at ..][0..32]);
    return wire;
}

test "early data is taken only with the first ticket offered" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    const key = key: {
        const probe = try Loop.init(gpa, bench.second());
        defer probe.deinit();
        break :key probe.client.hs.hs.state.client.cache_key;
    };
    var taken = bench.cache.take(&key, .tls13, later).?;
    defer taken.release();
    for ([_]bool{ false, true }) |own_first| {
        var out: [2048]u8 = undefined;
        const message = try twoTickets(&out, taken.entry, own_first);
        const server = try serverOf(&bench, &bench.guard, 3);
        defer server.deinit();
        try expect.equal(@as(Handshake.EarlyVerdict, if (own_first) .taken else .refused), try judge(server, message));
        // The session resumes with either.
        try std.testing.expect(server.server.hs.hs.state.server.resumed);
    }
}

const many = 4;

fn judgeOne(pair: *Loop, message: []const u8, verdict: *?Handshake.EarlyVerdict) void {
    verdict.* = judge(pair, message) catch null;
}

test "over many threads, one handshake takes the early data of a message they all got" {
    const io = std.testing.io;
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    const message = try firstMessage(pair);
    var servers: [many]*Loop = undefined;
    var made: usize = 0;
    defer for (servers[0..made]) |server| server.deinit();
    while (made < many) : (made += 1) servers[made] = try serverOf(&bench, &bench.guard, 10 + made);
    var verdicts: [many]?Handshake.EarlyVerdict = @splat(null);
    {
        var first = try io.concurrent(judgeOne, .{ servers[0], message, &verdicts[0] });
        defer first.cancel(io);
        var second = try io.concurrent(judgeOne, .{ servers[1], message, &verdicts[1] });
        defer second.cancel(io);
        var third = try io.concurrent(judgeOne, .{ servers[2], message, &verdicts[2] });
        defer third.cancel(io);
        judgeOne(servers[3], message, &verdicts[3]);
        first.await(io);
        second.await(io);
        third.await(io);
    }
    var taken: usize = 0;
    for (verdicts) |verdict| {
        if (verdict.? == .taken) taken += 1;
    }
    try expect.equal(1, taken);
}

test "early data goes with a session resumed inside ECH, and is refused when the server has no key for it" {
    var ech: EchKeys = undefined;
    try ech.init(9, 4, "example.com");
    defer ech.deinit();
    for ([_]bool{ true, false }) |has_key| {
        var bench: Bench = undefined;
        try bench.init();
        defer bench.deinit();
        const keys = [_]@TypeOf(ech.key()){ech.key()};
        var first = bench.first();
        first.client_ech = .{ .config_list = ech.list };
        first.server_ech = &keys;
        try leave(first);
        var second = bench.second();
        second.client_ech = .{ .config_list = ech.list };
        if (has_key) second.server_ech = &keys;
        const pair = try Loop.init(gpa, second);
        defer pair.deinit();
        if (has_key) {
            try pair.run();
            try std.testing.expect(pair.client.hs.info().?.ech_accepted);
            try expect.equal(.taken, pair.client.early.?);
            // Both derive it from the inner hello.
            try expect.equalSlices(u8, pair.client.secretOf(.early, .write).?, pair.server.secretOf(.early, .read).?);
        } else {
            // The handshake itself ends with ech_required.
            try std.testing.expect(std.meta.isError(pair.run()));
            try expect.equal(.refused, pair.client.early.?);
            try expect.equal(.refused, pair.server.early.?);
        }
    }
}

const Lines = struct {
    text: std.ArrayList(u8) = .empty,
    key_log: Handshake.KeyLog = .{ .write = write },

    fn write(log: *Handshake.KeyLog, _: ?std.Io, line: []const u8) void {
        const self: *Lines = @fieldParentPtr("key_log", log);
        self.text.appendSlice(gpa, line) catch @panic("the key log is out of memory");
    }
};

test "the early secret is logged under its own label, at both ends" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    var logs: [2]Lines = .{ .{}, .{} };
    defer for (&logs) |*log| log.text.deinit(gpa);
    var options = bench.second();
    options.client_key_log = &logs[0].key_log;
    options.server_key_log = &logs[1].key_log;
    const pair = try Loop.init(gpa, options);
    defer pair.deinit();
    try pair.run();
    const hex = std.fmt.bytesToHex(pair.client.secretOf(.early, .write).?[0..32].*, .lower);
    for (&logs) |*log| {
        const at = std.mem.find(u8, log.text.items, "CLIENT_EARLY_TRAFFIC_SECRET ") orelse return error.NoLine;
        const line = log.text.items[at..];
        // The label, the client's random in hex, the secret.
        const secret_at = "CLIENT_EARLY_TRAFFIC_SECRET ".len + 64 + 1;
        try std.testing.expect(std.ascii.eqlIgnoreCase(&hex, line[secret_at..][0..64]));
    }
}

test "options for early data that cannot hold are refused" {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    // A client without a cache.
    var no_cache = bench.first();
    no_cache.cache = null;
    try expect.failure(error.InvalidOptions, Loop.init(gpa, no_cache));
    // A client with a provisioned key beside it.
    var provisioned = bench.first();
    provisioned.client_psks = &.{.{ .identity = "device", .secret = &@as([32]u8, @splat(0x5c)), .hash = .sha256 }};
    try expect.failure(error.InvalidOptions, Loop.init(gpa, provisioned));
    // A server without tickets, and one with more to remember than a ticket holds.
    var no_tickets = bench.first();
    no_tickets.tickets = null;
    try expect.failure(error.InvalidOptions, Loop.init(gpa, no_tickets));
    const longest: [Handshake.max_remembered + 1]u8 = @splat('x');
    var too_much = bench.first();
    too_much.server_remembers = &longest;
    try expect.failure(error.InvalidOptions, Loop.init(gpa, too_much));
    // The most a ticket holds goes there and back.
    var most = bench.first();
    most.server_remembers = longest[0..Handshake.max_remembered];
    most.client_remembers = longest[0..Handshake.max_remembered];
    try leave(most);
    const pair = try Loop.init(gpa, bench.second());
    defer pair.deinit();
    try pair.run();
    try expect.equal(.taken, pair.server.early.?);
    try expect.equalSlices(u8, longest[0..Handshake.max_remembered], pair.server.early_remembered.items);
    try expect.equalSlices(u8, longest[0..Handshake.max_remembered], pair.client.early_remembered.items);
}

test "no handshake bytes are taken at the early level, at either end" {
    const pair = try Loop.init(gpa, .{});
    defer pair.deinit();
    for ([_]*Handshake{ &pair.client.hs, &pair.server.hs }) |hs| {
        // EndOfEarlyData, which QUIC does not have (RFC 9001 section 8.3).
        try expect.failure(error.UnexpectedMessage, hs.receive(.early, "\x05\x00\x00\x00"));
        try expect.equal(@as(?Alert, .unexpected_message), hs.failure());
    }
}

test "a server's word on early data nobody offered ends the handshake" {
    const pair = try Loop.init(gpa, .{});
    defer pair.deinit();
    try expect.failure(error.UnexpectedService, pair.server.hs.allowEarlyData());
    try expect.failure(error.UnexpectedService, pair.client.hs.refuseEarlyData());
}

test "a handshake with early data releases all it holds, whichever allocation fails" {
    var no_resize = shakedown.alloc.NoResize.init(gpa);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), resumeWith, .{});
}

fn resumeWith(allocator: std.mem.Allocator) !void {
    var bench: Bench = undefined;
    try bench.init();
    defer bench.deinit();
    try leave(bench.first());
    var options = bench.second();
    options.handshake_gpa = allocator;
    options.client_groups = &.{.x25519};
    const pair = try Loop.init(gpa, options);
    defer pair.deinit();
    try pair.run();
    try expect.equal(.taken, pair.client.early.?);
}
