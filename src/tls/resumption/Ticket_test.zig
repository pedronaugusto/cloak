const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const suites = @import("../crypto/Suite.zig");
const Ticket = @import("Ticket.zig");
const TicketKeys = @import("TicketKeys.zig");
const types = @import("../../certificates.zig").types;

fn sample() Ticket.State {
    var state: Ticket.State = .{ .suite = .aes_256_gcm_sha384, .issued = 1000, .expires = 2000, .age_add = 0x01020304, .policy = @splat(9), .client_authenticated = true, .auth_expires = 1500 };
    @memset(state.secret.exposeMut(), 0x5a);
    @memcpy(state.alpn[0..2], "h2");
    state.alpn_len = 2;
    @memcpy(state.server_name[0..11], "example.com");
    state.server_name_len = 11;
    return state;
}

test "ticket seals and opens the session state under its ring key alone" {
    var keys = try TicketKeys.init(std.testing.allocator, .{});
    defer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(3)), types.RealSeconds.fromRaw(1000).toTimestamp());
    var snapshot = keys.acquire().?;
    defer snapshot.release();
    var state = sample();
    defer state.deinit();
    var buffer: [Ticket.max_length]u8 = undefined;
    const sealed = Ticket.seal(snapshot.ring().issuing(1000).?, &@as([16]u8, @splat(4)), &state, &buffer);
    var opened: Ticket.State = undefined;
    try std.testing.expect(Ticket.open(snapshot.ring(), sealed, 1001, &opened));
    defer opened.deinit();
    try expect.equal(state.suite, opened.suite);
    try expect.equalSlices(u8, state.secretBytes(), opened.secretBytes());
    try expect.equalSlices(u8, "h2", opened.alpnBytes());
    try expect.equalSlices(u8, "example.com", opened.serverName());
    try std.testing.expect(opened.client_authenticated);
    try expect.equal(@as(i64, 1500), opened.auth_expires);
    try std.testing.expect(!opened.server_raw);
    // The server's form is kept beside the client's authentication (F143), each pin form too.
    for ([_]?u16{ null, 7 }) |pin| {
        var raw = sample();
        defer raw.deinit();
        raw.server_raw = true;
        raw.client_pin = pin;
        var raw_buffer: [Ticket.max_length]u8 = undefined;
        const raw_sealed = Ticket.seal(snapshot.ring().issuing(1000).?, &@as([16]u8, @splat(6)), &raw, &raw_buffer);
        var raw_opened: Ticket.State = undefined;
        try std.testing.expect(Ticket.open(snapshot.ring(), raw_sealed, 1001, &raw_opened));
        defer raw_opened.deinit();
        try std.testing.expect(raw_opened.server_raw and raw_opened.client_authenticated);
        try expect.equal(pin, raw_opened.client_pin);
    }
    // The PSK is not in the clear.
    try std.testing.expect(std.mem.find(u8, sealed, state.secretBytes()) == null);
    // Every flipped bit, a truncation and a wrong version refuse.
    var copy: [Ticket.max_length]u8 = undefined;
    for (0..sealed.len * 8) |bit| {
        @memcpy(copy[0..sealed.len], sealed);
        copy[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        var ignored: Ticket.State = undefined;
        try std.testing.expect(!Ticket.open(snapshot.ring(), copy[0..sealed.len], 1001, &ignored));
    }
    var ignored: Ticket.State = undefined;
    try std.testing.expect(!Ticket.open(snapshot.ring(), sealed[0 .. sealed.len - 1], 1001, &ignored));
    try std.testing.expect(!Ticket.open(snapshot.ring(), "", 1001, &ignored));
    // Another salt is another key: the same state seals to unrelated bytes.
    var other_buffer: [Ticket.max_length]u8 = undefined;
    const other = Ticket.seal(snapshot.ring().issuing(1000).?, &@as([16]u8, @splat(5)), &state, &other_buffer);
    try std.testing.expect(!std.mem.eql(u8, sealed[25..], other[25..]));
}

test "a ticket that permits early data keeps the guard's mark, the time and the caller's bytes, up to their bound" {
    var keys = try TicketKeys.init(std.testing.allocator, .{});
    defer keys.deinit();
    try keys.rotate(&@as([32]u8, @splat(3)), types.RealSeconds.fromRaw(1000).toTimestamp());
    var snapshot = keys.acquire().?;
    defer snapshot.release();
    const longest: [Ticket.max_remembered]u8 = @splat(0xab);
    // The longest of everything else too, so that the longest ticket is the one `max_length` says.
    for ([_][]const u8{ "", "limits", &longest }) |remembered| {
        var state = sample();
        defer state.deinit();
        state.client_pin = 7;
        state.alpn_len = 255;
        state.server_name_len = 253;
        @memset(&state.alpn, 'a');
        @memset(&state.server_name, 'n');
        state.early = .{ .mark = @splat(0x4d), .issued = .fromRaw(1_000_250), .remembered = try .fromSlice(remembered) };
        var buffer: [Ticket.max_length]u8 = undefined;
        const sealed = Ticket.seal(snapshot.ring().issuing(1000).?, &@as([16]u8, @splat(4)), &state, &buffer);
        if (remembered.len == longest.len) try expect.equal(@as(usize, Ticket.max_length), sealed.len);
        var opened: Ticket.State = undefined;
        try std.testing.expect(Ticket.open(snapshot.ring(), sealed, 1001, &opened));
        defer opened.deinit();
        const early = opened.early.?;
        try expect.equalSlices(u8, &@as([16]u8, @splat(0x4d)), &early.mark);
        try expect.equal(@as(i64, 1_000_250), early.issued.raw());
        try expect.equalSlices(u8, remembered, early.remembered.constItems());
    }
    // One made without the word says nothing of early data.
    var plain = sample();
    defer plain.deinit();
    var buffer: [Ticket.max_length]u8 = undefined;
    var opened: Ticket.State = undefined;
    try std.testing.expect(Ticket.open(snapshot.ring(), Ticket.seal(snapshot.ring().issuing(1000).?, &@as([16]u8, @splat(4)), &plain, &buffer), 1001, &opened));
    defer opened.deinit();
    try std.testing.expect(opened.early == null);
}

test "ticket property: a sealed state opens whole under its key, and any change, cut or other key is the one refusal" {
    // Ticket.open's promise: opened only by the ring key that sealed it, and every failure is the
    // same refusal (an unknown, retired, forged or malformed ticket), never a state.
    try shakedown.check(std.testing.allocator, {}, sealedState, .{ .cases = 256, .seed = 0x7c5e });
}
fn sealedState(_: void, case: *shakedown.Case) !void {
    var keys = try TicketKeys.init(std.testing.allocator, .{});
    defer keys.deinit();
    var material: [32]u8 = undefined;
    for (&material) |*byte| byte.* = shakedown.gen.int(case.source, u8);
    try keys.rotate(&material, types.RealSeconds.fromRaw(1000).toTimestamp());
    var snapshot = keys.acquire().?;
    defer snapshot.release();

    const all = std.enums.values(suites.Suite);
    const suite = all[shakedown.gen.intRange(case.source, usize, 0, all.len - 1)];
    const version: suites.Version = if (suite.tls13() != null) .tls13 else if (suite.tls12() != null) .tls12 else return;
    var state: Ticket.State = .{
        .version = version,
        .datagram = shakedown.gen.intRange(case.source, u1, 0, 1) == 1,
        .suite = suite,
        .issued = 1000,
        // A lifetime a ring issues: at most TicketKeys.max_lifetime, which open holds it to.
        .expires = 1000 + @as(i64, shakedown.gen.intRange(case.source, u32, 1, TicketKeys.max_lifetime)),
        .age_add = shakedown.gen.int(case.source, u32),
        .policy = undefined,
        .client_authenticated = shakedown.gen.intRange(case.source, u1, 0, 1) == 1,
        .auth_expires = shakedown.gen.intRange(case.source, i64, 0, 1 << 30),
        .server_raw = shakedown.gen.intRange(case.source, u1, 0, 1) == 1,
    };
    defer state.deinit();
    for (&state.policy) |*byte| byte.* = shakedown.gen.int(case.source, u8);
    for (state.secret.exposeMut()) |*byte| byte.* = shakedown.gen.int(case.source, u8);
    state.alpn_len = shakedown.gen.intRange(case.source, u8, 0, 32);
    for (state.alpn[0..state.alpn_len]) |*byte| byte.* = shakedown.gen.intRange(case.source, u8, 0x21, 0x7e);
    state.server_name_len = shakedown.gen.intRange(case.source, u8, 0, 64);
    for (state.server_name[0..state.server_name_len]) |*byte| byte.* = shakedown.gen.intRange(case.source, u8, 'a', 'z');
    if (shakedown.gen.boolean(case.source)) {
        var remembered: [Ticket.max_remembered]u8 = undefined;
        const length = shakedown.gen.intRange(case.source, usize, 0, remembered.len);
        for (remembered[0..length]) |*byte| byte.* = shakedown.gen.int(case.source, u8);
        state.early = .{ .mark = undefined, .issued = .fromRaw(shakedown.gen.int(case.source, i64)), .remembered = try .fromSlice(remembered[0..length]) };
        for (&state.early.?.mark) |*byte| byte.* = shakedown.gen.int(case.source, u8);
    }
    var salt: [16]u8 = undefined;
    for (&salt) |*byte| byte.* = shakedown.gen.int(case.source, u8);

    var buffer: [Ticket.max_length]u8 = undefined;
    const sealed = Ticket.seal(snapshot.ring().issuing(1000).?, &salt, &state, &buffer);
    var opened: Ticket.State = undefined;
    try std.testing.expect(Ticket.open(snapshot.ring(), sealed, 1001, &opened));
    defer opened.deinit();
    try expect.equal(state.version, opened.version);
    try expect.equal(state.datagram, opened.datagram);
    try expect.equal(state.suite, opened.suite);
    try expect.equalSlices(u8, state.secretBytes(), opened.secretBytes());
    try expect.equal(state.expires, opened.expires);
    try expect.equal(state.age_add, opened.age_add);
    try expect.equalSlices(u8, state.alpnBytes(), opened.alpnBytes());
    try expect.equalSlices(u8, state.serverName(), opened.serverName());
    try expect.equal(state.client_authenticated, opened.client_authenticated);
    try expect.equal(state.server_raw, opened.server_raw);
    try expect.equalSlices(u8, &state.policy, &opened.policy);
    try expect.equal(state.early == null, opened.early == null);
    if (state.early) |*early| {
        try expect.equalSlices(u8, &early.mark, &opened.early.?.mark);
        try expect.equal(early.issued, opened.early.?.issued);
        try expect.equalSlices(u8, early.remembered.constItems(), opened.early.?.remembered.constItems());
    }

    var refused: Ticket.State = undefined;
    // One byte changed anywhere: the format, the key id, the salt, the body or the tag.
    var changed: [Ticket.max_length]u8 = undefined;
    @memcpy(changed[0..sealed.len], sealed);
    changed[shakedown.gen.intRange(case.source, usize, 0, sealed.len - 1)] ^= shakedown.gen.intRange(case.source, u8, 1, 255);
    try std.testing.expect(!Ticket.open(snapshot.ring(), changed[0..sealed.len], 1001, &refused));
    // Its format byte naming another version or carrier (1 and 3 a TLS 1.3 PSK over a stream and
    // over datagrams, 2 and 4 a TLS 1.2 master secret): a ticket of one is never opened as another.
    for ([_]u8{ 1, 2, 3, 4 }) |format| {
        if (format == sealed[0]) continue;
        @memcpy(changed[0..sealed.len], sealed);
        changed[0] = format;
        try std.testing.expect(!Ticket.open(snapshot.ring(), changed[0..sealed.len], 1001, &refused));
    }
    // Cut short anywhere.
    try std.testing.expect(!Ticket.open(snapshot.ring(), sealed[0..shakedown.gen.intRange(case.source, usize, 0, sealed.len - 1)], 1001, &refused));
    // Under another ring's key, the same bytes are no ticket of its.
    var other_keys = try TicketKeys.init(std.testing.allocator, .{});
    defer other_keys.deinit();
    material[0] ^= 1;
    try other_keys.rotate(&material, types.RealSeconds.fromRaw(1000).toTimestamp());
    var other = other_keys.acquire().?;
    defer other.release();
    try std.testing.expect(!Ticket.open(other.ring(), sealed, 1001, &refused));
}
