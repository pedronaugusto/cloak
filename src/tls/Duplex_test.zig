//! A session read by one task while another writes, both ends: the data crosses whole and in
//! order while key updates (asked for, answered and forced by low record limits) and a close in
//! one direction happen mid-stream. The hardened tier runs it under ThreadSanitizer.
const std = @import("std");
const expect = @import("shakedown").expect;
const aegis = @import("aegis");
const tasks = @import("shakedown").tasks;
const certificates = @import("../certificates.zig");
const Session = @import("Session.zig");
const Connection = @import("Connection.zig");
const Alert = @import("wire/Alert.zig").Alert;
const Server = @import("handshake/Server.zig");
const Suite = @import("crypto/Suite.zig").Suite;
const Version = @import("crypto/Suite.zig").Version;
const Duo = @import("../testing/Duo.zig");
const Pipe = @import("../testing/Pipe.zig");
const pki = @import("../testing/Peer.zig").pki;

/// Bytes each direction carries: enough records to cross the lowered key limits many times.
const volume = 1 << 20;
const chunk = 1000;

fn pattern(direction: u8, at: usize) u8 {
    return @truncate(at *% 131 +% direction *% 7 +% (at >> 9));
}

fn writeAll(session: *Session, direction: u8, update_every: usize) !void {
    var buffer: [chunk]u8 = undefined;
    var at: usize = 0;
    var updates: usize = 0;
    while (at < volume) {
        const n = @min(chunk, volume - at);
        for (buffer[0..n], at..) |*byte, i| byte.* = pattern(direction, i);
        try session.writer().writeAll(buffer[0..n]);
        at += n;
        if (update_every != 0 and at / update_every > updates) {
            updates = at / update_every;
            // Every other one asks the peer for new keys too.
            try session.keyUpdate(updates % 2 == 0);
        }
    }
    try session.writer().flush();
    // The close goes out while the other direction is still streaming.
    try session.finish();
}

/// `taking` looks at what has arrived before every read.
fn readAll(session: *Session, direction: u8, taking: bool) !void {
    var buffer: [4096]u8 = undefined;
    var at: usize = 0;
    while (true) {
        const found: Session.Arrived = if (taking) try session.takeArrived() else .open;
        if (found == .failed) return error.SessionFailed;
        const n = try session.reader().readSliceShort(&buffer);
        if (n == 0) break;
        if (found == .closed) return error.ReadPastClose;
        for (buffer[0..n], at..) |byte, i| if (byte != pattern(direction, i)) return error.Corrupted;
        at += n;
    }
    if (at != volume) return error.ShortRead;
    if (!session.closeNotified()) return error.Truncated;
    if (taking and try session.takeArrived() != .closed) return error.CloseForgotten;
}

const End = struct {
    session: Session = undefined,
    taking: bool,
    read_buffer: [512]u8 = undefined,
    write_buffer: [512]u8 = undefined,
};

fn acceptAndRun(end: *End, io: std.Io, input: *std.Io.Reader, output: *std.Io.Writer, out_pipe: *Pipe, credentials: []const Server.Credential, suites: []const Suite, records: u64) !void {
    const gpa = std.testing.allocator;
    try end.session.accept(gpa, io, aegis.io.ReadEnd.causeless(input), aegis.io.WriteEnd.causeless(output), &end.read_buffer, &end.write_buffer, .{
        .credentials = credentials,
        .suites = suites,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
        .limits = .{ .records = records },
    });
    defer out_pipe.close();
    try run(end, io, 2, 1, if (records < 1 << 24) 96 * 1024 else 0);
}

/// Reads `in_direction` on a task of its own while this task writes `out_direction`.
fn run(end: *End, io: std.Io, out_direction: u8, in_direction: u8, update_every: usize) !void {
    var reading = try io.concurrent(readAll, .{ &end.session, in_direction, end.taking });
    errdefer tasks.reap(tasks.Result(readAll), io, &reading);
    try writeAll(&end.session, out_direction, update_every);
    try reading.await(io);
}

/// `records` lowers the key limits so that both ends update keys on their own as well as when
/// asked; TLS 1.2, which has no key update, keeps the default.
fn duplex(suites: []const Suite, update_every: usize, records: u64, taking: bool) !void {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const identity = try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};

    // client -> server and server -> client.
    var up_ring: [24 * 1024]u8 = undefined;
    var down_ring: [24 * 1024]u8 = undefined;
    var up_bufs: [2][4096]u8 = undefined;
    var down_bufs: [2][4096]u8 = undefined;
    var up: Pipe = undefined;
    up.init(io, &up_ring, &up_bufs[0], &up_bufs[1]);
    var down: Pipe = undefined;
    down.init(io, &down_ring, &down_bufs[0], &down_bufs[1]);

    var server: End = .{ .taking = taking };
    var serving = try io.concurrent(acceptAndRun, .{ &server, io, &up.reader, &down.writer, &down, &credentials, suites, records });
    var client: End = .{ .taking = taking };
    var opened = true;
    client.session.open(gpa, io, aegis.io.ReadEnd.causeless(&down.reader), aegis.io.WriteEnd.causeless(&up.writer), &client.read_buffer, &client.write_buffer, .{
        .identity = .{ .dns = "example.com" },
        .trust = .{ .snapshot = snapshot },
        .suites = suites,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
        .limits = .{ .records = records },
    }) catch |err| {
        opened = false;
        up.close();
        down.close();
        tasks.reap(tasks.Result(acceptAndRun), io, &serving);
        return err;
    };
    defer client.session.deinit();
    const ran = run(&client, io, 1, 2, update_every);
    up.close();
    // A failed end must not leave the other blocked on a pipe nobody reads.
    if (std.meta.isError(ran)) down.close();
    const served = serving.await(io);
    if (opened) server.session.deinit();
    try ran;
    try served;
}

test "concurrent reading and writing of a TLS 1.3 session, through key updates and a close mid-stream" {
    try duplex(Suite.tls13_only, 64 * 1024, 1500, false);
}

test "concurrent reading and writing of a TLS 1.2 session, with a close mid-stream" {
    try duplex(&.{.ecdhe_ecdsa_aes_128_gcm_sha256}, 0, 1 << 24, false);
}

test "a session's reading task takes what has arrived between its reads while another task writes, through key updates and a close" {
    try duplex(Suite.tls13_only, 64 * 1024, 1500, true);
    try duplex(&.{.ecdhe_ecdsa_aes_128_gcm_sha256}, 0, 1 << 24, true);
}

/// Exports until the connection refuses; each export before that is `want`, whole.
fn exportUntilRefused(end: *const Connection, want: *const [32]u8) !void {
    // Far more exports than the other task needs to fail the connection.
    for (0..1 << 22) |_| {
        var out: [32]u8 = undefined;
        end.exportKeyingMaterial(&out, "EXPORTER-test", "") catch |err| switch (err) {
            error.WrongPhase => return,
            else => |other| return other,
        };
        if (!std.mem.eql(u8, want, &out)) return error.Corrupted;
        if (!end.info().?.peer_authenticated) return error.PeerForgotten;
    }
    return error.NeverRefused;
}

test "while either half fails a connection the other exports whole keying material until it is refused, and info goes on answering" {
    const io = std.testing.io;
    for ([_]Version{ .tls13, .tls12 }) |version| for (std.enums.values(Duo.Half)) |half| for (0..8) |_| {
        const duo = try Duo.init(std.testing.allocator, .{ .client_max = version });
        defer duo.deinit();
        try duo.handshake();
        var want: [32]u8 = undefined;
        try duo.client.exportKeyingMaterial(&want, "EXPORTER-test", "");
        var exporting = try io.concurrent(exportUntilRefused, .{ &duo.client, &want });
        const failed = Duo.failHalf(&duo.client, half);
        const exported = exporting.await(io);
        try failed;
        try exported;
        try std.testing.expect(duo.client.info().?.peer_authenticated);
    };
}

const ResumeEnd = struct {
    session: Session = undefined,
    read_buffer: [512]u8 = undefined,
    write_buffer: [512]u8 = undefined,
    resumed: bool = false,
};

fn serveOnce(end: *ResumeEnd, io: std.Io, input: *std.Io.Reader, output: *std.Io.Writer, out_pipe: *Pipe, credentials: []const Server.Credential, tickets: *Session.TicketKeys) !void {
    defer out_pipe.close();
    try end.session.accept(std.testing.allocator, io, aegis.io.ReadEnd.causeless(input), aegis.io.WriteEnd.causeless(output), &end.read_buffer, &end.write_buffer, .{
        .credentials = credentials,
        .tickets = tickets,
        .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
    });
    defer end.session.deinit();
    end.resumed = end.session.info().?.resumed;
    try end.session.writer().writeAll("hello");
    try end.session.writer().flush();
    try end.session.finish();
    var buffer: [16]u8 = undefined;
    while (try end.session.reader().readSliceShort(&buffer) != 0) {}
}

test "sessions over std.Io resume: the client keeps the server's tickets as it reads" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var trust = certificates.Trust.init(gpa);
    defer trust.deinit();
    try trust.addDer(pki.ca, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
    defer key.deinit();
    const identity = try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
    defer identity.deinit();
    const credentials = [_]Server.Credential{.{ .identity = identity }};
    var cache = try Session.SessionCache.init(gpa, .{});
    defer cache.deinit();
    var tickets = try Session.TicketKeys.init(gpa, .{});
    defer tickets.deinit();
    var material: [32]u8 = undefined;
    io.random(&material);
    try tickets.rotate(&material, .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s));
    for (0..2) |round| {
        var up_ring: [24 * 1024]u8 = undefined;
        var down_ring: [24 * 1024]u8 = undefined;
        var up_bufs: [2][4096]u8 = undefined;
        var down_bufs: [2][4096]u8 = undefined;
        var up: Pipe = undefined;
        up.init(io, &up_ring, &up_bufs[0], &up_bufs[1]);
        var down: Pipe = undefined;
        down.init(io, &down_ring, &down_bufs[0], &down_bufs[1]);
        var server: ResumeEnd = .{};
        var serving = try io.concurrent(serveOnce, .{ &server, io, &up.reader, &down.writer, &down, &credentials, &tickets });
        var client: ResumeEnd = .{};
        client.session.open(gpa, io, aegis.io.ReadEnd.causeless(&down.reader), aegis.io.WriteEnd.causeless(&up.writer), &client.read_buffer, &client.write_buffer, .{
            .identity = .{ .dns = "example.com" },
            .trust = .{ .snapshot = snapshot },
            .resumption = .{ .cache = &cache },
            .clock = .{ .fixed = .fromNanoseconds(@as(i96, pki.time) * std.time.ns_per_s) },
        }) catch |err| {
            up.close();
            down.close();
            tasks.reap(tasks.Result(serveOnce), io, &serving);
            return err;
        };
        const resumed = client.session.info().?.resumed;
        var buffer: [16]u8 = undefined;
        const n = client.session.reader().readSliceShort(&buffer) catch |err| {
            client.session.deinit();
            up.close();
            tasks.reap(tasks.Result(serveOnce), io, &serving);
            return err;
        };
        client.session.finish() catch |err| {
            client.session.deinit();
            up.close();
            tasks.reap(tasks.Result(serveOnce), io, &serving);
            return err;
        };
        client.session.deinit();
        up.close();
        try serving.await(io);
        try expect.equalSlices(u8, "hello", buffer[0..n]);
        try expect.equal(round == 1, resumed);
        try expect.equal(round == 1, server.resumed);
    }
}

/// Takes a record that does not open, as the reading task.
fn receiveDamaged(conn: *Connection, wire: []const u8) !void {
    try expect.failure(error.BadRecord, conn.receive(wire));
}

test "a read failure is seen by the writing task together with the alert it owes" {
    const io = std.testing.io;
    const duo = try Duo.init(std.testing.allocator, .{});
    defer duo.deinit();
    try duo.handshake();
    try expect.equal(@as(usize, 7), try duo.client.send("damaged"));
    var buffer: [64]u8 = undefined;
    const sealed = duo.client.output();
    const wire = buffer[0..sealed.len];
    @memcpy(wire, sealed);
    duo.client.acknowledge(sealed.len);
    wire[wire.len - 1] ^= 1;
    const server = &duo.server;
    // While the lock on what the read half owes is held, the reading task has published nothing:
    // a writing task that saw the failure then would find no alert owed and drop its keys.
    var held = server.owed.acquire();
    var reading = io.concurrent(receiveDamaged, .{ server, wire }) catch |err| {
        held.deinit();
        return err;
    };
    for (0..50) |_| {
        if (server.phase() == .failed) break;
        io.sleep(.fromMilliseconds(1), .awake) catch break;
    }
    const early = server.phase() == .failed;
    held.deinit();
    try reading.await(io);
    try std.testing.expect(!early);
    // The writing task's next call finds the failure and its alert, and the peer reads it.
    try expect.failure(error.Closed, server.send("late"));
    try expect.failure(error.PeerAlert, duo.client.receive(server.output()));
    try expect.equal(@as(?Alert, .bad_record_mac), duo.client.diagnostics().alert_received);
    try expect.equal(@as(?Alert, .bad_record_mac), server.diagnostics().alert_sent);
    try expect.equal(@as(?Connection.Error, null), server.diagnostics().alert_unsent);
}

const close_rounds = 500;

/// A round's number, or the end of the rounds.
const Round = enum(u32) {
    stop = std.math.maxInt(u32),
    _,

    /// Waits for round `n` to begin; false when the rounds are over.
    fn wait(cell: *const aegis.Atomic(Round), n: u32) bool {
        var tries: usize = 0;
        while (true) : (tries += 1) {
            const now = cell.load(.acquire);
            if (now == .stop) return false;
            if (@backingInt(now) == n) return true;
            // Spinning keeps the two halves together; a machine short of cores lets the other run.
            if (tries < 10_000) std.atomic.spinLoopHint() else std.Thread.yield() catch std.atomic.spinLoopHint();
        }
    }
};

/// The writing task of `close_rounds` closes: one `finish` as each round begins.
fn finishRounds(conn: *Connection, begun: *const aegis.Atomic(Round), finished: *aegis.Atomic(Round)) !void {
    var n: u32 = 1;
    while (n <= close_rounds) : (n += 1) {
        if (!Round.wait(begun, n)) return;
        const closed = conn.finish();
        finished.store(@fromBackingInt(n), .release);
        try closed;
    }
}

test "a connection whose halves close at the same moment is closed" {
    const io = std.testing.io;
    const duo = try Duo.init(std.testing.allocator, .{});
    defer duo.deinit();
    try duo.handshake();
    const conn = &duo.server;
    var begun: aegis.Atomic(Round) = .init(@fromBackingInt(0));
    var finished: aegis.Atomic(Round) = .init(@fromBackingInt(0));
    var writing = try io.concurrent(finishRounds, .{ conn, &begun, &finished });
    errdefer {
        begun.store(.stop, .release);
        tasks.reap(tasks.Result(finishRounds), io, &writing);
    }
    var n: u32 = 1;
    while (n <= close_rounds) : (n += 1) {
        try duo.client.finish();
        const wire = duo.client.output();
        begun.store(@fromBackingInt(n), .release);
        const taken = conn.receive(wire);
        _ = Round.wait(&finished, n);
        try expect.equal(wire.len, try taken);
        try expect.equal(Connection.Phase.closed, conn.phase());
        // Open again for the next round, on the same keys.
        duo.client.acknowledge(wire.len);
        conn.acknowledge(conn.output().len);
        duo.client.write_done.store(.open, .release);
        conn.write_done.store(.open, .release);
        conn.read_done.store(.open, .release);
        conn.phase_now.store(.connected, .release);
    }
    try writing.await(io);
}
