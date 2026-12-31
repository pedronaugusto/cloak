//! F93: secrets in diagnostics and on release. Public diagnostics are flat typed records that hold
//! no bytes; every owner a connection releases is wiped before its memory goes back, on every
//! carrier, at every point a caller may let it go: mid-handshake, connected, after key updates,
//! closed or failed. The key log is the one intentional export of secrets: its sink is the
//! caller's, outside cloak's confidentiality, and these tests read their needles from it.
const builtin = @import("builtin");
const std = @import("std");
const expect = @import("shakedown").expect;
const aegis = @import("aegis");
const Connection = @import("Connection.zig");
const Session = @import("Session.zig");
const Datagram = @import("dtls/Datagram.zig");
const QuicHandshake = @import("quic/Handshake.zig");
const PacketKeys = @import("quic/Keys.zig");
const Hpke = @import("crypto/Hpke.zig");
const Labels = @import("crypto/Labels.zig");
const Prf = @import("crypto/Prf.zig");
const suites = @import("crypto/Suite.zig");
const Duo = @import("../testing/Duo.zig");
const DatagramPair = @import("../testing/DatagramPair.zig");
const QuicLoop = @import("../testing/QuicLoop.zig").QuicLoop;
const QuicOptions = @import("../testing/QuicLoop.zig").Options;
const certificates = @import("../certificates.zig");
const SessionCache = @import("resumption/SessionCache.zig");
const TicketKeys = @import("resumption/TicketKeys.zig");
const ReplayGuard = @import("resumption/ReplayGuard.zig");
const pki = Duo.pki;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Whether a value of `T` can carry bytes: flags, numbers, enums and errors, and records and
/// optionals of them, cannot.
fn holdsNoBytes(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .bool, .int, .@"enum", .error_set, .void => true,
        .optional => |o| holdsNoBytes(o.child),
        .@"struct" => |s| inline for (s.field_types) |field| {
            if (!holdsNoBytes(field)) break false;
        } else true,
        else => false,
    };
}

fn Returns(comptime function: anytype) type {
    return @typeInfo(@TypeOf(function)).@"fn".return_type.?;
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (public diagnostics hold no bytes: flags, numbers, enums and errors only, every carrier)" {
    inline for (.{
        Returns(Connection.diagnostics),
        Returns(Session.diagnostics),
        Returns(Session.failure),
        Returns(Datagram.failure),
        Returns(Datagram.alerts),
        Returns(QuicHandshake.failure),
    }) |T| try std.testing.expect(comptime holdsNoBytes(T));
    // What the check refuses: anything that points at or holds bytes.
    try std.testing.expect(!holdsNoBytes(struct { reason: ?[]const u8 }));
    try std.testing.expect(!holdsNoBytes(struct { secret: [32]u8 }));
    try std.testing.expect(!holdsNoBytes(union(enum) { line: []const u8 }));
}

/// Keeps a copy of every block freed through it, for a search once the owners are released. It
/// refuses to shrink or move a block in place, so every byte an owner gives up passes `free`, and
/// hands out every byte zeroed, so a block holds only what its owner wrote, never what an earlier
/// owner left in the memory beneath it. Freed blocks are kept, filled, until the end: nothing
/// reuses them, and a write after release, which the copy would miss, shows in the fill.
const Graveyard = struct {
    child: std.mem.Allocator,
    buried: std.ArrayList(u8) = .empty,
    graves: std.ArrayList(Grave) = .empty,
    const Grave = struct { memory: []u8, alignment: std.mem.Alignment };
    const fill = 0x5c;

    fn allocator(self: *Graveyard) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn deinit(self: *Graveyard) void {
        std.crypto.secureZero(u8, self.buried.items);
        self.buried.deinit(self.child);
        for (self.graves.items) |grave| self.child.rawFree(grave.memory, grave.alignment, @returnAddress());
        self.graves.deinit(self.child);
    }

    /// No released block was written after its release.
    fn expectUntouched(self: *const Graveyard) !void {
        for (self.graves.items) |grave| if (std.mem.findNone(u8, grave.memory, &.{fill}) != null) return error.WrittenAfterRelease;
    }

    fn alloc(context: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *Graveyard = @ptrCast(@alignCast(context));
        const memory = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        @memset(memory[0..len], 0);
        return memory;
    }

    fn resize(context: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *Graveyard = @ptrCast(@alignCast(context));
        if (new_len < memory.len or !self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        @memset(memory.ptr[memory.len..new_len], 0);
        return true;
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(context: *anyopaque, memory: []u8, alignment: std.mem.Alignment, _: usize) void {
        const self: *Graveyard = @ptrCast(@alignCast(context));
        self.buried.appendSlice(self.child, memory) catch @panic("the graveyard is out of memory");
        @memset(memory, fill);
        self.graves.append(self.child, .{ .memory = memory, .alignment = alignment }) catch @panic("the graveyard is out of memory");
    }
};

/// An NSS key log sink: the caller's, holding what cloak hands it.
const Lines = struct {
    text: std.ArrayList(u8) = .empty,
    key_log: Connection.KeyLog = .{ .write = write },

    fn write(log: *Connection.KeyLog, _: ?std.Io, line: []const u8) void {
        const self: *Lines = @fieldParentPtr("key_log", log);
        self.text.appendSlice(std.testing.allocator, line) catch @panic("the key log is out of memory");
    }
};

/// The byte strings no released memory may hold.
const Needles = struct {
    const Needle = struct { bytes: [64]u8 = undefined, len: usize };
    list: std.ArrayList(Needle) = .empty,

    fn deinit(self: *Needles) void {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.list.items));
        self.list.deinit(std.testing.allocator);
    }

    /// Copies `bytes` into the list alone: a local would leave them in the stack being searched.
    fn add(self: *Needles, bytes: []const u8) !void {
        const needle = try self.list.addOne(std.testing.allocator);
        needle.* = .{ .len = bytes.len };
        @memcpy(needle.bytes[0..bytes.len], bytes);
    }

    /// A traffic secret with its record key and IV (and DTLS 1.3's sequence number key), and
    /// those of the next three generations a key update makes.
    fn traffic(self: *Needles, prefix: Labels.Prefix, secret: *const [32]u8, key_len: usize) !void {
        var current = secret.*;
        for (0..4) |_| {
            try self.add(&current);
            var key: [32]u8 = undefined;
            try Labels.expandWith(Sha256, prefix, key[0..key_len], &current, "key", "");
            try self.add(key[0..key_len]);
            var iv: [12]u8 = undefined;
            try Labels.expandWith(Sha256, prefix, &iv, &current, "iv", "");
            try self.add(&iv);
            if (prefix == .dtls13) {
                try Labels.expandWith(Sha256, prefix, key[0..key_len], &current, "sn", "");
                try self.add(key[0..key_len]);
            }
            var next: [32]u8 = undefined;
            try Labels.expandWith(Sha256, prefix, &next, &current, "traffic upd", "");
            current = next;
        }
    }

    /// Every secret of NSS key log lines: TLS 1.3's traffic secrets with their keys, the
    /// exporter secret, and TLS 1.2's master secret with its write keys when the server's random
    /// is known (SHA-256 suites).
    fn keyLog(self: *Needles, text: []const u8, prefix: Labels.Prefix, key_len: usize, server_random: ?*const [32]u8) !void {
        var lines = std.mem.tokenizeScalar(u8, text, '\n');
        while (lines.next()) |line| {
            var fields = std.mem.tokenizeScalar(u8, line, ' ');
            const label = fields.next().?;
            const random_hex = fields.next().?;
            var buffer: [48]u8 = undefined;
            const secret = try std.fmt.hexToBytes(&buffer, fields.next().?);
            if (std.mem.eql(u8, label, "CLIENT_RANDOM")) {
                try self.add(secret);
                const random = server_random orelse continue;
                var client_random: [32]u8 = undefined;
                _ = try std.fmt.hexToBytes(&client_random, random_hex);
                var block: [64]u8 = undefined;
                Prf.keyBlock(Sha256, block[0 .. 2 * key_len], secret[0..48], random, &client_random);
                try self.add(block[0..key_len]);
                try self.add(block[key_len .. 2 * key_len]);
            } else if (std.mem.endsWith(u8, label, "TRAFFIC_SECRET") or std.mem.endsWith(u8, label, "TRAFFIC_SECRET_0")) {
                try self.traffic(prefix, secret[0..32], key_len);
            } else try self.add(secret);
        }
    }

    fn expectAbsent(self: *const Needles, memory: []const u8, where: []const u8) !void {
        for (self.list.items, 0..) |needle, i| {
            if (std.mem.find(u8, memory, needle.bytes[0..needle.len])) |at| {
                // The bytes before it tell whose copy it is: the fields of the struct that held it.
                std.debug.print("\nneedle {d} ({d} bytes) left in {s} at {d}, after {x}\n", .{ i, needle.len, where, at, memory[at - @min(at, 16) .. at] });
                return error.SecretLeft;
            }
        }
    }
};

/// Released memory is searched only in the builds that ship (the ReleaseFast tier): with runtime
/// safety on, `Allocator.free` and `self.* = undefined` overwrite it before the allocator sees it,
/// so it would show nothing of what an owner left. The stack is searched in every build. This
/// test is in the root module, whose mode std and cloak take.
const heap_searched = !builtin.optimize.runtimeSafety();

/// The stack below a caller's frame as the calls it made left it: a frame at the depth of those
/// calls overlays theirs. What no owner names (by-value arguments and results, std's key
/// schedules and hash states, spills) is erased by the scrubbed kernels, so no secret may remain.
/// The buffer is taken before the calls, so taking it overwrites nothing of theirs, and the
/// window is zeroed then: a test runner's worker runs its tests one after another on one stack,
/// so what an earlier test left below this frame is no secret these calls left.
const Stack = struct {
    const window = 512 * 1024;
    /// Past the window, the frame `capture` takes beside it.
    const margin = 64 * 1024;
    bytes: *[window]u8,

    /// Inline, so the window is zeroed from the caller's frame, where `capture` reads it from.
    inline fn init() !Stack {
        const bytes = try std.heap.page_allocator.create([window]u8);
        aegis.secret.scrubStack(window + margin);
        return .{ .bytes = bytes };
    }

    fn deinit(self: *Stack) void {
        std.crypto.secureZero(u8, self.bytes);
        std.heap.page_allocator.destroy(self.bytes);
    }

    noinline fn capture(self: *Stack) void {
        var below: [window]u8 = undefined;
        // The window's bytes are whatever the returned calls wrote: the compiler must read them.
        asm volatile (""
            :
            : [below] "r" (&below),
            : .{ .memory = true });
        @memcpy(self.bytes, &below);
    }
};

/// Where a stream connection's caller lets both ends go.
const Cut = enum { created, server_flight, client_flight, connected, updated, closed, tampered };

fn flipLast(bytes: []u8) void {
    bytes[bytes.len - 1] ^= 1;
}

/// A cloak client and server, released at `cut`: both connections, their credentials and the
/// harness itself come from the graveyard. Neither the stack nor released memory holds a secret.
fn releaseStream(options: Duo.Options, cut: Cut, key_len: usize) !void {
    var stack: Stack = try .init();
    defer stack.deinit();
    var grave: Graveyard = .{ .child = std.testing.allocator };
    defer grave.deinit();
    var logs: [2]Lines = .{ .{}, .{} };
    defer for (&logs) |*lines| lines.text.deinit(std.testing.allocator);
    var with_logs = options;
    with_logs.client_key_log = &logs[0].key_log;
    with_logs.server_key_log = &logs[1].key_log;
    var server_random: ?[32]u8 = null;
    {
        const duo = try Duo.init(grave.allocator(), with_logs);
        defer duo.deinit();
        script: {
            if (cut == .created) break :script;
            try duo.handshakeUntilServerFlight();
            server_random = duo.server.output()[11..43].*;
            if (cut == .server_flight) break :script;
            try duo.deliverServer();
            if (cut == .client_flight) break :script;
            try duo.handshake();
            if (cut == .connected) break :script;
            if (cut == .tampered) {
                _ = try duo.client.send("ping");
                if (duo.deliverEdited(&flipLast)) |_| return error.TamperedRecordTaken else |_| {}
                try std.testing.expect(duo.server.diagnostics().reason != null);
                break :script;
            }
            var buffer: [16]u8 = undefined;
            _ = try duo.echo(&duo.client, &duo.server, "ping", &buffer);
            _ = try duo.echo(&duo.server, &duo.client, "pong", &buffer);
            if (options.client_max == .tls13) {
                try duo.client.keyUpdate(true);
                try duo.pump();
                try duo.server.keyUpdate(false);
                try duo.pump();
                _ = try duo.echo(&duo.client, &duo.server, "ping", &buffer);
                _ = try duo.echo(&duo.server, &duo.client, "pong", &buffer);
            }
            if (cut == .updated) break :script;
            try duo.client.finish();
            try duo.pump();
            try duo.server.finish();
            try duo.pump();
        }
    }
    stack.capture();
    var needles: Needles = .{};
    defer needles.deinit();
    for (&logs) |*lines| try needles.keyLog(lines.text.items, .tls13, key_len, if (server_random) |*random| random else null);
    if (cut != .created and cut != .server_flight) try std.testing.expect(needles.list.items.len != 0);
    try needles.add(pki.p256_secret[0..32]);
    if (options.client_cert) try needles.add(pki.client_secret[0..32]);
    try needles.expectAbsent(stack.bytes, "the stack");
    if (heap_searched) try needles.expectAbsent(grave.buried.items, "released memory");
    try grave.expectUntouched();
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (streams: both ends released at every cut, TLS 1.3 and 1.2, leave no secret on the stack or in released memory)" {
    const configs = [_]struct { options: Duo.Options, key_len: usize }{
        .{ .options = .{ .client_suites = &.{.aes_128_gcm_sha256}, .client_auth = .required, .client_cert = true }, .key_len = 16 },
        .{ .options = .{ .client_suites = &.{.chacha20_poly1305_sha256} }, .key_len = 32 },
        .{ .options = .{ .client_max = .tls12, .client_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .client_auth = .required, .client_cert = true }, .key_len = 16 },
    };
    for (configs) |config| {
        for (std.enums.values(Cut)) |cut| releaseStream(config.options, cut, config.key_len) catch |err| {
            std.debug.print("\n{t} released at {t}: {t}\n", .{ config.options.client_suites[0], cut, err });
            return err;
        };
    }
}

/// What `end` exports from: TLS 1.3's exporter secret, TLS 1.2's master secret.
fn exportedFrom(end: *const Connection) []const u8 {
    return switch (end.hs.state) {
        inline else => |machine| if (machine.tls12) |secrets| secrets.master.expose() else switch (machine.keys.?) {
            inline else => |*keys| keys.schedule.exporter.expose(),
        },
    };
}

test "a stream's exporter secret is erased as either half fails, and no export follows, both roles and versions" {
    const gpa = std.testing.allocator;
    for ([_]suites.Version{ .tls13, .tls12 }) |version| for (std.enums.values(Duo.Half)) |half| {
        const duo = try Duo.init(gpa, .{ .client_max = version });
        defer duo.deinit();
        try duo.handshake();
        for ([_]*Connection{ &duo.client, &duo.server }) |end| {
            try expect.equal(version, end.info().?.version);
            var out: [32]u8 = undefined;
            try end.exportKeyingMaterial(&out, "EXPORTER-test", "");
            try std.testing.expect(!std.mem.allEqual(u8, exportedFrom(end), 0));
            try Duo.failHalf(end, half);
            try std.testing.expect(std.mem.allEqual(u8, exportedFrom(end), 0));
            try expect.failure(error.WrongPhase, end.exportKeyingMaterial(&out, "EXPORTER-test", ""));
        }
    };
}

/// Copies of `secret` over the stack below the caller's frame, past the window a release below it
/// reads: what an earlier test of a worker's could have left there.
noinline fn plant(secret: *const [32]u8) void {
    var below: [Stack.window + 2 * Stack.margin]u8 = undefined;
    for (0..below.len / secret.len) |i| below[i * secret.len ..][0..secret.len].* = secret.*;
    asm volatile (""
        :
        : [below] "r" (&below),
        : .{ .memory = true });
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (streams: a key an earlier call left on the stack is not one the release left)" {
    plant(pki.p256_secret[0..32]);
    defer aegis.secret.scrubStack(Stack.window + 2 * Stack.margin);
    try releaseStream(.{ .client_suites = &.{.aes_128_gcm_sha256} }, .created, 16);
}

/// The keys of every epoch `dtls` holds: record keys, DTLS 1.3's sequence number keys and
/// traffic secrets, and full IVs (TLS 1.2 GCM's four-byte salt is too short to search for).
fn epochNeedles(needles: *Needles, dtls: *const Datagram) !void {
    for ([_]*const [3]?@import("dtls/Record.zig").Epoch{ &dtls.readers, &dtls.writers }) |slots| for (slots) |*slot| if (slot.*) |*epoch| {
        const key_len = epoch.cipher.keyLength();
        try needles.add(epoch.key.expose()[0..key_len]);
        if (epoch.version == .dtls13) {
            try needles.add(epoch.iv.expose());
            try needles.add(epoch.sn.expose()[0..key_len]);
            try needles.add(epoch.traffic.expose()[0..32]);
        } else if (epoch.cipher.fixedIvLength12() == 12) try needles.add(epoch.iv.expose());
    };
}

/// A DTLS client and server with client certificates, both released after `step` steps of the
/// handshake, or once connected, after an exchange each way: both ends, their credentials and the
/// harness come from the graveyard. Neither the stack nor released memory holds a secret. Whether
/// the run had steps left.
fn releaseDatagram(options: DatagramPair.Options, step: usize) !bool {
    var stack: Stack = try .init();
    defer stack.deinit();
    var grave: Graveyard = .{ .child = std.testing.allocator };
    defer grave.deinit();
    var logs: [2]Lines = .{ .{}, .{} };
    defer for (&logs) |*lines| lines.text.deinit(std.testing.allocator);
    var with_logs = options;
    with_logs.mutual = true;
    with_logs.client_key_log = &logs[0].key_log;
    with_logs.server_key_log = &logs[1].key_log;
    var needles: Needles = .{};
    defer needles.deinit();
    var more = true;
    {
        const pair = try DatagramPair.init(grave.allocator(), with_logs);
        defer pair.deinit();
        for (0..step) |_| if (!try pair.step()) break;
        if (!try pair.step()) {
            try pair.run();
            try pair.exchange(&pair.client, "ping");
            try pair.exchange(&pair.server, "pong");
            more = false;
        }
        try epochNeedles(&needles, &pair.client.dtls);
        if (pair.server_ready) try epochNeedles(&needles, &pair.server.dtls);
    }
    stack.capture();
    const prefix: Labels.Prefix = if (options.client_max == .tls13) .dtls13 else .tls13;
    for (&logs) |*lines| try needles.keyLog(lines.text.items, prefix, 16, null);
    try needles.add(pki.p256_secret[0..32]);
    try needles.add(pki.client_secret[0..32]);
    needles.expectAbsent(stack.bytes, "the stack") catch |err| {
        std.debug.print("\nDTLS {t} after step {d}\n", .{ options.client_max, step });
        return err;
    };
    if (heap_searched) needles.expectAbsent(grave.buried.items, "released memory") catch |err| {
        std.debug.print("\nDTLS {t} released after step {d}\n", .{ options.client_max, step });
        return err;
    };
    try grave.expectUntouched();
    return more;
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (DTLS 1.3: both ends released after every step leave no secret on the stack or in released memory)" {
    var step: usize = 0;
    while (try releaseDatagram(.{ .client_min = .tls13, .client_suites = &.{.aes_128_gcm_sha256}, .server_suites = &.{.aes_128_gcm_sha256} }, step)) step += 1;
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (DTLS 1.2: both ends released after every step leave no secret on the stack or in released memory)" {
    var step: usize = 0;
    while (try releaseDatagram(.{ .client_max = .tls12, .client_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256}, .server_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256} }, step)) step += 1;
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (QUIC: both handshakes released after every step leave no secret on the stack or in released memory)" {
    var step: usize = 0;
    while (try releaseQuic(.{ .mutual = true }, step)) step += 1;
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (QUIC early data: both handshakes released after every step leave no secret, the early one among them, on the stack or in released memory)" {
    const gpa = std.testing.allocator;
    const later = pki.time + 100;
    var step: usize = 0;
    var more = true;
    while (more) : (step += 1) {
        var cache = try SessionCache.init(gpa, .{});
        defer cache.deinit();
        var keys = try TicketKeys.init(gpa, .{});
        defer keys.deinit();
        try keys.rotate(&@as([32]u8, @splat(0x44)), certificates.types.RealSeconds.fromRaw(pki.time).toTimestamp());
        var guard = try ReplayGuard.init(gpa, .{ .max_entries = .fromRaw(16) }, &@as([32]u8, @splat(0x45)), certificates.types.RealSeconds.fromRaw(pki.time).toTimestamp());
        defer guard.deinit();
        const first = try QuicLoop(.aes_128_gcm_sha256).init(gpa, .{ .cache = &cache, .tickets = &keys, .guard = &guard, .client_remembers = "limits" });
        {
            defer first.deinit();
            try first.run();
        }
        more = try releaseQuic(.{ .seed = 2, .time = later, .cache = &cache, .tickets = &keys, .guard = &guard, .client_remembers = "limits" }, step);
    }
}

/// Both ends of a QUIC handshake released `step` steps in: neither the stack nor released memory holds
/// a secret either was given. Whether the run had steps left.
fn releaseQuic(options: QuicOptions, step: usize) !bool {
    var stack: Stack = try .init();
    defer stack.deinit();
    var grave: Graveyard = .{ .child = std.testing.allocator };
    defer grave.deinit();
    var needles: Needles = .{};
    defer needles.deinit();
    var more = true;
    {
        var buried = options;
        buried.handshake_gpa = grave.allocator();
        const pair = try QuicLoop(.aes_128_gcm_sha256).init(std.testing.allocator, buried);
        defer pair.deinit();
        for (0..step) |_| if (!try pair.step()) break;
        more = try pair.step();
        for ([_]*const @TypeOf(pair.client){ &pair.client, &pair.server }) |side| {
            for (side.secrets.items) |*secret| try needles.add(secret.bytes[0..secret.len]);
        }
        // The last run held the early secret too.
        if (!more and options.guard != null) try std.testing.expect(pair.server.secretOf(.early, .read) != null);
    }
    stack.capture();
    try needles.add(pki.p256_secret[0..32]);
    try needles.add(pki.client_secret[0..32]);
    needles.expectAbsent(stack.bytes, "the stack") catch |err| {
        std.debug.print("\nQUIC after step {d}\n", .{step});
        return err;
    };
    if (heap_searched) needles.expectAbsent(grave.buried.items, "released memory") catch |err| {
        std.debug.print("\nQUIC released after step {d}\n", .{step});
        return err;
    };
    try grave.expectUntouched();
    return more;
}

/// What a key expands to, sixteen bytes at a time: AES's round keys, GHASH's powers, ChaCha20's key.
fn addExpanded(needles: *Needles, bytes: []const u8) !void {
    var at: usize = 0;
    while (at + 16 <= bytes.len) : (at += 16) {
        const piece = bytes[at..][0..16];
        // One byte over and over, as a few pieces of AES's bitsliced round keys are, is in any erased memory too.
        if (!std.mem.allEqual(u8, piece, piece[0])) try needles.add(piece);
    }
}

fn addPacketKeys(needles: *Needles, keys: *const PacketKeys) !void {
    switch (keys.state) {
        inline else => |*phase, tag| {
            try needles.add(phase.secret.expose());
            try needles.add(phase.iv.expose());
            try addExpanded(needles, std.mem.asBytes(phase.header.expose()));
            const kept = phase.packet.expose();
            switch (tag) {
                .aes_128_gcm_sha256, .aes_256_gcm_sha384 => {
                    try addExpanded(needles, std.mem.asBytes(&kept.aes));
                    try addExpanded(needles, std.mem.asBytes(&kept.hash.hx));
                },
                .chacha20_poly1305_sha256, .aes_128_ccm_sha256 => try addExpanded(needles, std.mem.asBytes(kept)),
            }
        },
    }
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (QUIC packets: keys made, used one packet and a run at a time, followed and released leave none of what they expand to on the stack or in released memory, every suite)" {
    inline for (comptime std.enums.values(PacketKeys.Suite)) |suite| {
        var stack: Stack = try .init();
        defer stack.deinit();
        var grave: Graveyard = .{ .child = std.testing.allocator };
        defer grave.deinit();
        var needles: Needles = .{};
        defer needles.deinit();
        {
            const gpa = grave.allocator();
            const phases = try gpa.create([2]PacketKeys);
            defer gpa.destroy(phases);
            const secret: [suites.Hash(suite).digest_length]u8 = @splat(0x9d);
            phases[0].init(.v1, suite, &secret);
            defer phases[0].deinit();
            phases[0].next(&phases[1]);
            defer phases[1].deinit();
            for (phases) |*keys| {
                var packets: [3][64 + PacketKeys.tag_length]u8 = @splat(@splat(0x21));
                var sealings: [packets.len]PacketKeys.Sealing = undefined;
                var openings: [packets.len]PacketKeys.Opening = undefined;
                var samples: [packets.len]*const [PacketKeys.sample_length]u8 = undefined;
                for (&packets, &sealings, &openings, &samples, 0..) |*packet, *sealing, *opening, *sample, number| {
                    // Below 3.
                    sealing.* = .{ .number = @intCast(number), .header = "header", .payload = packet[0..64], .tag = packet[64..] };
                    opening.* = .{ .number = sealing.number, .header = "header", .sealed = packet };
                    sample.* = packet[0..PacketKeys.sample_length];
                }
                keys.sealRun(sealings[0..2]);
                keys.seal(sealings[2]);
                var masks: [packets.len][PacketKeys.mask_length]u8 = undefined;
                keys.maskRun(&samples, &masks);
                std.mem.doNotOptimizeAway(keys.mask(samples[0]));
                // One of the run is refused.
                packets[1][0] ^= 1;
                var plain: [2]?[]u8 = @splat(null);
                keys.openRun(openings[0..2], &plain);
                try std.testing.expect(plain[0] != null);
                try std.testing.expect(plain[1] == null);
                _ = try keys.open(openings[2]);
            }
            stack.capture();
            for (phases) |*keys| try addPacketKeys(&needles, keys);
        }
        needles.expectAbsent(stack.bytes, "the stack") catch |err| {
            std.debug.print("\nQUIC packets {t}\n", .{suite});
            return err;
        };
        if (heap_searched) needles.expectAbsent(grave.buried.items, "released memory") catch |err| {
            std.debug.print("\nQUIC packets {t}\n", .{suite});
            return err;
        };
        try grave.expectUntouched();
    }
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (HPKE: an ECH context's sealing and opening leave neither its key nor its nonce on the stack, every AEAD)" {
    inline for (.{ Hpke.Aead.aes_128_gcm, Hpke.Aead.aes_256_gcm, Hpke.Aead.chacha20_poly1305 }) |aead| {
        var stack: Stack = try .init();
        defer stack.deinit();
        const suite: Hpke.Suite = .{ .kdf = .hkdf_sha256, .aead = aead };
        var recipient_pair = Hpke.deriveKeyPair("the recipient's key pair, F93");
        defer recipient_pair.deinit();
        var enc: [Hpke.enc_length]u8 = undefined;
        var sender: Hpke.Context = undefined;
        try Hpke.setupSender(&sender, suite, &recipient_pair.public, "info", "the sender's ephemeral key, F93", &enc);
        defer sender.deinit();
        var recipient: Hpke.Context = undefined;
        try Hpke.setupRecipient(&recipient, suite, &enc, recipient_pair.secret.expose(), "info");
        defer recipient.deinit();
        var sealed: [64 + Hpke.tag_length]u8 = undefined;
        var opened: [64]u8 = undefined;
        for (0..3) |_| {
            try sender.seal(&sealed, "aad", &@as([64]u8, @splat(3)));
            try recipient.open(&opened, "aad", &sealed);
        }
        stack.capture();
        var needles: Needles = .{};
        defer needles.deinit();
        const key_len = if (aead == .aes_128_gcm) 16 else 32;
        for ([_]*const Hpke.Context{ &sender, &recipient }) |context| {
            try needles.add(context.key.expose()[0..key_len]);
            try needles.add(context.base_nonce.expose());
        }
        needles.expectAbsent(stack.bytes, "the stack") catch |err| {
            std.debug.print("\nHPKE {t}\n", .{aead});
            return err;
        };
    }
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (ECH: a server key made, shared, refused and released leaves its secret neither on the stack nor in released memory)" {
    const Ech = @import("handshake/Ech.zig");
    var stack: Stack = try .init();
    defer stack.deinit();
    var grave: Graveyard = .{ .child = std.testing.allocator };
    defer grave.deinit();
    var needles: Needles = .{};
    defer needles.deinit();
    var pair = Hpke.deriveKeyPair(&(@as([32]u8, @splat(9))));
    defer pair.deinit();
    try needles.add(pair.secret.expose());
    var config_buf: [128]u8 = undefined;
    const config = try Ech.writeConfig(&config_buf, .{ .id = 7, .public_key = pair.public, .public_name = "public.example" });
    aegis.secret.scrubStack(Stack.window + Stack.margin);
    {
        const key = try Ech.Key.init(grave.allocator(), config, pair.secret.expose());
        defer key.deinit();
        const shared = key.retain();
        defer shared.deinit();
        // The last byte of the public name: another config, and still one of this secret.
        config[config.len - 3] ^= 0x01;
        const renamed = try Ech.Key.init(grave.allocator(), config, pair.secret.expose());
        defer renamed.deinit();
        // The public key's first byte, after the versions, lengths, id and KEM: not this secret's.
        config[9] ^= 0x01;
        try std.testing.expectError(error.InvalidConfig, Ech.Key.init(grave.allocator(), config, pair.secret.expose()));
    }
    stack.capture();
    try needles.expectAbsent(stack.bytes, "the stack");
    if (heap_searched) try needles.expectAbsent(grave.buried.items, "released memory");
    try grave.expectUntouched();
}

test "F93 catalogue_secret_diagnostics_and_release_campaign (ECH: opening a hello and releasing both ends leave neither side's context on the stack or in released memory)" {
    const Ech = @import("handshake/Ech.zig");
    const ClientHello = @import("handshake/ClientHello.zig");
    const EchKeys = @import("../testing/EchKeys.zig");
    var stack: Stack = try .init();
    defer stack.deinit();
    var keys: EchKeys = undefined;
    try keys.init(9, 7, "public.example");
    defer keys.deinit();
    const options: Duo.Options = .{ .client_ech = .{ .config_list = keys.list }, .server_ech = &.{keys.key()} };
    // The keys' configuration names AES-128-GCM.
    const key_len = 16;
    {
        // A context is made where its caller keeps it, so nothing below that frame holds it.
        const gpa = std.testing.allocator;
        const duo = try Duo.init(gpa, options);
        defer duo.deinit();
        try duo.serveClient();
        const record = duo.client.output();
        const message = record[5..][0..std.mem.readInt(u16, record[3..5], .big)];
        const hello = try ClientHello.parse(message, .stream);
        const offer = (try Ech.parseOffer(hello.ech.?)).outer;
        var context: Hpke.Context = undefined;
        aegis.secret.scrubStack(Stack.window + Stack.margin);
        var inner = (try Ech.open(gpa, options.server_ech, message, offer, offer.enc, 0, .stream, &context)).?;
        stack.capture();
        inner.deinit(gpa);
        defer context.deinit();
        var needles: Needles = .{};
        defer needles.deinit();
        try needles.add(context.key.expose()[0..key_len]);
        try needles.add(context.base_nonce.expose());
        try needles.expectAbsent(stack.bytes, "the stack");
    }
    aegis.secret.scrubStack(Stack.window + Stack.margin);
    var grave: Graveyard = .{ .child = std.testing.allocator };
    defer grave.deinit();
    // The contexts' keys and nonces, copied while the server's flight waits: both ends hold theirs.
    const Held = struct { key: [32]u8, base_nonce: [12]u8 };
    const held = try std.testing.allocator.create([2]Held);
    defer std.testing.allocator.destroy(held);
    defer std.crypto.secureZero(u8, std.mem.asBytes(held));
    {
        const duo = try Duo.init(grave.allocator(), options);
        defer duo.deinit();
        try duo.handshakeUntilServerFlight();
        for (held, [_]*const Hpke.Context{ &duo.client.hs.state.client.scratch.?.ech.context.?, &duo.server.hs.state.server.scratch.?.ech.context.? }) |*to, context| {
            @memcpy(&to.key, context.key.expose());
            @memcpy(&to.base_nonce, context.base_nonce.expose());
        }
        try duo.handshake();
        try std.testing.expect(duo.client.info().?.ech_accepted and duo.server.info().?.ech_accepted);
    }
    stack.capture();
    var needles: Needles = .{};
    defer needles.deinit();
    for (held) |*one| {
        try needles.add(one.key[0..key_len]);
        try needles.add(&one.base_nonce);
    }
    try needles.expectAbsent(stack.bytes, "the stack");
    if (heap_searched) try needles.expectAbsent(grave.buried.items, "released memory");
    try grave.expectUntouched();
}
