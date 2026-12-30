//! A client's resumption cache: tickets from servers, kept by a key that binds everything the
//! session's authority depended on (the caller's namespace, the server name and reference
//! identity, ALPN, transport, verification policy and trust generation, the client identity).
//! A connection takes at most one ticket and uses it once: a ticket is a bearer token that links
//! connections, so it is never offered twice. Bounded by entries, bytes and tickets per key, with
//! expiry; one lock covers bounded sections, and allocation and erasure happen outside it.
//! There is no process-global cache. `save` and `load` carry one from a run to the next as bytes the
//! caller stores (docs/design.md, Sessions kept across runs).
const std = @import("std");
const bound = @import("../../limit.zig");
const aegis = @import("aegis");
const types = @import("../../types.zig");
const suites = @import("../crypto/Suite.zig");
const Group = @import("../crypto/Group.zig").Group;
const Kernels = @import("../crypto/Kernels.zig");
const Reader = @import("../../wire/Reader.zig");
const Ticket = @import("Ticket.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Options = struct {
    /// Tickets kept across every key.
    max_entries: types.Limit(.max_entries) = .fromRaw(256),
    /// Bytes of tickets and their records across every key.
    max_bytes: aegis.units.Bytes(usize) = .literal("1MiB"),
    /// Tickets kept for one key; the oldest goes first.
    per_key: types.Limit(.per_key) = .fromRaw(4),
};

/// The longest ticket kept; a server sending a longer one gets no resumption.
pub const max_ticket = 16 * 1024;

/// An application protocol's name.
pub const Protocol = aegis.bounded.Array(u8, 255);

/// What a client keeps with a QUIC session whose server permits early data (RFC 9001 section 4.6).
pub const Early = struct {
    /// The connection the ticket came on, by the number `begin` gave it: `remember` finds it by that.
    connection: u64,
    /// The protocol the session spoke, which its early data speaks too.
    alpn: Protocol,
    /// The caller's bytes: what the server had promised. While they are empty no early data goes out.
    remembered: Ticket.Remembered,
};

/// One ticket and what the client knows of its session.
pub const Entry = struct {
    key: [32]u8,
    sequence: u64 = 0,
    ticket: []u8,
    /// A TLS 1.3 ticket carries a PSK of its suite's hash; a TLS 1.2 one the master secret.
    version: suites.Version,
    suite: suites.Suite,
    secret: aegis.Secret([48]u8),
    /// TLS 1.2: the key exchange group of the session's full handshake.
    group: Group = .x25519,
    /// TLS 1.3: the ticket age obfuscator.
    age_add: u32,
    /// When it was received, in milliseconds of the calendar clock, for the ticket age.
    received_ms: i64,
    /// Seconds: when it may no longer be offered; when its session's full handshake ran; when the
    /// server's authentication of that handshake expires.
    expires: i64,
    origin: i64,
    auth_expires: i64,
    /// The server was authenticated under the key's verification policy.
    authenticated: bool,
    /// The index, in the policy's pins, of the raw public key (RFC 7250) the server proved.
    pin: ?u16 = null,
    /// The key names nothing that only this process knows, so that another run can find the
    /// session: `save` writes no other.
    lasting: bool = false,
    /// What its early data takes; null when the server permits none, or the client asked for none.
    /// Its own allocation, so that other tickets do without its room.
    early: ?*Early = null,
    /// Private: the entry's bytes in the cache's byte budget, held while a slot holds it.
    charge: Bytes.Reservation = undefined,

    pub fn secretBytes(entry: *const Entry) []const u8 {
        return entry.secret.expose()[0..switch (entry.version) {
            .tls13 => suites.digestLength(entry.suite.tls13().?),
            .tls12 => 48,
        }];
    }
};

/// A ticket taken from the cache for one connection. Release it once the hello is answered.
pub const Taken = struct {
    cache: *SessionCache,
    entry: *Entry,

    pub fn release(taken: *Taken) void {
        taken.cache.free(taken.entry);
        taken.* = undefined;
    }
};

const SessionCache = @This();

const Bytes = aegis.bounded.Budget(usize);

const Table = struct {
    slots: []?*Entry,
    /// Bytes of the entries in slots, each charged by its own reservation.
    bytes: Bytes,
    sequence: u64 = 0,
    /// The last connection's number.
    connections: u64 = 0,
};

gpa: std.mem.Allocator,
options: Options,
table: aegis.Guarded(Table),

pub const InitError = std.mem.Allocator.Error || error{InvalidOptions};

/// An empty cache; keep it at a stable address while connections use it.
pub fn init(gpa: std.mem.Allocator, options: Options) InitError!SessionCache {
    @setRuntimeSafety(true);
    if (bound.none(options.max_entries) or bound.above(options.max_entries, 1 << 20) or bound.none(options.per_key) or bound.above(options.per_key, 16) or bound.below(options.max_bytes, @sizeOf(Entry) + 64)) return error.InvalidOptions;
    const slots = try gpa.alloc(?*Entry, options.max_entries.raw());
    @memset(slots, null);
    return .{ .gpa = gpa, .options = options, .table = .init(.{ .slots = slots, .bytes = .init(options.max_bytes.raw()) }) };
}

/// Erases every ticket. No connection may be using the cache.
pub fn deinit(self: *SessionCache) void {
    @setRuntimeSafety(true);
    const table = self.table.teardown();
    for (table.slots) |*slot| if (slot.*) |entry| {
        self.free(entry);
        slot.* = null;
    };
    self.gpa.free(table.slots);
    self.* = undefined;
}

/// Forgets every ticket, as when trust or policy changed under keys that cannot show it.
pub fn clear(self: *SessionCache) void {
    @setRuntimeSafety(true);
    var dropped: [64]?*Entry = @splat(null);
    while (true) {
        var n: usize = 0;
        {
            var guard = self.table.acquire();
            defer guard.deinit();
            const table = guard.value();
            for (table.slots) |*slot| if (slot.*) |entry| {
                if (n == dropped.len) break;
                dropped[n] = entry;
                n += 1;
                entry.charge.release();
                slot.* = null;
            };
        }
        for (dropped[0..n]) |entry| self.free(entry.?);
        if (n < dropped.len) return;
    }
}

/// A number for a connection whose tickets may permit early data, for `Early.connection`. None is
/// zero, which is what loaded sessions have.
pub fn begin(self: *SessionCache) u64 {
    var guard = self.table.acquire();
    defer guard.deinit();
    const table = guard.value();
    table.connections += 1; // a u64 counts more connections than are ever made
    return table.connections;
}

/// Keeps `bytes` with every session of `connection` that permits early data and has not been taken,
/// in place of those it had.
pub fn remember(self: *SessionCache, connection: u64, bytes: *const Ticket.Remembered) void {
    @setRuntimeSafety(true);
    var guard = self.table.acquire();
    defer guard.deinit();
    for (guard.value().slots) |slot| {
        const entry = slot orelse continue;
        const early = entry.early orelse continue;
        if (early.connection == connection) early.remembered = bytes.*;
    }
}

/// Tickets held now.
pub fn count(self: *SessionCache) usize {
    var guard = self.table.acquire();
    defer guard.deinit();
    var n: usize = 0;
    for (guard.value().slots) |slot| n += @intFromBool(slot != null);
    return n;
}

/// The most entries one ticket displaces: each gives back at least its record and a byte of
/// ticket towards the longest ticket's cost; then the key's oldest and the last slot's.
const max_displaced = (@sizeOf(Entry) + @sizeOf(Early) + max_ticket) / (@sizeOf(Entry) + 1) + 3;

fn cost(entry: *const Entry) usize {
    return @sizeOf(Entry) + entry.ticket.len + (if (entry.early != null) @as(usize, @sizeOf(Early)) else 0);
}

fn free(self: *SessionCache, entry: *Entry) void {
    @setRuntimeSafety(true);
    // The secret is the entry's one: the ticket is the server's ciphertext, sent in the clear, and
    // the rest is its key and times.
    entry.secret.deinit();
    if (entry.early) |early| self.gpa.destroy(early);
    self.gpa.free(entry.ticket);
    self.gpa.destroy(entry);
}

/// Takes the newest ticket of `version` for `key` that has not expired at `now` (seconds),
/// removing it. Expired tickets met on the way are dropped.
pub fn take(self: *SessionCache, key: *const [32]u8, version: suites.Version, now: i64) ?Taken {
    @setRuntimeSafety(true);
    var expired: [16]?*Entry = @splat(null);
    var expired_count: usize = 0;
    var found: ?*Entry = null;
    {
        var guard = self.table.acquire();
        defer guard.deinit();
        const table = guard.value();
        var best: ?usize = null;
        for (table.slots, 0..) |*slot, i| {
            const entry = slot.* orelse continue;
            if (!std.mem.eql(u8, &entry.key, key)) continue;
            if (entry.expires <= now) {
                if (expired_count < expired.len) {
                    expired[expired_count] = entry;
                    expired_count += 1;
                    entry.charge.release();
                    slot.* = null;
                }
                continue;
            }
            if (entry.version != version) continue;
            if (best == null or table.slots[best.?].?.sequence < entry.sequence) best = i;
        }
        if (best) |i| {
            found = table.slots[i];
            found.?.charge.release();
            table.slots[i] = null;
        }
    }
    for (expired[0..expired_count]) |entry| self.free(entry.?);
    return .{ .cache = self, .entry = found orelse return null };
}

/// What `store` copies in; the ticket and PSK are copied, the caller keeps its own.
pub const Fields = struct {
    key: *const [32]u8,
    ticket: []const u8,
    version: suites.Version = .tls13,
    suite: suites.Suite,
    secret: []const u8,
    group: Group = .x25519,
    age_add: u32,
    received_ms: i64,
    expires: i64,
    origin: i64,
    auth_expires: i64,
    authenticated: bool,
    pin: ?u16 = null,
    lasting: bool = false,
    early: ?Early = null,
};

/// Keeps a ticket, displacing the key's oldest past `per_key` and the cache's oldest past
/// the entry or byte bound: whether it was kept. A cache keeps what it can; a ticket empty or
/// longer than `max_ticket`, one larger than the byte bound, or one there is no memory for is
/// not kept, and the next connection makes a full handshake.
pub fn store(self: *SessionCache, fields: Fields) bool {
    @setRuntimeSafety(true);
    if (fields.ticket.len == 0 or fields.ticket.len > max_ticket) return false;
    const entry = self.gpa.create(Entry) catch return false;
    const ticket = self.gpa.dupe(u8, fields.ticket) catch {
        self.gpa.destroy(entry);
        return false;
    };
    const early: ?*Early = if (fields.early) |value| held: {
        const early = self.gpa.create(Early) catch {
            self.gpa.free(ticket);
            self.gpa.destroy(entry);
            return false;
        };
        early.* = value;
        break :held early;
    } else null;
    entry.* = .{
        .key = fields.key.*,
        .ticket = ticket,
        .version = fields.version,
        .suite = fields.suite,
        .group = fields.group,
        .secret = .init(@splat(0)),
        .age_add = fields.age_add,
        .received_ms = fields.received_ms,
        .expires = fields.expires,
        .origin = fields.origin,
        .auth_expires = fields.auth_expires,
        .authenticated = fields.authenticated,
        .pin = fields.pin,
        .lasting = fields.lasting,
        .early = early,
    };
    @memcpy(entry.secret.exposeMut()[0..fields.secret.len], fields.secret);
    if (bound.over(cost(entry), self.options.max_bytes)) {
        self.free(entry);
        return false;
    }
    var displaced: [max_displaced]?*Entry = @splat(null);
    var displaced_count: usize = 0;
    var placed = false;
    placing: {
        var guard = self.table.acquire();
        defer guard.deinit();
        const table = guard.value();
        // A sequence at its end places no more entries: the ticket is not cached.
        if (table.sequence == std.math.maxInt(u64)) break :placing;
        table.sequence += 1;
        entry.sequence = table.sequence;
        // The key's oldest tickets beyond its share, then the cache's oldest beyond its bounds.
        while (true) {
            var same: usize = 0;
            var used: usize = 0;
            var oldest: ?usize = null;
            var oldest_same: ?usize = null;
            for (table.slots, 0..) |slot, i| {
                const held = slot orelse continue;
                used += 1;
                if (oldest == null or table.slots[oldest.?].?.sequence > held.sequence) oldest = i;
                if (std.mem.eql(u8, &held.key, &entry.key)) {
                    same += 1;
                    if (oldest_same == null or table.slots[oldest_same.?].?.sequence > held.sequence) oldest_same = i;
                }
            }
            const victim = if (bound.reached(same, self.options.per_key))
                oldest_same
            else if (used >= table.slots.len or table.bytes.remaining() < cost(entry))
                oldest
            else
                null;
            const i = victim orelse break;
            aegis.assert.invariant(displaced_count < displaced.len, "a ticket's room is made within the entries its cost can take");
            displaced[displaced_count] = table.slots[i];
            displaced_count += 1;
            table.slots[i].?.charge.release();
            table.slots[i] = null;
        }
        for (table.slots) |*slot| if (slot.* == null) {
            entry.charge = table.bytes.reserve(cost(entry)) catch aegis.assert.never("the budget's room was made above, under the same lock");
            slot.* = entry;
            placed = true;
            break;
        };
    }
    for (displaced[0..displaced_count]) |held| self.free(held.?);
    if (!placed) self.free(entry);
    return placed;
}

// The saved form: the magic, the version, when it was written (seconds), how many entries, each
// entry, and the SHA-256 of everything before it. Integers are big-endian. A session with early data
// ends in its protocol, a byte of length before it, and the bytes remembered, two bytes before them.
const magic = "cloaksc\x00";
const form_version: u16 = 2;
const header_length = magic.len + 2 + 8 + 4;
const digest_length = Sha256.digest_length;
/// An entry before its ticket: the key, the sequence, version, suite, group, age obfuscator, four
/// times, flags, pin, secret and the ticket's length.
const record_length = 32 + 8 + 2 + 2 + 2 + 4 + 4 * 8 + 1 + 2 + 48 + 2;

/// An entry's flags in the saved form.
const Flags = packed struct(u8) { authenticated: bool, pinned: bool, early: bool, reserved: u5 = 0 };

/// Fills a slice of the length its caller measured, from its start.
const Fill = struct {
    rest: []u8,

    fn bytes(fill: *Fill, value: []const u8) void {
        @memcpy(fill.rest[0..value.len], value);
        fill.rest = fill.rest[value.len..];
    }

    fn int(fill: *Fill, comptime T: type, value: T) void {
        const len = @divExact(@bitSizeOf(T), 8);
        std.mem.writeInt(T, fill.rest[0..len], value, .big);
        fill.rest = fill.rest[len..];
    }
};

/// Whether `save` writes this entry at `now` (seconds).
fn keeps(entry: *const Entry, now: i64) bool {
    return entry.lasting and entry.expires > now;
}

/// What `save` writes of an entry's early data: nothing while nothing is remembered, since the
/// connection that would say it is gone in the next run.
fn savedEarly(entry: *const Entry) ?*const Early {
    const early = entry.early orelse return null;
    return if (early.remembered.len() == 0) null else early;
}

/// The bytes an entry is written in.
fn savedLength(entry: *const Entry) usize {
    const early: usize = if (savedEarly(entry)) |early| 1 + early.alpn.len() + 2 + early.remembered.len() else 0;
    return record_length + entry.ticket.len + early;
}

/// Writes the live sessions into bytes for `load` in a later run; the cache keeps them. They hold
/// the secrets of those sessions: whoever reads them can take a session over, so they belong where a
/// private key would, in a file only its user reads or encrypted. The caller owns the result, which
/// `deinit` erases.
///
/// Written are the entries not expired at `now` whose settings another process can name: under a
/// trust with a digest (`Verify.Full.trust_digest`, which `Session` gives for a snapshot), a pinned
/// key or no verification. A ticket stored while this runs may be left out.
pub fn save(self: *SessionCache, gpa: std.mem.Allocator, now: std.Io.Timestamp) std.mem.Allocator.Error!aegis.SecretBytes {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    const at = types.RealSeconds.fromTimestampClamped(now, .down).raw();
    var size: usize = header_length + digest_length;
    {
        var guard = self.table.acquire();
        defer guard.deinit();
        // Each entry has its own ticket in memory, so the sum is below what memory holds.
        for (guard.value().slots) |slot| if (slot) |entry| if (keeps(entry, at)) {
            size += savedLength(entry);
        };
    }
    var out = try aegis.SecretBytes.init(gpa, size);
    const room = out.unusedCapacitySlice()[0..size];
    var used: usize = header_length;
    var written: u32 = 0;
    {
        var guard = self.table.acquire();
        defer guard.deinit();
        for (guard.value().slots) |slot| if (slot) |entry| if (keeps(entry, at)) {
            const length = savedLength(entry);
            // Stored, or given more to remember, since the entries were measured.
            if (length > size - digest_length - used) continue;
            writeEntry(room[used..][0..length], entry);
            used += length;
            written += 1; // at most `max_entries`, 2^20
        };
    }
    var header: Fill = .{ .rest = room[0..header_length] };
    header.bytes(magic);
    header.int(u16, form_version);
    header.int(i64, at);
    header.int(u32, written);
    aegis.secret.scrubbed(Kernels.depth, digestInto, .{ room[0..used], room[used..][0..digest_length] });
    out.commit(used + digest_length);
    return out;
}

/// The digest of saved bytes; its state holds some of their secrets until the call's stack is erased.
fn digestInto(content: []const u8, out: *[digest_length]u8) void {
    Sha256.hash(content, out, .{});
}

fn writeEntry(out: []u8, entry: *const Entry) void {
    @setRuntimeSafety(true);
    var fill: Fill = .{ .rest = out };
    fill.bytes(&entry.key);
    fill.int(u64, entry.sequence);
    fill.int(u16, @backingInt(entry.version));
    fill.int(u16, @backingInt(entry.suite));
    fill.int(u16, @backingInt(entry.group));
    fill.int(u32, entry.age_add);
    for ([_]i64{ entry.received_ms, entry.expires, entry.origin, entry.auth_expires }) |time| fill.int(i64, time);
    fill.int(u8, @bitCast(Flags{ .authenticated = entry.authenticated, .pinned = entry.pin != null, .early = savedEarly(entry) != null }));
    fill.int(u16, entry.pin orelse 0);
    // Whole, whatever the suite's length: past it the secret is zeros.
    fill.bytes(entry.secret.expose());
    fill.int(u16, @intCast(entry.ticket.len)); // at most `max_ticket`
    fill.bytes(entry.ticket);
    if (savedEarly(entry)) |early| {
        fill.int(u8, @intCast(early.alpn.len())); // at most 255
        fill.bytes(early.alpn.constItems());
        fill.int(u16, @intCast(early.remembered.len())); // at most `Ticket.max_remembered`
        fill.bytes(early.remembered.constItems());
    }
    aegis.assert.invariant(fill.rest.len == 0, "an entry fills the length measured for it");
}

pub const LoadOptions = struct {
    /// The longest ago the bytes may have been written.
    max_age: std.Io.Duration = .fromSeconds(24 * 60 * 60),
    /// How long they may be.
    max_bytes: aegis.units.Bytes(usize) = .literal("16MiB"),
};
/// Why `load` took nothing: bytes that are not whole and unaltered or longer than the limit
/// (`InvalidSessions`), of another form's version (`UnsupportedVersion`), or written longer ago than
/// `max_age` or after `now` (`StaleSessions`).
pub const LoadError = std.mem.Allocator.Error || error{ InvalidSessions, UnsupportedVersion, StaleSessions };

/// Puts the sessions `save` wrote into this cache, as if stored now in the order they first were:
/// what has expired at `now` is passed over, and the cache's bounds hold. On an error none is taken.
/// The connections that find them are those to the same server names under the same settings.
///
/// The bytes stay the caller's, to erase. They are trusted: the digest in them finds damage, and
/// whoever can write them can put in a session of their own. A ticket is for one use, so bytes
/// are loaded once and written anew at the end of the run; loaded twice, they offer the same tickets
/// again, which a server may refuse and an observer can link.
pub fn load(self: *SessionCache, bytes: []const u8, now: std.Io.Timestamp, options: LoadOptions) LoadError!void {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (bytes.len < header_length + digest_length or bound.over(bytes.len, options.max_bytes)) return error.InvalidSessions;
    const at = types.RealSeconds.fromTimestampClamped(now, .down).raw();
    const content = bytes[0 .. bytes.len - digest_length];
    if (!std.mem.eql(u8, content[0..magic.len], magic)) return error.InvalidSessions;
    var reader: Reader = .{ .bytes = content, .pos = magic.len };
    // Another version's form is its own, its digest with it.
    if (whole(reader.int(u16)) != form_version) return error.UnsupportedVersion;
    var digest: [digest_length]u8 = undefined;
    aegis.secret.scrubbed(Kernels.depth, digestInto, .{ content, &digest });
    if (!aegis.secret.equal(digest_length, &digest, bytes[content.len..][0..digest_length]).declassify("whether saved sessions are unaltered")) return error.InvalidSessions;
    const written = whole(reader.int(i64));
    if (written > at or types.Seconds.fromRaw(at -| written).compare(.fromIoDurationClamped(options.max_age, .down)) == .gt) return error.StaleSessions;
    const entries = whole(reader.int(u32));
    if (entries > (content.len - header_length) / record_length) return error.InvalidSessions;
    const saved = try self.gpa.alloc(Saved, entries);
    defer self.gpa.free(saved);
    for (saved) |*entry| entry.* = try readEntry(&reader);
    reader.finish() catch |err| switch (err) {
        error.InvalidLength => return error.InvalidSessions,
    };
    std.mem.sortUnstable(Saved, saved, {}, Saved.earlier);
    for (saved) |*entry| {
        // One the cache does not keep leaves its connection a full handshake.
        if (entry.fields.expires > at) _ = self.store(entry.fields);
    }
}

/// A field of the header, whose length was checked whole.
fn whole(value: anytype) @typeInfo(@TypeOf(value)).error_union.payload {
    return value catch aegis.assert.never("the bytes hold a header");
}

/// An entry read, its slices in the bytes loaded, and its place in the order of the cache it was in.
const Saved = struct {
    sequence: u64,
    fields: Fields,

    fn earlier(_: void, a: Saved, b: Saved) bool {
        return a.sequence < b.sequence;
    }
};

fn readEntry(reader: *Reader) error{InvalidSessions}!Saved {
    @setRuntimeSafety(true);
    return parseEntry(reader) catch |err| switch (err) {
        error.InvalidLength, error.InvalidSessions => error.InvalidSessions,
    };
}

/// Nothing is taken that `store`'s callers could not have given: the handshake relies on a suite of
/// its version, a group it speaks and times that do not overflow.
fn parseEntry(reader: *Reader) (Reader.ReadError || error{InvalidSessions})!Saved {
    @setRuntimeSafety(true);
    const key = (try reader.take(32))[0..32];
    const sequence = try reader.int(u64);
    const version = std.enums.fromInt(suites.Version, try reader.int(u16)) orelse return error.InvalidSessions;
    const suite: suites.Suite = @fromBackingInt(try reader.int(u16));
    if (suite.version() != version) return error.InvalidSessions;
    const group: Group = @fromBackingInt(try reader.int(u16));
    if (!group.supported()) return error.InvalidSessions;
    const age_add = try reader.int(u32);
    var times: [4]i64 = undefined;
    for (&times) |*time| {
        time.* = try reader.int(i64);
        if (time.* < 0) return error.InvalidSessions;
    }
    const flags: Flags = @bitCast(try reader.int(u8));
    const pin = try reader.int(u16);
    if (flags.reserved != 0 or (!flags.pinned and pin != 0)) return error.InvalidSessions;
    const secret = try reader.take(48);
    const ticket = (try reader.vector(u16)).bytes;
    if (ticket.len == 0 or ticket.len > max_ticket) return error.InvalidSessions;
    const early = if (flags.early) try parseEarly(reader, version) else null;
    return .{ .sequence = sequence, .fields = .{
        .key = key,
        .ticket = ticket,
        .version = version,
        .suite = suite,
        .secret = secret,
        .group = group,
        .age_add = age_add,
        .received_ms = times[0],
        .expires = times[1],
        .origin = times[2],
        .auth_expires = times[3],
        .authenticated = flags.authenticated,
        .pin = if (flags.pinned) pin else null,
        .lasting = true,
        .early = early,
    } };
}

/// The end of a session with early data: TLS 1.3, with a protocol and something remembered.
fn parseEarly(reader: *Reader, version: suites.Version) (Reader.ReadError || error{InvalidSessions})!Early {
    @setRuntimeSafety(true);
    const alpn = (try reader.vector(u8)).bytes;
    const remembered = (try reader.vector(u16)).bytes;
    if (version != .tls13 or alpn.len == 0 or remembered.len == 0) return error.InvalidSessions;
    return .{
        .connection = 0,
        .alpn = Protocol.fromSlice(alpn) catch aegis.assert.never("a one-byte length says at most 255"),
        .remembered = Ticket.Remembered.fromSlice(remembered) catch |err| switch (err) {
            error.Full => return error.InvalidSessions,
        },
    };
}

test {
    _ = @import("SessionCache_test.zig");
}
