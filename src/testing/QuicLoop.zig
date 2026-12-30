//! Two record-free QUIC `Handshake`s, a client and a server, wired together the way a QUIC stack
//! would: each side's CRYPTO bytes per level reach the other side's `receive`, secrets are
//! recorded, and requests are answered from fixture keys. The scripted-peer tests pin each role
//! to independent code; this checks that the two roles agree with each other.
const std = @import("std");
const SuiteAll = @import("../tls/crypto/Suite.zig").Suite;
const certificates = @import("../certificates.zig");
const peer_module = @import("Peer.zig");
const Handshake = @import("../tls/quic/Handshake.zig");
const Psk = @import("../tls/handshake/Psk.zig");
const Server = @import("../tls/handshake/Server.zig");
const Suite13 = @import("../tls/crypto/Suite.zig").Suite13;
const Group = @import("../tls/crypto/Group.zig").Group;
const Alert = @import("../tls/wire/Alert.zig").Alert;
const SessionCache = @import("../tls/resumption/SessionCache.zig");
const TicketKeys = @import("../tls/resumption/TicketKeys.zig");
const ReplayGuard = @import("../tls/resumption/ReplayGuard.zig");

pub const pki = peer_module.pki;

pub const Options = struct {
    seed: u64 = 1,
    time: i64 = pki.time,
    /// How far the server's clock is ahead of the client's, in milliseconds.
    server_ahead_ms: i64 = 0,
    client_groups: []const Group = &.{ .x25519_mlkem768, .x25519, .p256, .p384 },
    server_groups: []const Group = &.{ .x25519_mlkem768, .x25519, .p256, .p384 },
    client_alpn: []const []const u8 = &.{"h3"},
    server_alpn: []const []const u8 = &.{"h3"},
    client_parameters: []const u8 = "client-params",
    server_parameters: []const u8 = "server-params",
    /// The server requires and verifies a client certificate; the client has one.
    mutual: bool = false,
    /// The server asks for a certificate the client does not have.
    mutual_without_identity: bool = false,
    reject_client_parameters: bool = false,
    reject_server_parameters: bool = false,
    server_name: []const u8 = "example.com",
    /// Trust no root on the client, so the server chain fails.
    distrust: bool = false,
    chunk: usize = 1 << 20,
    /// Each side's CRYPTO bytes reach `receive` as a copy the loop overwrites once the call
    /// returns, as a QUIC stack reuses its packet buffers.
    poison: bool = false,
    /// Neither side answers the peer's transport parameters; the test does.
    hold_parameters: bool = false,
    /// What both handshakes allocate from, when not the loop's allocator.
    handshake_gpa: ?std.mem.Allocator = null,
    /// The identities carry no key: every signature comes from the harness, as for a key held elsewhere.
    external: bool = false,
    /// Resumption: the client's ticket cache and the server's ticket keys.
    cache: ?*SessionCache = null,
    tickets: ?*TicketKeys = null,
    /// The client offers early data, and has its sessions remember this.
    client_remembers: ?[]const u8 = null,
    /// The server takes early data by this guard, and its tickets remember `server_remembers`.
    guard: ?*ReplayGuard = null,
    server_remembers: []const u8 = "server's limits",
    /// The server's caller refuses the early data it is asked about.
    refuse_early: bool = false,
    /// Nobody answers for the early data; the test does.
    hold_early: bool = false,
    client_ech: @import("../tls/handshake/Ech.zig").Mode = .off,
    server_ech: []const @import("../tls/handshake/Ech.zig").Key = &.{},
    client_key_log: ?*Handshake.KeyLog = null,
    server_key_log: ?*Handshake.KeyLog = null,
    /// The suites each end lists, when not the loop's one.
    client_suites: ?[]const SuiteAll = null,
    server_suites: ?[]const SuiteAll = null,
    /// What the server answers its client with, asked once it read the offer (`ServerOptions.choose`).
    server_choice: ?Server.Choice = null,
    /// Provisioned keys: the client's and the server's lookup.
    client_psks: []const Psk.External = &.{},
    server_psk: ?*Psk.Lookup = null,
    /// Both ends keep the peer's leaf (`peerLeaf`).
    keep_peer_leaf: bool = false,
    /// Both ends keep the peer's chain (`peerChain`).
    keep_peer_chain: bool = false,
};

pub const Secret = struct { level: Handshake.Level, direction: Handshake.Direction, bytes: [48]u8, len: usize };

pub const Side = struct {
    hs: Handshake,
    inbox: [4]std.ArrayList(u8) = @splat(.empty),
    secrets: std.ArrayList(Secret) = .empty,
    events: std.ArrayList(u8) = .empty,
    peer_parameters: std.ArrayList(u8) = .empty,
    /// The last early offer, its bytes copied, and the verdict on it.
    early_alpn: std.ArrayList(u8) = .empty,
    early_remembered: std.ArrayList(u8) = .empty,
    early_suite: ?Suite13 = null,
    early: ?Handshake.EarlyVerdict = null,
    authenticated: bool = false,
    alert: ?Alert = null,
    signed: usize = 0,
    verified: usize = 0,

    fn deinit(self: *Side, gpa: std.mem.Allocator) void {
        self.hs.deinit();
        for (&self.inbox) |*list| list.deinit(gpa);
        self.secrets.deinit(gpa);
        self.events.deinit(gpa);
        self.peer_parameters.deinit(gpa);
        self.early_alpn.deinit(gpa);
        self.early_remembered.deinit(gpa);
        self.* = undefined;
    }

    /// The secret of `level`, when the side was handed one for `direction`.
    pub fn secretOf(self: *const Side, level: Handshake.Level, direction: Handshake.Direction) ?[]const u8 {
        for (self.secrets.items) |*secret| if (secret.level == level and secret.direction == direction) return secret.bytes[0..secret.len];
        return null;
    }
};

pub fn QuicLoop(comptime suite: Suite13) type {
    return struct {
        const Self = @This();

        gpa: std.mem.Allocator,
        client: Side,
        server: Side,
        trust: certificates.Trust,
        snapshot: certificates.Trust.Snapshot,
        /// The client's one credential as its table.
        client_credentials: [1]@import("../tls/handshake/Client.zig").Credential = undefined,
        server_identity: certificates.Identity,
        client_auth: ?certificates.ClientAuth = null,
        rng: std.Random.DefaultPrng,
        options: Options,

        pub fn init(gpa: std.mem.Allocator, options: Options) !*Self {
            const self = try gpa.create(Self);
            errdefer gpa.destroy(self);
            self.gpa = gpa;
            self.options = options;
            self.rng = .init(options.seed);
            self.client_auth = null;
            self.trust = certificates.Trust.init(gpa);
            errdefer self.trust.deinit();
            try self.trust.addDer(if (options.distrust) pki.p384 else pki.ca, .{});
            self.snapshot = try self.trust.freeze();
            errdefer self.snapshot.deinit();
            const key = try certificates.PrivateKey.parse(gpa, pki.p256_pem, .{});
            defer key.deinit();
            self.server_identity = if (options.external)
                try certificates.Identity.initExternal(gpa, &.{ pki.p256, pki.ca }, .{})
            else
                try certificates.Identity.init(gpa, &.{ pki.p256, pki.ca }, key, .{});
            errdefer self.server_identity.deinit();
            if (options.mutual) {
                const client_key = try certificates.PrivateKey.parse(gpa, pki.client_pem, .{});
                defer client_key.deinit();
                self.client_auth = if (options.external)
                    try certificates.ClientAuth.initExternal(gpa, &.{pki.client}, .{})
                else
                    try certificates.ClientAuth.init(gpa, &.{pki.client}, client_key, .{});
            }
            errdefer if (self.client_auth) |auth| auth.deinit();
            const creds = [_]Server.Credential{.{ .identity = self.server_identity }};
            const hs_gpa = options.handshake_gpa orelse gpa;
            self.client = .{ .hs = try Handshake.client(hs_gpa, .{
                .identity = .{ .dns = options.server_name },
                .verify = .{ .full = .{ .trust_generation = self.snapshot.generation() } },
                .parameters = options.client_parameters,
                .alpn = options.client_alpn,
                .suites = options.client_suites orelse &.{comptime SuiteAll.from13(suite)},
                .early_data = options.client_remembers != null,
                .ech = options.client_ech,
                .key_log = options.client_key_log,
                .groups = options.client_groups,
                .credentials = self.credentialsOf(self.client_auth),
                .external_psks = options.client_psks,
                .resumption = if (options.cache) |cache| .{ .cache = cache } else null,
                .generation = .fromRaw(9),
                .keep_peer_leaf = options.keep_peer_leaf,
                .keep_peer_chain = options.keep_peer_chain,
            }) };
            errdefer self.client.deinit(gpa);
            if (options.client_remembers) |bytes| try self.client.hs.remember(bytes);
            self.server = .{ .hs = try Handshake.server(hs_gpa, .{
                .credentials = &creds,
                .parameters = options.server_parameters,
                .alpn = options.server_alpn,
                .suites = options.server_suites orelse &.{comptime SuiteAll.from13(suite)},
                .early_data = if (options.guard) |guard| .{ .guard = guard, .remembered = options.server_remembers } else null,
                .ech_keys = options.server_ech,
                .key_log = options.server_key_log,
                .groups = options.server_groups,
                .client_auth = if (options.mutual or options.mutual_without_identity) .required else .none,
                .client_verify = if (options.mutual or options.mutual_without_identity) .{ .full = .{ .trust_generation = self.snapshot.generation() } } else .none,
                .external_psk = options.server_psk,
                .tickets = options.tickets,
                .choose = options.server_choice != null,
                .generation = .fromRaw(11),
                .keep_peer_leaf = options.keep_peer_leaf,
                .keep_peer_chain = options.keep_peer_chain,
            }) };
            return self;
        }

        /// `auth` as a one-credential table, or none.
        fn credentialsOf(self: *Self, auth: ?certificates.ClientAuth) []const @import("../tls/handshake/Client.zig").Credential {
            self.client_credentials[0] = .{ .auth = auth orelse return &.{} };
            return &self.client_credentials;
        }

        pub fn deinit(self: *Self) void {
            const gpa = self.gpa;
            self.client.deinit(gpa);
            self.server.deinit(gpa);
            if (self.client_auth) |auth| auth.deinit();
            self.server_identity.deinit();
            self.snapshot.deinit();
            self.trust.deinit();
            gpa.destroy(self);
        }

        /// The signer of a key held elsewhere: the harness's own copy of the key. In a frame of its
        /// own, entered only when a request asks: inlined in `service`, its choice of key was taken
        /// before the loop on every call, leaving the server's key in `service`'s frame for F93's
        /// stack search to find (x86_64 ReleaseFast with AVX2, the 2026-10-22 and 23 nightlies).
        pub noinline fn sign(self: *Self, side: *const Side, content: []const u8, out: *[128]u8) !usize {
            const secret = if (side == &self.client) pki.client_secret else pki.p256_secret;
            const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
            const kp = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(secret[0..32].*));
            var der: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
            const sig = (try kp.sign(content, null)).toDer(&der);
            @memcpy(out[0..sig.len], sig);
            return sig.len;
        }

        pub fn service(self: *Self, side: *Side) !bool {
            var answered = false;
            while (side.hs.request()) |request| {
                answered = true;
                switch (request.service) {
                    .entropy => |len| {
                        var bytes: [512]u8 = undefined;
                        self.rng.random().bytes(bytes[0..len]);
                        try side.hs.provide(request.token, .{ .entropy = bytes[0..len] });
                    },
                    .time => {
                        const ahead: i96 = if (side == &self.server) self.options.server_ahead_ms else 0;
                        try side.hs.provide(request.token, .{ .time = .fromNanoseconds(@as(i96, self.options.time) * std.time.ns_per_s + ahead * std.time.ns_per_ms) });
                    },
                    .verify => |verify_request| {
                        if (self.snapshot.judge(self.gpa, verify_request, .{ .fixed = verify_request.time })) |receipt| {
                            var owned = receipt;
                            defer owned.deinit();
                            side.verified += 1;
                            try side.hs.provide(request.token, .{ .verified = &owned });
                        } else |err| {
                            if (err == error.OutOfMemory) return err;
                            try side.hs.provide(request.token, .{ .verification_failed = .of(err) });
                        }
                    },
                    .choose => try side.hs.provide(request.token, .{ .chosen = self.options.server_choice orelse return error.UnexpectedChoice }),
                    .sign => |signing| {
                        var sig: [128]u8 = undefined;
                        const n = try self.sign(side, signing.content, &sig);
                        side.signed += 1;
                        try side.hs.provide(request.token, .{ .signature = sig[0..n] });
                    },
                }
            }
            return answered;
        }

        pub fn drain(self: *Self, side: *Side, other: *Side) !bool {
            const reject = if (side == &self.client) self.options.reject_server_parameters else self.options.reject_client_parameters;
            var any = false;
            while (side.hs.next()) |event| {
                any = true;
                switch (event) {
                    .handshake_data => |d| {
                        const take = @min(d.bytes.len, self.options.chunk);
                        try other.inbox[@backingInt(d.level)].appendSlice(self.gpa, d.bytes[0..take]);
                        try side.events.append(self.gpa, 'd');
                        side.hs.ack(take);
                    },
                    .secret => |s| {
                        // Copied into the list alone: a local would leave the secret in this frame.
                        const entry = try side.secrets.addOne(self.gpa);
                        entry.* = .{ .level = s.level, .direction = s.direction, .bytes = @splat(0), .len = s.bytes.len };
                        @memcpy(entry.bytes[0..s.bytes.len], s.bytes);
                        try side.events.append(self.gpa, if (s.direction == .read) 'r' else 'w');
                        side.hs.ack(0);
                    },
                    .early_offer => |offer| {
                        side.early_alpn.clearRetainingCapacity();
                        try side.early_alpn.appendSlice(self.gpa, offer.alpn);
                        side.early_remembered.clearRetainingCapacity();
                        try side.early_remembered.appendSlice(self.gpa, offer.remembered);
                        side.early_suite = offer.suite;
                        try side.events.append(self.gpa, 'o');
                        side.hs.ack(0);
                        if (side == &self.client or self.options.hold_early) continue;
                        if (self.options.refuse_early) try side.hs.refuseEarlyData() else try side.hs.allowEarlyData();
                    },
                    .early_data => |verdict| {
                        if (side.early != null) return error.SecondVerdict;
                        side.early = verdict;
                        try side.events.append(self.gpa, if (verdict == .taken) 'y' else 'n');
                        side.hs.ack(0);
                    },
                    .peer_parameters => |p| {
                        try side.peer_parameters.appendSlice(self.gpa, p);
                        try side.events.append(self.gpa, 'p');
                        side.hs.ack(0);
                        if (self.options.hold_parameters) continue;
                        if (reject) side.hs.rejectParameters(.illegal_parameter) else try side.hs.acceptParameters();
                    },
                    .authenticated => {
                        side.authenticated = true;
                        try side.events.append(self.gpa, 'a');
                        side.hs.ack(0);
                    },
                    .alert => |alert| {
                        side.alert = alert;
                        try side.events.append(self.gpa, 'x');
                        side.hs.ack(0);
                    },
                }
            }
            return any;
        }

        /// One side's turn: services, events, then the lowest level with bytes waiting.
        fn turn(self: *Self, side: *Side, other: *Side) !bool {
            var moved = try self.service(side);
            if (try self.drain(side, other)) moved = true;
            inline for (.{ Handshake.Level.initial, Handshake.Level.handshake, Handshake.Level.application }) |level| {
                const list = &side.inbox[@backingInt(level)];
                if (list.items.len != 0) {
                    const take = list.items[0..@min(list.items.len, self.options.chunk)];
                    const copy = if (self.options.poison) try self.gpa.dupe(u8, take) else take;
                    defer if (self.options.poison) {
                        @memset(copy, 0xa5);
                        self.gpa.free(copy);
                    };
                    const n = side.hs.receive(level, copy) catch |err| {
                        _ = try self.drain(side, other);
                        return err;
                    };
                    if (n != 0) moved = true;
                    list.replaceRange(self.gpa, 0, n, &.{}) catch unreachable; // unreachable: removing bytes never allocates
                    break;
                }
            }
            if (try self.drain(side, other)) moved = true;
            if (try self.service(side)) moved = true;
            return moved;
        }

        pub fn step(self: *Self) !bool {
            var moved = try self.turn(&self.client, &self.server);
            if (try self.turn(&self.server, &self.client)) moved = true;
            return moved;
        }

        pub fn run(self: *Self) !void {
            var rounds: usize = 0;
            while (rounds < 100_000) : (rounds += 1) {
                if (!try self.step()) {
                    if (self.client.authenticated and self.server.authenticated) return;
                    // A side that failed left an alert for its QUIC stack to send.
                    if (self.client.alert != null or self.server.alert != null) return error.Closed;
                    return error.Stalled;
                }
            }
            return error.Stalled;
        }
    };
}
