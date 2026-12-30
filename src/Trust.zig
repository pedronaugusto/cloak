//! A mutable trust builder and immutable, retained trust snapshots.
const std = @import("std");
const expect = @import("shakedown").expect;
const bound = @import("limit.zig");
const aegis = @import("aegis");
const types = @import("types.zig");
const TrustGeneration = types.TrustGeneration;
const builtin = @import("builtin");
const certificate = @import("certificate.zig");
const verifier = @import("verify.zig");
const services = @import("services.zig");
const NativeVerification = @import("NativeVerification.zig");
const Pem = @import("credentials/Pem.zig");
const Trust = @This();
const tests = @import("Trust_test.zig");

gpa: std.mem.Allocator,
/// Private: only the builder may mutate these certificate buffers.
roots: std.ArrayList([]const u8) = .empty,
/// Private: bytes charged against the bounded root store.
bytes: usize = 0,
/// Private: the next generation published by this builder.
next_generation: TrustGeneration = .fromRaw(1),
/// Private: native policy is evaluated by an owned service job.
system: System = .portable,

pub const System = enum { portable, macos, windows };
pub const Limits = struct {
    roots: types.Limit(.roots) = .fromRaw(4096),
    bytes: aegis.units.Bytes(usize) = .literal("16MiB"),
    file_bytes: aegis.units.Bytes(usize) = .literal("1MiB"),
    /// How large one root may be. A chain that ends in a root larger than a verification's own
    /// `chain_bytes` and `receipt_bytes` needs those raised too.
    certificate_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
    directory_entries: types.Limit(.directory_entries) = .fromRaw(8192),
};
pub const AddDerError = std.mem.Allocator.Error || certificate.ParseError || error{TrustLimit};
pub const AddPemError = AddDerError || error{ InvalidPem, InvalidPadding, InvalidCharacter };
pub const LoadOptions = struct { limits: Limits = .{}, timeout: std.Io.Timeout = .none };
/// Whether the target has a file system to load roots from. A freestanding one has none (std
/// has no directory for it), so there the loaders and their error sets are refused by name and
/// roots come from bytes, through `addDer` and `addPem`.
const has_files = builtin.target.os.tag != .freestanding;
const no_files = "cloak's trust loaders read files and directories, which a freestanding target does not have: add roots from bytes with addDer or addPem";
pub const AddFileError = if (has_files) AddPemError || aegis.own.ReadFileError || std.Io.Dir.OpenError || std.Io.Dir.Iterator.Error || std.Io.ConcurrentError || std.Io.Cancelable || std.Io.Timeout.Error else @compileError(no_files);
pub const AddDirError = if (has_files) AddFileError || std.Io.Dir.OpenError || std.Io.Dir.Iterator.Error else @compileError(no_files);
pub const AddSystemError = if (has_files) AddDirError || error{ SystemTrustUnavailable, UnsupportedPlatform } else @compileError(no_files);
pub const FreezeError = certificate.Issuers.InitError || error{ NoTrustAnchors, GenerationExhausted };

pub fn init(gpa: std.mem.Allocator) Trust {
    @setRuntimeSafety(true);
    return .{ .gpa = gpa };
}

pub fn deinit(t: *Trust) void {
    @setRuntimeSafety(true);
    t.rollback(0, 0);
    t.roots.deinit(t.gpa);
    t.* = undefined;
}

pub fn addDer(t: *Trust, der: []const u8, limits: Limits) AddDerError!void {
    @setRuntimeSafety(true);
    if (bound.over(der.len, limits.certificate_bytes)) return error.TrustLimit;
    _ = try certificate.parse(der, .{ .bytes = limits.certificate_bytes.raw() });
    for (t.roots.items) |root| if (std.mem.eql(u8, root, der)) return;
    if (bound.reached(t.roots.items.len, limits.roots) or bound.over(der.len +| t.bytes, limits.bytes)) return error.TrustLimit;
    const copy = try t.gpa.dupe(u8, der);
    errdefer t.gpa.free(copy);
    try t.roots.append(t.gpa, copy);
    t.bytes += copy.len;
}

/// Atomic import: malformed later blocks leave the previous store intact.
pub fn addPem(t: *Trust, pem: []const u8, limits: Limits) AddPemError!void {
    @setRuntimeSafety(true);
    try importPem(false, t, pem, limits);
}

// System bundles retain only roots the strict verifier can use. Explicit input
// remains transactional; no malformed root becomes an authorization candidate.
fn importPem(comptime system_bundle: bool, t: *Trust, pem: []const u8, limits: Limits) AddPemError!void {
    @setRuntimeSafety(true);
    if (bound.over(pem.len, limits.file_bytes)) return error.TrustLimit;
    const count = t.roots.items.len;
    const bytes = t.bytes;
    errdefer t.rollback(count, bytes);
    var blocks: usize = 0;
    var certificates: usize = 0;
    // Text around the blocks is skipped (RFC 7468 section 5.2): bundles name each root in a
    // comment before it.
    var armor = Pem.init(pem);
    while (try armor.frame()) |block| {
        if (system_bundle) {
            if (bound.reached(blocks, limits.roots)) return error.TrustLimit;
            blocks += 1;
        }
        if (!std.mem.eql(u8, block.label, "CERTIFICATE")) {
            // Another kind of block: refused when named, passed over in a system bundle.
            if (!system_bundle) return error.InvalidPem;
            continue;
        }
        const compact = try t.gpa.alloc(u8, block.body.len);
        defer t.gpa.free(compact);
        const len = try Pem.unwrap(compact, block.body);
        // A root is public: std's decoder, which is quicker than the one a key's text needs.
        const decoder = std.base64.standard.Decoder;
        const der_len = decoder.calcSizeForSlice(compact[0..len]) catch return error.InvalidPem;
        if (bound.over(der_len, limits.certificate_bytes)) return error.TrustLimit;
        const der = try t.gpa.alloc(u8, der_len);
        defer t.gpa.free(der);
        decoder.decode(der, compact[0..len]) catch return error.InvalidPem;
        t.addDer(der, limits) catch |err| switch (err) {
            error.OutOfMemory, error.TrustLimit => return err,
            else => if (!system_bundle) return err,
        };
        certificates += 1;
    }
    if (certificates == 0) return error.InvalidPem;
}

/// Loading occurs before traffic. Finite deadlines use caller-provided Io concurrency;
/// cancellation joins the loader before rolling back borrowed builder memory.
/// Where the target has no file system, refused by name.
pub const addFile = if (has_files) addFileImpl else @compileError(no_files);
fn addFileImpl(t: *Trust, io: std.Io, path: []const u8, options: LoadOptions) AddFileError!void {
    @setRuntimeSafety(true);
    try t.load(io, path, options, .file);
}
/// Every certificate file of a directory. Where the target has no file system, refused by name.
pub const addDir = if (has_files) addDirImpl else @compileError(no_files);
fn addDirImpl(t: *Trust, io: std.Io, path: []const u8, options: LoadOptions) AddDirError!void {
    @setRuntimeSafety(true);
    try t.load(io, path, options, .directory);
}
/// The system's trust store. Where the target has no file system, refused by name.
pub const addSystem = if (has_files) addSystemImpl else @compileError(no_files);
fn addSystemImpl(t: *Trust, io: std.Io, options: LoadOptions) AddSystemError!void {
    @setRuntimeSafety(true);
    if (builtin.target.os.tag == .macos or builtin.target.os.tag == .windows) return t.systemLoad(io, options.limits);
    // The system-file loader shares one deadline across all fallback paths.
    try t.systemTimed(io, options);
}
const LoadKind = enum { file, directory };
fn load(t: *Trust, io: std.Io, path: []const u8, options: LoadOptions, kind: LoadKind) AddDirError!void {
    @setRuntimeSafety(true);
    const count = t.roots.items.len;
    const bytes = t.bytes;
    errdefer t.rollback(count, bytes);
    if (options.timeout == .none) return t.perform(io, path, options.limits, kind);
    const deadline = aegis.units.clampTimeout(options.timeout).toDeadline(io);
    if (expired(io, deadline)) return error.Timeout;
    var loading: Loading = .{};
    var work = try io.concurrent(loadTask, .{ t, io, path, options.limits, kind, &loading });
    loading.wait(io, deadline) catch |err| {
        _ = work.cancel(io) catch {
            // Cancellation joined the loader; preserve the expired caller deadline.
            return err;
        };
        return err;
    };
    try work.await(io);
}
fn perform(t: *Trust, io: std.Io, path: []const u8, limits: Limits, kind: LoadKind) AddDirError!void {
    @setRuntimeSafety(true);
    switch (kind) {
        .file => try t.file(io, path, limits),
        .directory => try t.directory(io, path, limits),
    }
}
fn loadTask(t: *Trust, io: std.Io, path: []const u8, limits: Limits, kind: LoadKind, loading: *Loading) AddDirError!void {
    @setRuntimeSafety(true);
    defer loading.finish(io);
    try t.perform(io, path, limits, kind);
}

/// A load running on a task of its own, and whether it has finished: the caller waits for it up
/// to its deadline, then cancels it.
const Loading = struct {
    done: aegis.BlockingGuarded(bool) = .init(false),
    finished: aegis.Condition = .init(),

    fn finish(self: *Loading, io: std.Io) void {
        var held = self.done.acquireUncancelable(io);
        defer held.deinit(io);
        held.value().* = true;
        self.finished.signal(io);
    }

    /// Until the load finishes, or `deadline` passes: a load that finishes after it is late all
    /// the same.
    fn wait(self: *Loading, io: std.Io, deadline: std.Io.Timeout) (std.Io.Cancelable || std.Io.Timeout.Error)!void {
        @setRuntimeSafety(true);
        {
            var held = try self.done.acquire(io);
            defer held.deinit(io);
            while (!held.value().*) held.wait(&self.finished, io, deadline) catch |err| switch (err) {
                error.Timeout => if (expired(io, deadline)) return error.Timeout,
                error.Canceled => return error.Canceled,
                error.WaiterLimit => unreachable, // unreachable: the caller is the one waiter
            };
        }
        if (expired(io, deadline)) return error.Timeout;
    }
};

/// Whether `deadline` has passed.
fn expired(io: std.Io, deadline: std.Io.Timeout) bool {
    return deadline.deadline.compare(.lte, .now(io, deadline.deadline.clock));
}
fn systemTimed(t: *Trust, io: std.Io, options: LoadOptions) AddSystemError!void {
    @setRuntimeSafety(true);
    const count = t.roots.items.len;
    const bytes = t.bytes;
    errdefer t.rollback(count, bytes);
    if (options.timeout == .none) return t.systemLoad(io, options.limits);
    const deadline = aegis.units.clampTimeout(options.timeout).toDeadline(io);
    if (expired(io, deadline)) return error.Timeout;
    var loading: Loading = .{};
    var work = try io.concurrent(systemTask, .{ t, io, options.limits, &loading });
    loading.wait(io, deadline) catch |err| {
        _ = work.cancel(io) catch {
            // Cancellation joined the loader; preserve the expired caller deadline.
            return err;
        };
        return err;
    };
    try work.await(io);
}
fn systemTask(t: *Trust, io: std.Io, limits: Limits, loading: *Loading) AddSystemError!void {
    @setRuntimeSafety(true);
    defer loading.finish(io);
    try t.systemLoad(io, limits);
}

/// Loading occurs before traffic; `io` and file ownership remain per call.
fn file(t: *Trust, io: std.Io, path: []const u8, limits: Limits) AddFileError!void {
    @setRuntimeSafety(true);
    const pem = try aegis.own.readFile(io, .cwd(), path, t.gpa, .fromRaw(limits.file_bytes.raw()));
    defer t.gpa.free(pem);
    try t.addPem(pem, limits);
}

/// Directory scans are explicit, bounded and transactional. Symlinks are
/// followed by openFile, as system CA directories conventionally contain them.
fn directory(t: *Trust, io: std.Io, path: []const u8, limits: Limits) AddDirError!void {
    @setRuntimeSafety(true);
    const count = t.roots.items.len;
    const bytes = t.bytes;
    errdefer t.rollback(count, bytes);
    var dir = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var iterator = dir.iterate();
    var entries: usize = 0;
    while (try iterator.next(io)) |entry| {
        if (bound.reached(entries, limits.directory_entries)) return error.TrustLimit;
        entries += 1;
        switch (entry.kind) {
            .file => {},
            // A link may lead to a directory, and some file systems tell no kinds in a listing: what
            // the entry leads to says its own.
            // `access` first where the system is not Windows: std's stat has no error there for a link to a name longer
            // than any file's, and its `access` has. On Windows it is the other way: stat answers `BadPathName` for a
            // name the system cannot have, and `access` has no error for one.
            .sym_link, .unknown => {
                if (builtin.target.os.tag != .windows) try dir.access(io, entry.name, .{});
                if ((try dir.statFile(io, entry.name, .{ .follow_symlinks = true })).kind != .file) continue;
            },
            else => continue,
        }
        const pem = try aegis.own.readFile(io, dir, entry.name, t.gpa, .fromRaw(limits.file_bytes.raw()));
        defer t.gpa.free(pem);
        try t.addPem(pem, limits);
    }
}

/// Where Linux distributions keep their root bundle, in the order std's own search tries them: the
/// first there is the store.
const linux_bundles = [_][]const u8{
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Gentoo
    "/etc/pki/tls/certs/ca-bundle.crt", // Fedora, RHEL 6
    "/etc/ssl/ca-bundle.pem", // openSUSE, SLES
    "/etc/pki/tls/cacert.pem", // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
    "/etc/ssl/cert.pem", // Alpine
};

/// System policy on Apple/Windows is native policy, never a root dump; roots added besides it
/// are trusted besides the system's, by the portable verifier.
fn systemLoad(t: *Trust, io: std.Io, limits: Limits) AddSystemError!void {
    @setRuntimeSafety(true);
    switch (builtin.target.os.tag) {
        .macos => t.system = .macos,
        .windows => t.system = .windows,
        .linux => try t.firstBundle(io, &linux_bundles, limits),
        .freebsd, .openbsd => try t.firstBundle(io, &.{"/etc/ssl/cert.pem"}, limits),
        .netbsd => try t.firstBundle(io, &.{"/etc/openssl/certs/ca-certificates.crt"}, limits),
        .dragonfly => try t.firstBundle(io, &.{"/usr/local/etc/ssl/cert.pem"}, limits),
        else => return error.UnsupportedPlatform,
    }
}

fn firstBundle(t: *Trust, io: std.Io, paths: []const []const u8, limits: Limits) AddSystemError!void {
    @setRuntimeSafety(true);
    for (paths) |path| {
        const pem = aegis.own.readFile(io, .cwd(), path, t.gpa, .fromRaw(limits.file_bytes.raw())) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer t.gpa.free(pem);
        try importPem(true, t, pem, limits);
        return;
    }
    return error.SystemTrustUnavailable;
}

/// Freeze transfers buffers; future edits cannot change a published snapshot.
pub fn freeze(t: *Trust) FreezeError!Snapshot {
    @setRuntimeSafety(true);
    if (t.roots.items.len == 0 and t.system == .portable) return error.NoTrustAnchors;
    const following = t.next_generation.successor() catch return error.GenerationExhausted;
    const roots = try t.gpa.dupe([]const u8, t.roots.items);
    errdefer t.gpa.free(roots);
    // The caller's limits bounded the store as it was built: the index takes all it admitted.
    var index = try certificate.Issuers.init(t.gpa, roots, .{ .anchors = roots.len, .bytes = t.bytes });
    errdefer index.deinit();
    const name = try digestOf(t.gpa, t.system, roots);
    const state: Handle = try .create(t.gpa, .{ .gpa = t.gpa, .roots = roots, .index = index, .generation = t.next_generation, .system = t.system, .digest = name });
    t.roots.clearRetainingCapacity();
    t.bytes = 0;
    t.next_generation = following;
    return .{ .state = state };
}

/// SHA-256 over the policy and the roots, in the order of their own digests: a directory lists its
/// files in any order.
fn digestOf(gpa: std.mem.Allocator, system: System, roots: []const []const u8) std.mem.Allocator.Error![32]u8 {
    @setRuntimeSafety(true);
    const Sha256 = std.crypto.hash.sha2.Sha256;
    const each = try gpa.alloc([32]u8, roots.len);
    defer gpa.free(each);
    for (roots, each) |root, *out| Sha256.hash(root, out, .{});
    std.mem.sortUnstable([32]u8, each, {}, struct {
        fn less(_: void, a: [32]u8, b: [32]u8) bool {
            return std.mem.lessThan(u8, &a, &b);
        }
    }.less);
    var h = Sha256.init(.{});
    h.update("cloak trust v1");
    h.update(switch (system) {
        .portable => "p",
        .macos => "m",
        .windows => "w",
    });
    for (each) |*root| h.update(root);
    return h.finalResult();
}

fn rollback(t: *Trust, count: usize, bytes: usize) void {
    @setRuntimeSafety(true);
    for (t.roots.items[count..]) |root| t.gpa.free(root);
    t.roots.shrinkRetainingCapacity(count);
    t.bytes = bytes;
}

const Handle = aegis.Shared(State, release);
const State = struct {
    gpa: std.mem.Allocator,
    roots: []const []const u8,
    index: certificate.Issuers,
    generation: TrustGeneration,
    system: System,
    digest: [32]u8,
};

/// The last snapshot's cleanup.
fn release(state: *State) void {
    @setRuntimeSafety(true);
    state.index.deinit();
    for (state.roots) |root| state.gpa.free(root);
    state.gpa.free(state.roots);
}

pub const Snapshot = struct {
    /// Private: immutable state remains alive until its final release.
    state: Handle,

    pub fn retain(s: Snapshot) Snapshot {
        return .{ .state = s.state.retain() };
    }

    pub fn deinit(s: Snapshot) void {
        var handle = s.state;
        handle.release();
    }

    pub fn anchors(s: Snapshot) []const []const u8 {
        @setRuntimeSafety(true);
        return s.state.get().roots;
    }

    /// Borrowed index remains valid while this snapshot is retained.
    pub fn issuers(s: Snapshot) *const certificate.Issuers {
        @setRuntimeSafety(true);
        return &s.state.get().index;
    }

    pub fn generation(s: Snapshot) TrustGeneration {
        @setRuntimeSafety(true);
        return s.state.get().generation;
    }

    /// A name for what is trusted that holds in any process: SHA-256 over the policy (the portable
    /// one or a system's) and the roots, whatever order they were added in. A generation counts the
    /// snapshots of one builder and says nothing in the next run. Of a system's policy it names the
    /// system and the roots added besides, not what the system trusts.
    pub fn digest(s: Snapshot) [32]u8 {
        @setRuntimeSafety(true);
        return s.state.get().digest;
    }

    pub fn systemPolicy(s: Snapshot) System {
        @setRuntimeSafety(true);
        return s.state.get().system;
    }

    /// What `verify` checks, all of it borrowed for the call.
    pub const VerifyOptions = struct {
        /// The leaf first; the rest are its possible issuers, in any order.
        chain: []const []const u8,
        /// The calendar time the chain is checked at.
        time: std.Io.Timestamp,
        /// The name or address the leaf must be for. `.none` checks none, and is `IdentityRequired`
        /// for the purpose `.server`.
        identity: types.Identity,
        purpose: types.Purpose = .server,
        policy: types.Policy = .{},
        /// SHA-256 of the SubjectPublicKeyInfo the leaf may hold, any one of them; empty pins none.
        pins: []const [32]u8 = &.{},
        evidence: types.Evidence = .{},
        limits: types.Limits = .{},
        /// One for each root of the snapshot, in the order of `anchors`, or none. The system has no
        /// such policies: with them it is not asked, and only the snapshot's own roots are trusted.
        anchor_policies: []const types.AnchorPolicy = &.{},
    };
    pub const VerifyError = verifier.VerifyError;
    /// `VerifyError`, and a request made for another generation of the trust.
    pub const JudgeError = VerifyError || error{WrongVerificationRequest};

    /// Checks a chain against this snapshot: by the portable verifier, or, for the system's policy
    /// on macOS and Windows, by the system's verifier on the calling task and then the portable one
    /// over the path it chose, with the snapshot's own roots trusted besides. A chain refused under the
    /// system's policy, by a snapshot with no roots of its own, is `NoTrustedPath` whatever the reason,
    /// or `InvalidValidity` once its receipt has expired. The snapshot is borrowed for the call; the
    /// result is the caller's, to `deinit`.
    pub fn verify(s: Snapshot, gpa: std.mem.Allocator, options: VerifyOptions) VerifyError!types.Verification {
        @setRuntimeSafety(true);
        return s.verdict(gpa, .{
            .chain = options.chain,
            .identity = options.identity,
            .purpose = options.purpose,
            .time = options.time,
            // Only a completion told apart from others needs a policy generation and a token.
            .trust_generation = s.generation(),
            .policy_generation = .fromRaw(0),
            .token = .{},
            .policy = options.policy,
            .pins = options.pins,
            .evidence = options.evidence,
            .limits = options.limits,
            .anchor_policies = options.anchor_policies,
        }, .{ .fixed = options.time });
    }

    /// The time a system's verdict must still hold at once the system has given it, which may take a
    /// while: `real` reads the calendar clock then, `fixed` is a time the caller has, as a request's own.
    /// The portable verifier goes by the request's time alone.
    pub const Clock = union(enum) { real: std.Io, fixed: std.Io.Timestamp };

    /// Checks what a handshake asks to have verified (`tls.Connection.Service.verify`, and QUIC's and
    /// DTLS's), as `verify` checks a chain, and gives the receipt that answers it: the receipt carries
    /// the request's own token and generations, which the handshake holds it to. Pass the request as it
    /// came, to the snapshot whose generation the handshake was made with: one of another generation is
    /// `WrongVerificationRequest`, and is not looked at. Generations are counted by each `Trust`, so
    /// that tells a snapshot from the same `Trust`'s earlier and later ones, not from another's.
    /// `verify` is for a chain no handshake asked about. Snapshot and request are borrowed for the
    /// call; the result is the caller's, to `deinit`.
    pub fn judge(s: Snapshot, gpa: std.mem.Allocator, request: types.Request, clock: Clock) JudgeError!types.Verification {
        @setRuntimeSafety(true);
        if (request.trust_generation != s.generation()) return error.WrongVerificationRequest;
        return s.verdict(gpa, request, clock);
    }

    /// The verdict on `request`, whichever trust it names.
    fn verdict(s: Snapshot, gpa: std.mem.Allocator, request: types.Request, clock: Clock) VerifyError!types.Verification {
        @setRuntimeSafety(true);
        // The system knows no policy for an anchor, so it cannot answer for a path held to one.
        if (s.systemPolicy() == .portable or request.anchor_policies.len != 0) return verifier.indexed(gpa, request, s.issuers());
        return systemVerdict(gpa, request, clock) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (s.anchors().len != 0) return verifier.indexed(gpa, request, s.issuers());
            return switch (err) {
                error.VerificationExpired => error.InvalidValidity,
                else => error.NoTrustedPath,
            };
        };
    }

    /// The system's verdict on `request`, then the portable verifier's over the path it chose.
    fn systemVerdict(gpa: std.mem.Allocator, request: types.Request, clock: Clock) (NativeVerification.InitError || NativeVerification.TakeError)!types.Verification {
        @setRuntimeSafety(true);
        // One job at a time, run here: no executor means the system is asked on this task.
        var budget: services.Budget = .init(.{ .max_jobs = 1 });
        const job = try NativeVerification.init(gpa, &budget, request, .{});
        defer job.deinit();
        const now = switch (clock) {
            .real => |io| std.Io.Clock.real.now(io),
            .fixed => |at| at,
        };
        return job.take(gpa, request, now);
    }
};

test {
    @setRuntimeSafety(true);
    _ = tests;
}

test "trust system bundle omits unusable roots without weakening explicit import" {
    @setRuntimeSafety(true);
    try tests.systemBundle(firstBundle);
}

test "trust finds each Linux distribution's root bundle, a missing file passed over" {
    @setRuntimeSafety(true);
    try tests.linuxBundles(firstBundle, &linux_bundles);
}

test "trust bundles name their roots in text before each one" {
    @setRuntimeSafety(true);
    var trust = Trust.init(std.testing.allocator);
    defer trust.deinit();
    const root = @import("testdata").file("credentials/testdata/p256.cert.pem");
    try trust.addPem("##\n## Bundle of CA Root Certificates\n##\n\nWork root\n=========\n" ++ root, .{});
    try expect.equal(@as(usize, 1), trust.roots.items.len);
    // A system bundle passes over a block of another kind; a named file refuses it.
    const key = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";
    var system = Trust.init(std.testing.allocator);
    defer system.deinit();
    try importPem(true, &system, "# key\n" ++ key ++ "# Work root\n" ++ root, .{});
    try expect.equal(@as(usize, 1), system.roots.items.len);
    try expect.failure(error.InvalidPem, trust.addPem(key ++ root, .{}));
}
