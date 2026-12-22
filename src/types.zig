//! Lower-layer verification vocabulary. No trust owner or handshake dependency.
const std = @import("std");
const bound = @import("limit.zig");
const aegis = @import("aegis");
pub const ConnectionGeneration = aegis.id.Id(struct {}, u64);
pub const RequestId = aegis.id.Id(struct {}, u64);
pub const TrustGeneration = aegis.id.Id(struct {}, u64);
pub const PolicyGeneration = aegis.id.Id(struct {}, u64);
pub const IdentityGeneration = aegis.id.Id(struct {}, u64);
pub const RealSeconds = aegis.units.Instant(.real, .second, i64);
/// A calendar instant at std's resolution: every `std.Io.Timestamp`, exactly.
pub const RealNanoseconds = aegis.units.Instant(.real, .nanosecond, i96);
/// A span at std's resolution: every `std.Io.Duration`, exactly.
pub const Nanoseconds = aegis.units.Duration(.nanosecond, i96);
/// A span in whole seconds, as policies bound them.
pub const Seconds = aegis.units.Duration(.second, i64);

/// Whole seconds of a calendar instant, rounded down and saturated; certificates and revocation
/// evidence count in seconds.
pub fn seconds(t: std.Io.Timestamp) i64 {
    return whole(.second, RealNanoseconds.fromTimestamp(t, .exact));
}

/// Whole milliseconds of a calendar instant, rounded down and saturated: SCTs and ticket ages
/// count in them.
pub fn milliseconds(t: std.Io.Timestamp) i64 {
    return whole(.millisecond, RealNanoseconds.fromTimestamp(t, .exact));
}

/// Whole seconds of a span, rounded down and saturated.
pub fn spanSeconds(d: std.Io.Duration) i64 {
    return whole(.second, Nanoseconds.fromIoDuration(d, .exact));
}

/// `value` (an instant or a span at std's resolution) in whole `unit`s, rounded down, saturated
/// at `i64`'s bounds.
fn whole(comptime unit: aegis.units.Unit, value: anytype) i64 {
    const converted = value.convert(unit, i64, .down) catch return if (value.compare(.fromRaw(0)) == .lt) std.math.minInt(i64) else std.math.maxInt(i64);
    return converted.raw();
}

/// The instant that starts a whole second.
pub fn instant(s: i64) std.Io.Timestamp {
    return RealSeconds.fromRaw(s).toTimestamp();
}

/// A span of whole seconds, as std's Duration: the defaults options and policies write.
pub fn secondsSpan(comptime count: i64) std.Io.Duration {
    return Seconds.fromRaw(count).convert(.nanosecond, i96, .exact).toIoDuration();
}

/// Whether two calendar instants are one.
pub fn sameInstant(a: std.Io.Timestamp, b: std.Io.Timestamp) bool {
    return RealNanoseconds.fromTimestamp(a, .exact).eql(RealNanoseconds.fromTimestamp(b, .exact));
}

/// Whether `a` is before `b`.
pub fn before(a: std.Io.Timestamp, b: std.Io.Timestamp) bool {
    return RealNanoseconds.fromTimestamp(a, .exact).compare(RealNanoseconds.fromTimestamp(b, .exact)) == .lt;
}

/// Whether span `a` is longer than span `b`.
pub fn longer(a: std.Io.Duration, b: std.Io.Duration) bool {
    return Nanoseconds.fromIoDuration(a, .exact).compare(Nanoseconds.fromIoDuration(b, .exact)) == .gt;
}

/// Whether a span is longer than none.
pub fn positive(d: std.Io.Duration) bool {
    return Nanoseconds.fromIoDuration(d, .exact).compare(.fromRaw(0)) == .gt;
}
/// One service request of one connection: its generation and the request's number within it. A
/// connection issues each once, so an answer naming another is stale.
pub const Token = struct {
    generation: ConnectionGeneration = .fromRaw(0),
    id: RequestId = .fromRaw(0),

    pub fn eql(a: Token, b: Token) bool {
        return a.generation == b.generation and a.id == b.id;
    }
};
pub const Identity = union(enum) { none, dns: []const u8, ipv4: [4]u8, ipv6: [16]u8 };
pub const Purpose = enum {
    server,
    client,
    /// A signature on code or a package (id-kp-codeSigning): a leaf must say so.
    code_signing,
    /// A timestamp (id-kp-timeStamping, RFC 3161 2.3): a leaf must say so.
    time_stamping,
};
pub const Mode = enum { full, none };
pub const Revocation = enum { off, if_present, required };
pub const Coverage = enum { leaf, whole_path };
/// `good` when evidence covers every certificate the policy's `coverage` names, `not_present` when
/// it does not (an answer for the intermediate alone, under `.leaf`), `unchecked` when revocation
/// is off.
pub const RevocationStatus = enum { unchecked, not_present, good };
pub const RevocationPolicy = struct {
    mode: Revocation = .if_present,
    coverage: Coverage = .leaf,
    /// Allowed difference between the evidence's clock and ours; at most a day.
    clock_skew: std.Io.Duration = secondsSpan(300),
    /// How long evidence without a next-update time stays fresh; at most a year.
    max_age: std.Io.Duration = secondsSpan(86400),
};
pub const Evidence = struct {
    crls: []const []const u8 = &.{},
    ocsp: []const []const u8 = &.{},
    /// SignedCertificateTimestampLists delivered beside the certificate (RFC 6962 section 3.3: a
    /// TLS extension, or one the caller took from elsewhere), each over the leaf itself; at most
    /// `TransparencyPolicy.max_lists`. A TLS client adds the one its peer sent. The list an OCSP
    /// response in `ocsp` carries for the leaf is read from it, whenever revocation reads it.
    scts: []const []const u8 = &.{},
};
pub const TransparencyStatus = enum { unchecked, compliant };
/// A log a certificate's SCTs may come from, as the caller's log list names it.
pub const TransparencyLog = struct {
    /// The log's SubjectPublicKeyInfo, DER: an ECDSA P-256 or an RSA key (RFC 6962 section 2.1.4).
    /// Its log ID is the SHA-256 of these bytes, so an ID never names another key.
    key: []const u8,
    /// Who runs the log: logs of one operator count once toward `TransparencyPolicy.operators`.
    operator: []const u8,
    /// When the log stopped being trusted: its SCTs count only when timestamped before this, and
    /// only when embedded in the certificate; a certificate needs one SCT from a log not retired.
    retired: ?std.Io.Timestamp = null,
};
/// Certificate Transparency (RFC 6962): which SCTs make a certificate compliant; a policy that
/// names one fails a certificate without them. The defaults are the counts Chrome's and Apple's
/// policies ask of public certificates; the logs, their states and the list's freshness are the
/// caller's to distribute (inclusion proofs and gossip are not checked here).
pub const TransparencyPolicy = struct {
    /// At least one and at most `max_logs`.
    logs: []const TransparencyLog = &.{},
    /// Distinct logs whose SCTs embedded in the certificate (over its precertificate) make it
    /// compliant: `embedded` for a certificate valid at most `long_lifetime`, `embedded_long`
    /// beyond.
    embedded: u8 = 2,
    embedded_long: u8 = 3,
    long_lifetime: std.Io.Duration = secondsSpan(180 * 86400),
    /// Distinct logs, none retired, whose SCTs delivered beside the certificate make it compliant.
    delivered: u8 = 2,
    /// Distinct operators among the logs counted, either way.
    operators: u8 = 2,
    /// When the log list stops being current: from then on no certificate is compliant, and no
    /// receipt (nor a session resumed from one) holds past it. Null: the caller keeps it current.
    expires: ?std.Io.Timestamp = null,
    pub const max_logs = 256;
    /// The most SCT lists `Evidence.scts` carries, and the highest count a policy asks for.
    pub const max_lists = 4;
    pub const max_count = 16;
};
pub const Policy = struct {
    /// Empty initial set means anyPolicy; otherwise DER OID contents.
    required_policies: []const []const u8 = &.{},
    explicit_policy: bool = false,
    inhibit_mapping: bool = false,
    inhibit_any: bool = false,
    revocation: RevocationPolicy = .{},
    /// Certificate Transparency, borrowed for as long as requests name it; null checks none.
    transparency: ?*const TransparencyPolicy = null,
};
/// A count a limit bounds, typed by what it counts: one type per name, so the same limit read from
/// one options struct passes to another.
pub fn Limit(comptime what: @TypeOf(.counted)) type {
    return aegis.units.Count(Counted(what), usize);
}

fn Counted(comptime what: @TypeOf(.counted)) type {
    _ = what;
    return enum { counted };
}

pub const Limits = struct {
    chain_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
    certificates: Limit(.certificates) = .fromRaw(16),
    depth: Limit(.depth) = .fromRaw(8),
    intermediates: Limit(.intermediates) = .fromRaw(16),
    candidates: Limit(.candidates) = .fromRaw(256),
    parses: Limit(.parses) = .fromRaw(256),
    signatures: Limit(.signatures) = .fromRaw(256),
    rejected: Limit(.rejected) = .fromRaw(256),
    parsed_bytes: aegis.units.Bytes(usize) = .literal("4MiB"),
    receipt_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
    policy_nodes: Limit(.policy_nodes) = .fromRaw(256),
    /// Cumulative subtree visits and compared bytes across all candidate paths.
    constraint_work: Limit(.constraint_work) = .fromRaw(4 * 1024 * 1024),
    /// Cumulative policy visits and compared OID bytes, separate from node storage.
    policy_work: Limit(.policy_work) = .fromRaw(4 * 1024 * 1024),
};
pub const AnchorPolicy = struct {
    check_validity: bool = false,
    server: bool = true,
    client: bool = true,
    /// DER nameConstraints; empty adds no constraints to those in the certificate.
    name_constraints: []const u8 = &.{},
    required_policies: []const []const u8 = &.{},
};
pub const Request = struct {
    /// Leaf first; the remainder are unordered issuer candidates.
    chain: []const []const u8,
    identity: Identity = .none,
    purpose: Purpose = .server,
    /// The calendar time the chain is checked at.
    time: std.Io.Timestamp,
    trust_generation: TrustGeneration,
    policy_generation: PolicyGeneration,
    token: Token = .{},
    mode: Mode = .full,
    policy: Policy = .{},
    pins: []const [32]u8 = &.{},
    evidence: Evidence = .{},
    limits: Limits = .{},
    /// Empty uses default anchor policies, otherwise one per explicit anchor.
    anchor_policies: []const AnchorPolicy = &.{},

    /// Domain separation and length prefixes prevent concatenation ambiguity.
    /// This binds a completion to every input, including evidence and budgets.
    pub fn digest(self: Request) [32]u8 {
        @setRuntimeSafety(true);
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        part(&h, "cloak verification request v3");
        uint(&h, self.token.generation.raw());
        uint(&h, self.token.id.raw());
        uint(&h, self.trust_generation.raw());
        uint(&h, self.policy_generation.raw());
        timestamp(&h, self.time);
        uint(&h, @backingInt(self.mode));
        uint(&h, @backingInt(self.purpose));
        uint(&h, @backingInt(self.identity));
        switch (self.identity) {
            .none => {},
            .dns => |v| part(&h, v),
            .ipv4 => |v| part(&h, &v),
            .ipv6 => |v| part(&h, &v),
        }
        parts(&h, self.chain);
        uint(&h, self.pins.len);
        for (self.pins) |pin| part(&h, &pin);
        parts(&h, self.policy.required_policies);
        uint(&h, @intFromBool(self.policy.explicit_policy));
        uint(&h, @intFromBool(self.policy.inhibit_mapping));
        uint(&h, @intFromBool(self.policy.inhibit_any));
        uint(&h, @backingInt(self.policy.revocation.mode));
        uint(&h, @backingInt(self.policy.revocation.coverage));
        span(&h, self.policy.revocation.clock_skew);
        span(&h, self.policy.revocation.max_age);
        parts(&h, self.evidence.crls);
        parts(&h, self.evidence.ocsp);
        parts(&h, self.evidence.scts);
        uint(&h, @intFromBool(self.policy.transparency != null));
        if (self.policy.transparency) |ct| {
            uint(&h, ct.logs.len);
            for (ct.logs) |log| {
                part(&h, log.key);
                part(&h, log.operator);
                uint(&h, @intFromBool(log.retired != null));
                timestamp(&h, log.retired orelse .zero);
            }
            uint(&h, ct.embedded);
            uint(&h, ct.embedded_long);
            span(&h, ct.long_lifetime);
            uint(&h, ct.delivered);
            uint(&h, ct.operators);
            uint(&h, @intFromBool(ct.expires != null));
            timestamp(&h, ct.expires orelse .zero);
        }
        inline for (@typeInfo(Limits).@"struct".field_names) |f| uint(&h, @field(self.limits, f).raw());
        uint(&h, self.anchor_policies.len);
        for (self.anchor_policies) |p| {
            uint(&h, @intFromBool(p.check_validity));
            uint(&h, @intFromBool(p.server));
            uint(&h, @intFromBool(p.client));
            part(&h, p.name_constraints);
            parts(&h, p.required_policies);
        }
        return h.finalResult();
    }
};
fn part(h: *std.crypto.hash.sha2.Sha256, bytes: []const u8) void {
    @setRuntimeSafety(true);
    uint(h, bytes.len);
    h.update(bytes);
}
fn parts(h: *std.crypto.hash.sha2.Sha256, slices: []const []const u8) void {
    @setRuntimeSafety(true);
    uint(h, slices.len);
    for (slices) |s| part(h, s);
}
/// A signed 96-bit count of nanoseconds, two's complement, big endian.
fn timestamp(h: *std.crypto.hash.sha2.Sha256, t: std.Io.Timestamp) void {
    h.update(&RealNanoseconds.fromTimestamp(t, .exact).encode(.big));
}
fn span(h: *std.crypto.hash.sha2.Sha256, d: std.Io.Duration) void {
    h.update(&Nanoseconds.fromIoDuration(d, .exact).encode(.big));
}
fn uint(h: *std.crypto.hash.sha2.Sha256, n: u64) void {
    @setRuntimeSafety(true);
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, n, .big);
    h.update(&bytes);
}

/// Owned bounded receipt shared by services and verification.
/// Move exactly once; borrow during checks and call deinit once after the final borrower.
/// This local owner/token form is a future aegis handle replacement site.
pub const Verification = struct {
    gpa: std.mem.Allocator,
    path: []const []const u8,
    identity: Identity,
    purpose: Purpose,
    trust_generation: TrustGeneration,
    policy_generation: PolicyGeneration,
    /// The request's time.
    validation_time: std.Io.Timestamp,
    /// The start of the last second the receipt holds for.
    expires: std.Io.Timestamp,
    revocation: RevocationStatus = .unchecked,
    revocation_expires: ?std.Io.Timestamp = null,
    /// Certificate Transparency's verdict; a compliant one holds no longer than `expires`.
    transparency: TransparencyStatus = .unchecked,
    authenticated: bool,
    request_digest: [32]u8,
    token: Token,
    storage: []u8,
    identity_storage: ?[]u8 = null,
    pub const InitError = std.mem.Allocator.Error || error{VerificationLimit};
    pub fn init(gpa: std.mem.Allocator, request: Request, path: []const []const u8, authenticated: bool, expires: std.Io.Timestamp) InitError!Verification {
        @setRuntimeSafety(true);
        if (path.len == 0 or request.chain.len == 0 or !std.mem.eql(u8, path[0], request.chain[0])) return error.VerificationLimit;
        const name_bytes: usize = if (request.identity == .dns) request.identity.dns.len else 0;
        if (name_bytes > 253) return error.VerificationLimit;
        var size: usize = 0;
        for (path) |der| size = (aegis.int.Checked(usize).init(size).add(der.len) catch return error.VerificationLimit).raw();
        const descriptors = (aegis.int.Checked(usize).init(path.len).mul(@sizeOf([]const u8)) catch return error.VerificationLimit).raw();
        const owned_bytes = (aegis.int.Checked(usize).init(size).add(std.math.add(usize, descriptors, name_bytes) catch return error.VerificationLimit) catch return error.VerificationLimit).raw();
        if (bound.over(owned_bytes, request.limits.receipt_bytes) or bound.over(path.len, request.limits.depth)) return error.VerificationLimit;
        const storage = try gpa.alloc(u8, size);
        errdefer gpa.free(storage);
        const chain = try gpa.alloc([]const u8, path.len);
        errdefer gpa.free(chain);
        var cursor: usize = 0;
        for (path, chain) |der, *out| {
            out.* = storage[cursor..][0..der.len];
            @memcpy(storage[cursor..][0..der.len], der);
            cursor += der.len;
        }
        var identity = request.identity;
        const identity_storage: ?[]u8 = switch (identity) {
            .dns => |name| try gpa.dupe(u8, name),
            else => null,
        };
        errdefer if (identity_storage) |copy| gpa.free(copy);
        if (identity_storage) |copy| identity = .{ .dns = copy };
        return .{ .gpa = gpa, .path = chain, .storage = storage, .identity = identity, .identity_storage = identity_storage, .purpose = request.purpose, .trust_generation = request.trust_generation, .policy_generation = request.policy_generation, .validation_time = request.time, .expires = expires, .authenticated = authenticated and request.mode == .full, .request_digest = request.digest(), .token = request.token };
    }
    pub const CheckError = error{ WrongVerificationRequest, Unauthenticated, VerificationExpired };
    pub fn check(self: Verification, request: Request) CheckError!void {
        @setRuntimeSafety(true);
        if (request.chain.len == 0) return error.WrongVerificationRequest;
        if (!aegis.secret.equal(32, &self.request_digest, &request.digest()).declassify("a request mismatch is refused") or !self.token.eql(request.token)) return error.WrongVerificationRequest;
        if (self.purpose != request.purpose or self.trust_generation != request.trust_generation or self.policy_generation != request.policy_generation or self.path.len == 0 or !std.mem.eql(u8, self.path[0], request.chain[0])) return error.WrongVerificationRequest;
        switch (self.identity) {
            .none => if (request.identity != .none) return error.WrongVerificationRequest,
            .dns => |name| if (request.identity != .dns or !std.mem.eql(u8, name, request.identity.dns)) return error.WrongVerificationRequest,
            .ipv4 => |ip| if (request.identity != .ipv4 or !std.mem.eql(u8, &ip, &request.identity.ipv4)) return error.WrongVerificationRequest,
            .ipv6 => |ip| if (request.identity != .ipv6 or !std.mem.eql(u8, &ip, &request.identity.ipv6)) return error.WrongVerificationRequest,
        }
        if (request.mode == .full and !self.authenticated) return error.Unauthenticated;
        if (!sameInstant(self.validation_time, request.time) or seconds(self.expires) < seconds(request.time)) return error.VerificationExpired;
    }
    pub fn deinit(self: *Verification) void {
        @setRuntimeSafety(true);
        self.gpa.free(self.path);
        self.gpa.free(self.storage);
        if (self.identity_storage) |s| self.gpa.free(s);
        self.* = undefined;
    }
};
