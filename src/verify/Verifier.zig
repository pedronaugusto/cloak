//! Portable bounded path search. Inputs and time are supplied; no I/O or clock.
const std = @import("std");
const bound = @import("../limit.zig");
const aegis = @import("aegis");
const Der = @import("../wire/Der.zig");
const C = @import("../certificate.zig");
const T = @import("../types.zig");
const V = @import("../types.zig").Verification;
const identity = @import("identity.zig");
const signatures = @import("signature.zig");
const constraints = @import("constraints.zig");
const policies = @import("policy.zig");
const revocation = @import("revocation.zig");
const transparency = @import("transparency.zig");
pub const Request = T.Request;
pub const VerifyError = C.ParseError || identity.Error || signatures.Error || constraints.Error || policies.Error || revocation.Error || transparency.Error || V.InitError || error{ VerificationLimit, NoTrustedPath, InvalidValidity, InvalidCa, InvalidAnchorPolicy };
const Work = @import("Work.zig");
const Counters = struct { candidates: usize = 0, parses: usize = 0, signatures: usize = 0, rejected: usize = 0, parsed_bytes: usize = 0 };
/// Where the search looks for issuers.
const Sources = struct {
    /// The request's certificates after the leaf, each once.
    chain: []const []const u8,
    anchors: *const C.Issuers,
};
const Search = struct {
    gpa: std.mem.Allocator,
    request: T.Request,
    path: []C.Certificate,
    count: usize = 0,
    work: Counters = .{},
    receipt: ?V = null,
    /// Why the last path that met everything else failed Certificate Transparency: the verdict
    /// when no path is accepted.
    transparency_failure: ?transparency.Error = null,
    /// The revocation check's refusal of a path that passed everything before it: what the
    /// verification reports when no path is accepted (a revoked leaf is Revoked, not untrusted).
    revocation_failure: ?revocation.Error = null,
    constraint_work: Work,
    policy_work: Work,

    fn init(gpa: std.mem.Allocator, request: T.Request, capacity: usize) VerifyError!*Search {
        @setRuntimeSafety(true);
        const self = try gpa.create(Search);
        errdefer gpa.destroy(self);
        const path = try gpa.alloc(C.Certificate, capacity);
        errdefer gpa.free(path);
        self.* = .{ .gpa = gpa, .request = request, .path = path, .constraint_work = .{ .remaining = request.limits.constraint_work.raw() }, .policy_work = .{ .remaining = request.limits.policy_work.raw() } };
        return self;
    }
    fn deinit(self: *Search) void {
        @setRuntimeSafety(true);
        self.gpa.free(self.path);
        const gpa = self.gpa;
        self.* = undefined;
        gpa.destroy(self);
    }
    fn charge(self: *Search, comptime field: []const u8, amount: usize) VerifyError!void {
        @setRuntimeSafety(true);
        const sum = aegis.int.Checked(usize).init(@field(self.work, field)).add(amount) catch return error.VerificationLimit;
        if (sum.compare(.init(@field(self.request.limits, field).raw())) == .gt) return error.VerificationLimit;
        @field(self.work, field) = sum.raw();
    }
    fn parse(self: *Search, der: []const u8) VerifyError!C.Certificate {
        @setRuntimeSafety(true);
        try self.charge("parses", 1);
        try self.charge("parsed_bytes", der.len);
        return C.parse(der, .{ .bytes = self.request.limits.chain_bytes.raw() });
    }
    /// Why no path was accepted: the last revocation refusal, else the last transparency one,
    /// else no path to an anchor.
    fn failure(self: *const Search) VerifyError {
        if (self.revocation_failure) |err| return err;
        if (self.transparency_failure) |err| return err;
        return error.NoTrustedPath;
    }

    /// Whether a path from the last certificate reaches one of the anchors.
    fn search(self: *Search, sources: *const Sources) VerifyError!bool {
        @setRuntimeSafety(true);
        const child = &self.path[self.count - 1];
        // Charge every discovery, including unmatched same-subject floods.
        for (try self.anchorsNamed(sources.anchors, child.subject)) |anchor| {
            try self.charge("candidates", 1);
            if (std.mem.eql(u8, anchor.der, child.der)) {
                if (try self.accept(anchor.index)) return true;
                try self.charge("rejected", 1);
            }
        }
        if (self.count >= self.path.len) return false;
        // Consistent AKI/SKI candidates first; hint mismatch never suppresses a path.
        for (0..2) |priority| {
            for (try self.anchorsNamed(sources.anchors, child.issuer)) |anchor| {
                try self.charge("candidates", 1);
                if (self.cycle(anchor.der)) continue;
                const issuer = self.parse(anchor.der) catch |err| {
                    if (err == error.VerificationLimit) return err;
                    try self.charge("rejected", 1);
                    continue;
                };
                if (!C.Name.equal(child.issuer, issuer.subject) or (akiConsistent(child, &issuer) != (priority == 0))) continue;
                if (!try self.link(child, &issuer, true)) continue;
                self.path[self.count] = issuer;
                self.count += 1;
                const accepted = try self.accept(anchor.index);
                self.count -= 1;
                if (accepted) return true;
                try self.charge("rejected", 1);
            }
            for (sources.chain) |der| {
                try self.charge("candidates", 1);
                if (self.cycle(der)) continue;
                const issuer = self.parse(der) catch |err| {
                    if (err == error.VerificationLimit) return err;
                    try self.charge("rejected", 1);
                    continue;
                };
                if (!C.Name.equal(child.issuer, issuer.subject) or (akiConsistent(child, &issuer) != (priority == 0))) continue;
                if (bound.over(self.caBelow() + @intFromBool(!issuer.selfIssued()), self.request.limits.intermediates)) continue;
                if (!try self.link(child, &issuer, false)) continue;
                self.path[self.count] = issuer;
                self.count += 1;
                const accepted = try self.search(sources);
                self.count -= 1;
                if (accepted) return true;
                try self.charge("rejected", 1);
            }
        }
        return false;
    }
    /// The anchors whose subject is `name`. The lookup is charged, whatever it finds.
    fn anchorsNamed(self: *Search, anchors: *const C.Issuers, name: []const u8) VerifyError![]const C.Issuers.Entry {
        @setRuntimeSafety(true);
        try self.charge("candidates", 1);
        return anchors.find(name);
    }
    /// `candidates`, each once and in their order, in `out`, which has room for them all. Done once,
    /// before the search, so that a pass over them is charged one for each, and the default
    /// `Limits.candidates` has room for the default `Limits.certificates` in any order, each with one
    /// issuer among them. Each is charged once here too: what comparing one costs is bounded by the
    /// caller's own limits on the count and the bytes of a chain.
    fn distinct(self: *Search, candidates: []const []const u8, out: [][]const u8) VerifyError![]const []const u8 {
        @setRuntimeSafety(true);
        var count: usize = 0;
        for (candidates) |der| {
            try self.charge("candidates", 1);
            for (out[0..count]) |prior| {
                if (std.mem.eql(u8, prior, der)) break;
            } else {
                out[count] = der;
                count += 1;
            }
        }
        return out[0..count];
    }
    fn cycle(self: *const Search, der: []const u8) bool {
        @setRuntimeSafety(true);
        for (self.path[0..self.count]) |cert| if (std.mem.eql(u8, der, cert.der)) return true;
        return false;
    }
    fn link(self: *Search, child: *const C.Certificate, issuer: *const C.Certificate, anchor: bool) VerifyError!bool {
        @setRuntimeSafety(true);
        if (!anchor) {
            if (issuer.serial.len == 1 and issuer.serial[0] == 0) return false;
            if (issuer.x509(35) == null) {
                if (!issuer.selfIssued()) return false;
                try self.charge("signatures", 1);
                signatures.verify(issuer.public_key, issuer.signature_algorithm, issuer.tbs, issuer.signature) catch return false;
            }
            if (issuer.x509(14) == null) return false;
            if (!validAt(issuer, self.request.time)) return false;
            const bc = issuer.x509(19) orelse return false;
            if (!bc.critical) return false;
            const basic = try C.Extensions.basic(bc.value);
            if (!basic.ca) return false;
            if (basic.path_length) |max| if (self.caBelow() > max) return false;
        }
        identity.purpose(issuer, self.request.purpose, true) catch return false;
        try self.charge("signatures", 1);
        signatures.verify(issuer.public_key, child.signature_algorithm, child.tbs, child.signature) catch {
            try self.charge("rejected", 1);
            return false;
        };
        return true;
    }
    fn caBelow(self: *const Search) usize {
        @setRuntimeSafety(true);
        var count: usize = 0;
        for (self.path[1..self.count]) |*cert| if (!cert.selfIssued()) {
            count += 1;
        };
        return count;
    }
    fn accept(self: *Search, anchor_index: usize) VerifyError!bool {
        @setRuntimeSafety(true);
        const ap: T.AnchorPolicy = if (self.request.anchor_policies.len == 0) .{} else self.request.anchor_policies[anchor_index];
        if (bound.over(ap.name_constraints.len, self.request.limits.chain_bytes) or bound.over(ap.required_policies.len, self.request.limits.policy_nodes)) return error.VerificationLimit;
        const anchor = &self.path[self.count - 1];
        if ((self.request.purpose == .server and !ap.server) or (self.request.purpose == .client and !ap.client)) return false;
        if (ap.check_validity and !validAt(anchor, self.request.time)) return false;
        identity.purpose(anchor, self.request.purpose, self.count > 1) catch return false;
        if (anchor.x509(19)) |bc| {
            const basic = try C.Extensions.basic(bc.value);
            // One that says it is no CA vouches for itself alone (RFC 5280 4.2.1.9); one that says
            // nothing of it is an anchor because the caller made it one.
            if (!basic.ca and self.count > 1) return false;
            if (basic.path_length) |max| {
                var below: usize = 0;
                for (self.path[@min(1, self.count - 1) .. self.count - 1]) |*cert| if (!cert.selfIssued()) {
                    below += 1;
                };
                if (below > max) return false;
            }
        }
        @call(.never_inline, constraints.check, .{ self.path[0..self.count], ap.name_constraints, &self.constraint_work }) catch |err| {
            if (err == error.DerLimit or err == error.VerificationLimit) return err;
            return false;
        };
        @call(.never_inline, policies.check, .{ self.gpa, self.path[0..self.count], self.request.policy, ap.required_policies, self.request.limits.policy_nodes.raw(), &self.policy_work }) catch |err| {
            if (err == error.OutOfMemory or err == error.VerificationLimit) return err;
            return false;
        };
        const evidence = revocation.check(self.path[0..self.count], T.RealSeconds.fromTimestampClamped(self.request.time, .down).raw(), self.request.policy.revocation, self.request.evidence) catch |err| {
            if (err == error.VerificationLimit) return err;
            self.revocation_failure = err;
            return false;
        };
        // Certificate Transparency: the leaf's SCTs over this path's issuer key. Each signature
        // it verifies is charged like the path's.
        var left = (self.request.limits.signatures.sub(.fromRaw(self.work.signatures)) catch aegis.assert.never("charged work never passes its limit")).raw();
        const transparent = transparency.check(self.gpa, self.path[0..self.count], T.RealMilliseconds.fromTimestampClamped(self.request.time, .down).raw(), self.request.policy.transparency, self.request.evidence.scts, evidence.scts, &left) catch |err| switch (err) {
            error.MissingTransparency, error.InvalidTransparency => {
                self.work.signatures = (self.request.limits.signatures.sub(.fromRaw(left)) catch aegis.assert.never("what is left is within the limit")).raw();
                self.transparency_failure = err;
                return false;
            },
            else => return err,
        };
        self.work.signatures = (self.request.limits.signatures.sub(.fromRaw(left)) catch aegis.assert.never("what is left is within the limit")).raw();
        var expires = self.path[0].not_after;
        for (self.path[0 .. self.count - 1]) |*cert| expires = @min(expires, cert.not_after);
        if (ap.check_validity) expires = @min(expires, anchor.not_after);
        if (evidence.expires) |deadline| expires = @min(expires, deadline);
        if (transparent.expires) |deadline| expires = @min(expires, deadline);
        var der: [16][]const u8 = undefined;
        for (self.path[0..self.count], 0..) |*cert, i| der[i] = cert.der;
        var receipt = try V.init(self.gpa, self.request, der[0..self.count], true, T.RealSeconds.fromRaw(expires).toTimestamp());
        receipt.revocation = evidence.status;
        receipt.revocation_expires = if (evidence.expires) |deadline| T.RealSeconds.fromRaw(deadline).toTimestamp() else null;
        receipt.transparency = transparent.status;
        self.receipt = receipt;
        return true;
    }
};
/// Checks `request` against `anchors`, of which there may be any number: they are indexed by subject for
/// this call. An anchor given twice is held to the first of its policies in `Request.anchor_policies`,
/// and one that does not parse is no anchor and stops none of the others. For several requests against
/// the same anchors, keep a `certificate.Issuers` and call `indexed`.
pub fn verify(gpa: std.mem.Allocator, request: T.Request, anchors: []const []const u8) VerifyError!V {
    @setRuntimeSafety(true);
    // The caller gave these anchors: the index takes them all.
    var index = try C.Issuers.init(gpa, anchors, .{ .anchors = anchors.len, .bytes = std.math.maxInt(usize) });
    defer index.deinit();
    return indexed(gpa, request, &index);
}
/// `verify` against the anchors of an index the caller keeps, as a trust snapshot does.
pub fn indexed(gpa: std.mem.Allocator, request: T.Request, index: *const C.Issuers) VerifyError!V {
    @setRuntimeSafety(true);
    try bounds(request, index.anchors.len);
    try identity.validate(request.identity, request.purpose);
    // Portable paths use supplied candidates plus at most one explicit anchor.
    // The depth cap is at most sixteen, so the addition below cannot overflow.
    const capacity = if (bound.reached(request.chain.len, request.limits.depth)) request.limits.depth.raw() else request.chain.len + 1;
    const state = try Search.init(gpa, request, capacity);
    defer state.deinit();
    state.path[0] = try state.parse(request.chain[0]);
    state.count = 1;
    try identity.pins(&state.path[0], request.pins);
    if (request.mode == .none) return V.init(gpa, request, request.chain[0..1], false, T.RealSeconds.fromRaw(state.path[0].not_after).toTimestamp());
    try leafFloors(&state.path[0], request);
    const buffer = try gpa.alloc([]const u8, request.chain.len - 1);
    defer gpa.free(buffer);
    if (!try state.search(&.{ .chain = try state.distinct(request.chain[1..], buffer), .anchors = index })) return state.failure();
    return state.receipt.?;
}
/// Whether `cert` is valid at `time`, both ends included, to the whole second its times count.
fn validAt(cert: *const C.Certificate, time: std.Io.Timestamp) bool {
    @setRuntimeSafety(true);
    const second = T.RealSeconds.fromTimestampClamped(time, .down).raw();
    return second >= cert.not_before and second <= cert.not_after;
}
fn leafFloors(cert: *const C.Certificate, request: T.Request) VerifyError!void {
    @setRuntimeSafety(true);
    if (cert.serial.len == 1 and cert.serial[0] == 0) return error.InvalidCertificate;
    if (!cert.selfIssued() and cert.x509(35) == null) return error.InvalidCertificate;
    if (!validAt(cert, request.time)) return error.InvalidValidity;
    try identity.check(cert, request.identity);
    try identity.purpose(cert, request.purpose, false);
}
fn bounds(request: T.Request, anchors: usize) VerifyError!void {
    @setRuntimeSafety(true);
    if (request.chain.len == 0 or bound.over(request.chain.len, request.limits.certificates) or bound.none(request.limits.depth) or bound.above(request.limits.depth, 16)) return error.VerificationLimit;
    var bytes: usize = 0;
    for (request.chain) |cert| bytes = (aegis.int.Checked(usize).init(bytes).add(cert.len) catch return error.VerificationLimit).raw();
    if (bound.over(bytes, request.limits.chain_bytes) or bound.over(request.pins.len, request.limits.candidates) or bound.over(request.policy.required_policies.len, request.limits.policy_nodes)) return error.VerificationLimit;
    if (request.evidence.scts.len > T.TransparencyPolicy.max_lists) return error.VerificationLimit;
    if (request.policy.transparency) |policy| try transparency.validate(policy.*);
    if (request.anchor_policies.len != 0 and request.anchor_policies.len != anchors) return error.InvalidAnchorPolicy;
}
fn akiConsistent(child: *const C.Certificate, issuer: *const C.Certificate) bool {
    @setRuntimeSafety(true);
    const aki = child.x509(35) orelse return true;
    const ski = issuer.x509(14) orelse return true;
    var r = C.Extensions.sequence(aki.value) catch return false;
    if (r.peek() != 0x80) return true;
    const id = (r.next() catch return false).value;
    const key = Der.single(ski.value, 4) catch return false;
    return std.mem.eql(u8, id, key.value);
}
test {
    _ = @import("Verifier_test.zig");
}

/// The driver must first establish OS policy success with retrieval disabled.
/// This checks its selected chain, each certificate's issuer named and its signature good; it never
/// searches or authorizes an anchor.
pub fn nativePath(gpa: std.mem.Allocator, request: T.Request, selected_chain: []const []const u8) VerifyError!V {
    @setRuntimeSafety(true);
    return nativePathTo(gpa, request, selected_chain, &.{});
}

/// `nativePath` over a chain the OS selected among explicit `anchors`. When the request has
/// `anchor_policies`, one per anchor, the chain must end at one of them, byte for byte, and is
/// held to that anchor's policy. Without policies the end is not compared: the OS verdict alone
/// says the chain reaches an anchor, as in `nativePath`.
pub fn nativePathTo(gpa: std.mem.Allocator, request: T.Request, selected_chain: []const []const u8, anchors: []const []const u8) VerifyError!V {
    @setRuntimeSafety(true);
    try bounds(request, anchors.len);
    if (selected_chain.len == 0 or bound.over(selected_chain.len, request.limits.depth) or !std.mem.eql(u8, selected_chain[0], request.chain[0])) return error.InvalidAnchorPolicy;
    if (request.mode == .none) return verify(gpa, request, anchors);
    const last = selected_chain[selected_chain.len - 1];
    const anchor: usize = if (request.anchor_policies.len == 0) 0 else for (anchors, 0..) |der, index| {
        if (std.mem.eql(u8, der, last)) break index;
    } else return error.InvalidAnchorPolicy;
    try identity.validate(request.identity, request.purpose);
    const state = try Search.init(gpa, request, selected_chain.len);
    defer state.deinit();
    for (selected_chain, 0..) |der, index| {
        state.path[index] = try state.parse(der);
        state.count = index;
        if (index != selected_chain.len - 1 or index == 0) {
            if (!validAt(&state.path[index], request.time)) return error.InvalidValidity;
        }
        if (index > 0) {
            const child = &state.path[index - 1];
            const issuer = &state.path[index];
            if (!C.Name.equal(child.issuer, issuer.subject) or !try state.link(child, issuer, index == selected_chain.len - 1)) return error.InvalidCa;
        }
        state.count = index + 1;
    }
    try leafFloors(&state.path[0], request);
    try identity.pins(&state.path[0], request.pins);
    if (!try state.accept(anchor)) return state.failure();
    return state.receipt.?;
}
