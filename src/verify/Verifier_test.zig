const std = @import("std");
const expect = @import("shakedown").expect;
const V = @import("Verifier.zig");
test "portable verifier rejects empty chains and work budget overflow" {
    try expect.failure(error.VerificationLimit, V.verify(std.testing.allocator, .{ .chain = &.{}, .time = .fromNanoseconds(0 * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) }, &.{}));
}

const C = @import("../certificate.zig");
const T = @import("../types.zig");
const shakedown = @import("shakedown");
const testdata = @import("testdata");
const root = testdata.file("verify/fixtures/vectors/p256.der");
const leaf = testdata.file("verify/fixtures/vectors/leaf.der");
fn request() T.Request {
    return .{ .chain = &.{leaf}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, std.fmt.parseInt(i64, testdata.file("verify/fixtures/vectors/time.txt"), 10) catch unreachable) * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(2) };
}
test "portable selected path identity pins limits and native floors" {
    var req = request();
    var receipt = try V.verify(std.testing.allocator, req, &.{ root, root });
    defer receipt.deinit();
    try expect.equal(@as(usize, 2), receipt.path.len);
    try receipt.check(req);
    var native = try V.nativePath(std.testing.allocator, req, &.{ leaf, root });
    defer native.deinit();
    try native.check(req);
    try expect.failure(error.InvalidAnchorPolicy, V.nativePath(std.testing.allocator, req, &.{root}));
    req.identity = .{ .dns = "attacker.example" };
    try expect.failure(error.IdentityMismatch, V.verify(std.testing.allocator, req, &.{root}));
    req = request();
    req.pins = &.{@splat(0)};
    try expect.failure(error.PinMismatch, V.verify(std.testing.allocator, req, &.{root}));
    req.mode = .none;
    try expect.failure(error.PinMismatch, V.verify(std.testing.allocator, req, &.{}));
    req.pins = &.{};
    var unauthenticated = try V.verify(std.testing.allocator, req, &.{});
    defer unauthenticated.deinit();
    try std.testing.expect(!unauthenticated.authenticated);
    var native_none = try V.nativePath(std.testing.allocator, req, &.{ leaf, root });
    defer native_none.deinit();
    try std.testing.expect(!native_none.authenticated);
    req = request();
    req.limits.candidates = .fromRaw(0);
    try expect.failure(error.VerificationLimit, V.verify(std.testing.allocator, req, &.{root}));
}
test "a native selected path is held to the policy of the explicit anchor it ends at" {
    const gpa = std.testing.allocator;
    const other = testdata.file("verify/fixtures/vectors/p384.der");
    const anchors: []const []const u8 = &.{ other, root };
    var req = request();
    req.anchor_policies = &.{ .{ .server = false }, .{ .check_validity = true } };
    var receipt = try V.nativePathTo(gpa, req, &.{ leaf, root }, anchors);
    defer receipt.deinit();
    try receipt.check(req);
    try std.testing.expect(receipt.authenticated);
    // The same policies the other way round: this anchor's allows no server.
    req.anchor_policies = &.{ .{}, .{ .server = false } };
    try expect.failure(error.NoTrustedPath, V.nativePathTo(gpa, req, &.{ leaf, root }, anchors));
    // One policy per anchor, and an end that is an anchor.
    req.anchor_policies = &.{.{}};
    try expect.failure(error.InvalidAnchorPolicy, V.nativePathTo(gpa, req, &.{ leaf, root }, anchors));
    try expect.failure(error.InvalidAnchorPolicy, V.nativePathTo(gpa, req, &.{ leaf, root }, &.{other}));
    try expect.failure(error.InvalidAnchorPolicy, V.nativePath(gpa, req, &.{ leaf, root }));
}
test "F153 catalogue_revocation_verdict_surfaces (a path refused by its revocation evidence reports why, not that no path was found)" {
    // Found by the OCSP stapling interop rows: a revocation refusal was reported as NoTrustedPath,
    // and a revoked certificate went out as unknown_ca.
    var req = request();
    req.evidence = .{ .ocsp = &.{testdata.file("verify/fixtures/vectors/revoked.ocsp")} };
    try expect.failure(error.Revoked, V.verify(std.testing.allocator, req, &.{root}));
    req.evidence = .{};
    req.policy.revocation.mode = .required;
    try expect.failure(error.MissingRevocation, V.verify(std.testing.allocator, req, &.{root}));
    req.evidence = .{ .ocsp = &.{testdata.file("verify/fixtures/vectors/good.ocsp")} };
    var receipt = try V.verify(std.testing.allocator, req, &.{root});
    defer receipt.deinit();
    try expect.equal(.good, receipt.revocation);
}

test "portable verifier and receipt survive every allocation failure without resize" {
    var n = shakedown.alloc.NoResize.init(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(n.allocator(), allocations, .{});
}
fn allocations(gpa: std.mem.Allocator) !void {
    var receipt = try V.verify(gpa, request(), &.{root});
    defer receipt.deinit();
    try receipt.check(request());
}

test "portable verifier reports bounded common heap and releases path scratch" {
    var counting = shakedown.alloc.Counting.init(std.testing.allocator);
    var receipt = try V.verify(counting.allocator(), request(), &.{root});
    try std.testing.expect(counting.peak_bytes < 65536);
    std.debug.print("VERIFIER common peak heap {d}, retained receipt {d}, Certificate {d} bytes\n", .{ counting.peak_bytes, counting.live_bytes, @sizeOf(C.Certificate) });
    receipt.deinit();
    try expect.equal(@as(usize, 0), counting.live_bytes);
}

test "verification accepts large stores within its discovery budget, indexed for the call or by the caller" {
    const roots: [512][]const u8 = @splat(root);
    var index = try C.Issuers.init(std.testing.allocator, &roots, .{});
    defer index.deinit();
    var receipt = try V.indexed(std.testing.allocator, request(), &index);
    defer receipt.deinit();
    try receipt.check(request());
    var once = try V.verify(std.testing.allocator, request(), &roots);
    defer once.deinit();
    try once.check(request());
    var limited = request();
    limited.limits.candidates = .fromRaw(0);
    try expect.failure(error.VerificationLimit, V.verify(std.testing.allocator, limited, &roots));
    try expect.failure(error.VerificationLimit, V.indexed(std.testing.allocator, limited, &index));
}

test "an anchor given twice is held to the first of its policies, and one that does not parse stops no other" {
    const gpa = std.testing.allocator;
    var req = request();
    // The first and the last are one anchor; the second is none.
    const anchors: []const []const u8 = &.{ root, "\x30\x00", root };
    var index = try C.Issuers.init(gpa, anchors, .{});
    defer index.deinit();
    req.anchor_policies = &.{ .{}, .{ .server = false }, .{ .server = false } };
    var receipt = try V.verify(gpa, req, anchors);
    defer receipt.deinit();
    try receipt.check(req);
    var kept = try V.indexed(gpa, req, &index);
    defer kept.deinit();
    try kept.check(req);
    req.anchor_policies = &.{ .{ .server = false }, .{}, .{} };
    try expect.failure(error.NoTrustedPath, V.verify(gpa, req, anchors));
    try expect.failure(error.NoTrustedPath, V.indexed(gpa, req, &index));
    // One policy for each anchor given, the repeated and the unread among them.
    req.anchor_policies = &.{ .{}, .{} };
    try expect.failure(error.InvalidAnchorPolicy, V.verify(gpa, req, anchors));
}

test "F23 catalogue_native_receipt_path_token_and_clock (portable and native selected leaves share strict serial and issuer metadata floors)" {
    const zero = testdata.file("verify/fixtures/limbo-zero-serial.der");
    const cert = try C.parse(zero, .{});
    const req: T.Request = .{ .chain = &.{zero}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, cert.not_before) * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    try expect.failure(error.InvalidCertificate, V.verify(std.testing.allocator, req, &.{zero}));
    // A provisional native-selected path must still satisfy the same leaf floor.
    try expect.failure(error.InvalidCertificate, V.nativePath(std.testing.allocator, req, &.{zero}));
}

test "F23 catalogue_native_receipt_path_token_and_clock (a native selected path may hold intermediates absent from the request and still meets the floors)" {
    const selected_leaf = testdata.file("verify/fixtures/offline/leaf.der");
    const selected = &.{ selected_leaf, testdata.file("verify/fixtures/offline/rollover.der"), testdata.file("verify/fixtures/offline/ca.der") };
    const req: T.Request = .{ .chain = &.{selected_leaf}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(@as(i96, std.fmt.parseInt(i64, testdata.file("verify/fixtures/offline/time.txt"), 10) catch unreachable) * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    var receipt = try V.nativePath(std.testing.allocator, req, selected);
    defer receipt.deinit();
    try expect.equal(@as(usize, 3), receipt.path.len);
    try receipt.check(req);
}

test "F14 catalogue_verification_flood_charges_every_branch (signed inputs within the wire cap cannot evade comparison limits)" {
    inline for (.{ 1, 1900 }) |count| {
        const flood_leaf = testdata.file(std.fmt.comptimePrint("verify/fixtures/work/work-leaf-{d}.der", .{count}));
        const issuer = testdata.file(std.fmt.comptimePrint("verify/fixtures/work/work-inter-{d}.der", .{count}));
        const req: T.Request = .{ .chain = &.{ flood_leaf, issuer }, .identity = .{ .dns = "review.example" }, .time = .fromNanoseconds(1791467000 * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1), .limits = .{ .candidates = .fromRaw(16), .parses = .fromRaw(8), .signatures = .fromRaw(2), .rejected = .fromRaw(8), .policy_nodes = .fromRaw(1), .depth = .fromRaw(3) } };
        const anchors = &.{testdata.file("verify/fixtures/work/work-root.der")};
        if (count == 1) {
            var receipt = try V.verify(std.testing.allocator, req, anchors);
            defer receipt.deinit();
            try receipt.check(req);
            var native = try V.nativePath(std.testing.allocator, req, &.{ flood_leaf, issuer, anchors[0] });
            defer native.deinit();
            try native.check(req);
        } else {
            const limited = if (V.verify(std.testing.allocator, req, anchors)) |value| blk: {
                var receipt = value;
                defer receipt.deinit();
                break :blk false;
            } else |err| err == error.VerificationLimit;
            try std.testing.expect(limited);
            try expect.failure(error.VerificationLimit, V.nativePath(std.testing.allocator, req, &.{ flood_leaf, issuer, anchors[0] }));
        }
    }
}

test "a signature-only key asserting encipherment or agreement is refused (RFC 8410, RFC 9881)" {
    // An Ed25519 leaf whose keyUsage adds keyEncipherment, under a P-256 root; x509-limbo
    // covers ML-DSA's rfc9881 cases.
    const anchor = testdata.file("testing/pki/mixed_ca.der");
    const ed25519 = testdata.file("testing/pki/ed25519_key_encipherment.der");
    const req: T.Request = .{ .chain = &.{ed25519}, .identity = .{ .dns = "example.com" }, .time = .fromNanoseconds(1_800_000_000 * std.time.ns_per_s), .trust_generation = .fromRaw(1), .policy_generation = .fromRaw(1) };
    try expect.failure(error.InvalidPurpose, V.verify(std.testing.allocator, req, &.{anchor}));
    // The same root and profile with an ML-DSA-44 leaf that asserts only digitalSignature passes.
    var ok = req;
    ok.chain = &.{testdata.file("testing/pki/mldsa44_classical.der")};
    var receipt = try V.verify(std.testing.allocator, ok, &.{anchor});
    receipt.deinit();
}
