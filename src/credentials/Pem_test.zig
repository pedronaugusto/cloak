const std = @import("std");
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const Pem = @import("Pem.zig");
test "credential PEM strict armor and bounded inputs" {
    @setRuntimeSafety(true);
    var pem = Pem.init("junk-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----");
    try expect.failure(error.InvalidPem, pem.next(std.testing.allocator, 1024));
    pem = Pem.init("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----");
    try expect.failure(error.InputLimit, pem.next(std.testing.allocator, 8));
    var block = (try pem.next(std.testing.allocator, 1024)).?;
    defer block.deinit(std.testing.allocator);
    try expect.equalSlices(u8, &.{0}, block.der);
    try expect.equal(@as(?Pem.Block, null), try pem.next(std.testing.allocator, 1024));
}
test "credential PEM skips text before a block and after the last" {
    @setRuntimeSafety(true);
    const gpa = std.testing.allocator;
    // Attributes before the first block, as a PKCS #12 export writes them, a comment before
    // the second, and the trailing blank lines a file may end with.
    var pem = Pem.init("Bag Attributes\n    localKeyID: 01\nsubject=/CN=x\n-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n" ++
        "# second\n  -----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n" ++ "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n");
    var first = (try pem.next(gpa, 1024)).?;
    defer first.deinit(gpa);
    try expect.equalSlices(u8, &.{0}, first.der);
    var second = (try pem.next(gpa, 1024)).?;
    defer second.deinit(gpa);
    try std.testing.expectEqualStrings("CERTIFICATE", second.label);
    try expect.equalSlices(u8, &.{1}, second.der);
    try expect.equal(@as(?Pem.Block, null), try pem.next(gpa, 1024));
    const block = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";
    // Text a reader skips, a line of hyphens and a last line without its break among it.
    for ([_][]const u8{ "note\n", "note", "---\nServer certificate\nsubject=CN=x\n---\n", "---", "-----", "see -----END X-----\n" }) |text| {
        const annotated = try std.mem.concat(gpa, u8, &.{ block, text });
        defer gpa.free(annotated);
        pem = Pem.init(annotated);
        var only = (try pem.next(gpa, 1024)).?;
        defer only.deinit(gpa);
        try expect.equal(@as(?Pem.Block, null), try pem.next(gpa, 1024));
        try expect.equal(@as(?Pem.Block, null), try pem.next(gpa, 1024));
    }
    // What is left of another block: its END line, or a BEGIN marker the text ends inside of.
    for ([_][]const u8{ "Zg==\n-----END X-----\n", "-----B", "note\n  -----BEGIN", "-----BEGIN ", "-----BEGIN X-----\n" }) |text| {
        const cut = try std.mem.concat(gpa, u8, &.{ block, text });
        defer gpa.free(cut);
        pem = Pem.init(cut);
        var only = (try pem.next(gpa, 1024)).?;
        defer only.deinit(gpa);
        try expect.failure(error.InvalidPem, pem.next(gpa, 1024));
    }
    // Text without a block is not PEM.
    pem = Pem.init("note\n");
    try expect.failure(error.InvalidPem, pem.next(gpa, 1024));
}
test "credential PEM allocation failures" {
    @setRuntimeSafety(true);
    var no_resize = shakedown.alloc.NoResize.init(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(no_resize.allocator(), parse, .{});
}
fn parse(gpa: std.mem.Allocator) !void {
    @setRuntimeSafety(true);
    var pem = Pem.init("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----");
    var block = (try pem.next(gpa, 1024)).?;
    defer block.deinit(gpa);
}

test "F06 catalogue_key_import_failure_and_kdf_budget (the armor limit precedes the whitespace scan)" {
    @setRuntimeSafety(true);
    var pem = Pem.init("                  ");
    try expect.failure(error.InputLimit, pem.next(std.testing.failing_allocator, 8));
    pem = Pem.init("        ");
    try expect.equal(@as(?Pem.Block, null), try pem.next(std.testing.failing_allocator, 8));
}

// Observe erasure at the domain boundary where known synthetic private armor
// buffers are released. NoResize owns scheduling; this observer adds no faults.
const Erasure = struct {
    backing: std.mem.Allocator,
    observed: usize = 0,
    dirty: usize = 0,
    zeros: usize = 0,
    fn allocator(owner: *Erasure) std.mem.Allocator {
        @setRuntimeSafety(true);
        return .{ .ptr = owner, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn context(raw: *anyopaque) *Erasure {
        @setRuntimeSafety(true);
        return @ptrCast(@alignCast(raw)); // this vtable receives the live aligned Erasure owned by the test
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        @setRuntimeSafety(true);
        return context(raw).backing.rawAlloc(len, alignment, ret);
    }
    fn resize(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        @setRuntimeSafety(true);
        return context(raw).backing.rawResize(bytes, alignment, len, ret);
    }
    fn remap(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) ?[*]u8 {
        @setRuntimeSafety(true);
        return context(raw).backing.rawRemap(bytes, alignment, len, ret);
    }
    fn free(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ret: usize) void {
        @setRuntimeSafety(true);
        const owner = context(raw);
        // This fixture allocates exactly six compact bytes and one DER byte.
        // The public END marker has a different length and is not secret-owned.
        if (bytes.len == 6 or bytes.len == 1) {
            owner.observed += 1;
            const zero = std.mem.allEqual(u8, bytes, 0);
            // SecretBytes calls rawFree after full-capacity erasure in every mode.
            owner.zeros += @intFromBool(zero);
            owner.dirty += @intFromBool(!zero);
        }
        owner.backing.rawFree(bytes, alignment, ret);
    }
};
test "F06 catalogue_key_import_failure_and_kdf_budget (owned PEM buffers clear before their raw free)" {
    @setRuntimeSafety(true);
    var no_resize = shakedown.alloc.NoResize.init(std.testing.allocator);
    var erasure: Erasure = .{ .backing = no_resize.allocator() };
    try std.testing.checkAllAllocationFailures(erasure.allocator(), erased, .{});
    try std.testing.expect(erasure.observed >= 4);
    try expect.equal(@as(usize, 0), erasure.dirty);
    try expect.equal(erasure.observed, erasure.zeros);
}
fn erased(gpa: std.mem.Allocator) !void {
    @setRuntimeSafety(true);
    var pem = Pem.init("-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----");
    var block = (try pem.next(gpa, 1024)).?;
    block.deinit(gpa);
    pem = Pem.init("-----BEGIN PRIVATE KEY-----\nAB==\n-----END PRIVATE KEY-----");
    const result = pem.next(gpa, 1024) catch |err| {
        if (err == error.OutOfMemory) return err;
        try std.testing.expect(err == error.InvalidPem);
        return;
    };
    if (result) |value| {
        var unexpected = value;
        unexpected.deinit(gpa);
    }
    return error.InvalidArmorAccepted;
}
