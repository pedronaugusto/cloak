//! Bounded textual armor (RFC 7468), the one reader and the one writer of it. Decoded buffers belong
//! to the caller. `Blocks.zig` is what a project that uses cloak reads it with.
const std = @import("std");
const SecretBytes = @import("aegis").SecretBytes;
const Secret = @import("aegis").Secret;
const Pem = @This();
const Base64 = @import("Base64.zig");
text: []const u8,
offset: usize = 0,
pub const Error = error{ InvalidPem, InputLimit, OutOfMemory };
pub const Block = struct {
    label: []const u8,
    der: []u8,
    // The slice is a borrow; this descriptor alone owns the full DER allocation.
    storage: SecretBytes,
    legacy: bool = false,
    dek: ?[]const u8 = null,
    pub fn deinit(b: *Block, gpa: std.mem.Allocator) void {
        @setRuntimeSafety(true);
        b.storage.deinit(gpa);
        b.* = undefined;
    }
};
pub fn init(text: []const u8) Pem {
    @setRuntimeSafety(true);
    return .{ .text = text };
}
/// One block's text: its label, and its body from the end of the BEGIN marker to the END line.
pub const Frame = struct { label: []const u8, body: []const u8 };

/// The next block's text, its markers checked and its body not yet read: a marker is alone on its
/// line, the END line says the BEGIN line's label, and the label is one RFC 7468 allows. Null after
/// the last block.
pub fn frame(it: *Pem) error{InvalidPem}!?Frame {
    @setRuntimeSafety(true);
    // Text before a block and after the last is permitted and skipped (RFC 7468 section 5.2), as
    // the attributes a PKCS #12 export writes, a bundle's comments and what `openssl s_client`
    // says around a chain are. An END line in it is a block that lost its BEGIN, and no comment.
    const start = boundary(it.text, it.offset) orelse {
        const rest = it.text[it.offset..];
        // Text with no block at all is not PEM.
        if (it.offset == 0 and std.mem.trim(u8, rest, " \t\r\n").len != 0) return error.InvalidPem;
        if (damaged(rest)) return error.InvalidPem;
        it.offset = it.text.len;
        return null;
    };
    if (marker(it.text[0..start], it.offset, end_marker) != null) return error.InvalidPem;
    const from = start + begin_marker.len;
    const label_end = std.mem.findPos(u8, it.text, from, "-----") orelse return error.InvalidPem;
    const label = it.text[from..label_end];
    if (!validLabel(label)) return error.InvalidPem;
    const body_start = label_end + 5;
    if (!blankLine(it.text[body_start..])) return error.InvalidPem;
    const end = marker(it.text, body_start, end_marker) orelse return error.InvalidPem;
    const closing = it.text[end + end_marker.len ..];
    if (!std.mem.startsWith(u8, closing, label) or !std.mem.startsWith(u8, closing[label.len..], "-----")) return error.InvalidPem;
    const after = label.len + 5;
    if (!blankLine(closing[after..])) return error.InvalidPem;
    const body = it.text[body_start..end];
    // A marker inside a body is a block that lost its END.
    if (std.mem.find(u8, body, "-----") != null) return error.InvalidPem;
    it.offset = end + end_marker.len + after;
    return .{ .label = label, .body = body };
}

/// Whether text after the last block is what is left of another one: an END line, or a BEGIN marker
/// the text ends inside of. Cut among the marker's first hyphens it is as if cut before them, which
/// no text shows.
fn damaged(text: []const u8) bool {
    if (marker(text, 0, end_marker) != null) return true;
    const from = if (std.mem.findLastAny(u8, text, "\r\n")) |at| at + 1 else 0;
    const line = std.mem.trimStart(u8, text[from..], " \t");
    return line.len > "-----".len and std.mem.startsWith(u8, begin_marker, line);
}

/// The next block, decoded; null after the last.
pub fn next(it: *Pem, gpa: std.mem.Allocator, max_bytes: usize) Error!?Block {
    @setRuntimeSafety(true);
    if (it.text.len > max_bytes) return error.InputLimit;
    const found = (try it.frame()) orelse return null;
    return try decode(gpa, found, max_bytes);
}

/// A block's body decoded, at most `max_bytes` of it.
pub fn decode(gpa: std.mem.Allocator, found: Frame, max_bytes: usize) Error!Block {
    @setRuntimeSafety(true);
    var compact_owner = try SecretBytes.init(gpa, found.body.len);
    defer compact_owner.deinit(gpa);
    compact_owner.resizeWithinCapacity(found.body.len) catch return error.InputLimit;
    const compact = compact_owner.exposeMut();
    var len: usize = 0;
    var legacy = false;
    var dek: ?[]const u8 = null;
    var lines = std.mem.splitAny(u8, found.body, "\r\n");
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t");
        if (std.mem.startsWith(u8, line, "Proc-Type:")) {
            if (legacy or len != 0 or !std.mem.eql(u8, line, "Proc-Type: 4,ENCRYPTED")) return error.InvalidPem;
            legacy = true;
        } else if (std.mem.startsWith(u8, line, "DEK-Info:")) {
            if (dek != null or len != 0) return error.InvalidPem;
            dek = std.mem.trim(u8, line[9..], " \t");
        } else len += try unwrapLine(compact[len..], line);
    }
    if (legacy != (dek != null)) return error.InvalidPem;
    const size = Base64.size(compact[0..len]) catch return error.InvalidPem;
    if (size == 0 or size > max_bytes) return error.InputLimit;
    var storage = try SecretBytes.init(gpa, size);
    errdefer storage.deinit(gpa);
    storage.resizeWithinCapacity(size) catch return error.InputLimit;
    const der = storage.exposeMut();
    Base64.decode(der, compact[0..len]) catch return error.InvalidPem;
    var block: Block = .{ .label = found.label, .der = der, .storage = undefined, .legacy = legacy, .dek = dek };
    storage.moveInto(&block.storage);
    return block;
}

/// The base64 characters of a body that holds nothing else, in `out`, which is as long as the
/// body: for a block that is public, a trust file's. Returns how many.
pub fn unwrap(out: []u8, body: []const u8) error{InvalidPem}!usize {
    @setRuntimeSafety(true);
    var len: usize = 0;
    var lines = std.mem.splitAny(u8, body, "\r\n");
    while (lines.next()) |raw| len += try unwrapLine(out[len..], std.mem.trim(u8, raw, " \t"));
    return len;
}

/// A line's characters, copied: blanks stand only at its ends (RFC 7468 section 3's `base64line`).
fn unwrapLine(out: []u8, line: []const u8) error{InvalidPem}!usize {
    for (line) |c| if (c == ' ' or c == '\t') return error.InvalidPem;
    @memcpy(out[0..line.len], line);
    return line.len;
}

/// RFC 7468 section 3's label: printable characters other than the hyphen, with one space or hyphen
/// between two of them; here one character at least and 64 at most.
fn validLabel(label: []const u8) bool {
    if (label.len == 0 or label.len > 64) return false;
    var separated = true;
    for (label) |c| {
        const separator = c == ' ' or c == '-';
        if (!separator and (c < 0x21 or c > 0x7e)) return false;
        if (separator and separated) return false;
        separated = separator;
    }
    return !separated;
}

/// Whether nothing but blanks stands before the first line break, or the end.
fn blankLine(text: []const u8) bool {
    for (text) |c| switch (c) {
        ' ', '\t' => {},
        '\r', '\n' => return true,
        else => return false,
    };
    return true;
}

const begin_marker = "-----BEGIN ";
const end_marker = "-----END ";

/// Where the next `-----BEGIN ` that starts a line is, at or after `from`; only blanks may
/// come before it on its line.
pub fn boundary(text: []const u8, from: usize) ?usize {
    return marker(text, from, begin_marker);
}

/// Where the next `wanted` that starts a line is, as `boundary` finds one.
fn marker(text: []const u8, from: usize, wanted: []const u8) ?usize {
    @setRuntimeSafety(true);
    var at = from;
    while (std.mem.findPos(u8, text, at, wanted)) |found| {
        var line = found;
        while (line > 0 and (text[line - 1] == ' ' or text[line - 1] == '\t')) line -= 1;
        if (line == 0 or text[line - 1] == '\n' or text[line - 1] == '\r') return found;
        at = found + 1;
    }
    return null;
}
test {
    @setRuntimeSafety(true);
    _ = Base64;
    _ = @import("Pem_test.zig");
}

/// Writes `der` as one PEM block under `label` (RFC 7468): base64 in lines of 64, in constant time
/// over the bytes, as a key's are read.
pub fn write(writer: *std.Io.Writer, label: []const u8, der: []const u8) std.Io.Writer.Error!void {
    @setRuntimeSafety(true);
    try writer.print("-----BEGIN {s}-----\n", .{label});
    // A key's DER becomes key text: the line it passes through is a secret's.
    var line_owner: Secret([64]u8) = .init(undefined);
    defer line_owner.deinit();
    const line = line_owner.exposeMut();
    var at: usize = 0;
    while (at < der.len) : (at += 48) {
        const chunk = der[at..@min(at + 48, der.len)];
        try writer.writeAll(Base64.encode(line, chunk));
        try writer.writeByte('\n');
    }
    try writer.print("-----END {s}-----\n", .{label});
}
