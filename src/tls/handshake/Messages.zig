//! TLS 1.3 handshake messages after the hello family. Parsed fields borrow their message.
const std = @import("std");
const aegis = @import("aegis");
const Reader = @import("../../wire/Reader.zig");
const Writer = @import("../wire/Writer.zig");
const Authorities = @import("Authorities.zig");
const Extensions = @import("../wire/Extensions.zig");
const transparency = @import("../../verify/transparency.zig");

pub const Type = enum(u8) {
    hello_request = 0,
    client_hello = 1,
    server_hello = 2,
    hello_verify_request = 3,
    new_session_ticket = 4,
    encrypted_extensions = 8,
    certificate = 11,
    server_key_exchange = 12,
    certificate_request = 13,
    server_hello_done = 14,
    certificate_verify = 15,
    client_key_exchange = 16,
    finished = 20,
    /// TLS 1.2's stapled certificate status (RFC 6066 section 8).
    certificate_status = 22,
    key_update = 24,
    compressed_certificate = 25,
    _,
};

pub const ParseError = Reader.ReadError || Extensions.NextError || error{
    InvalidMessage,
    EmptyCertificate,
    CertificateLimit,
    UnsolicitedExtension,
    MissingExtension,
    IllegalParameter,
    UnexpectedMessage,
    /// An extension's body that does not decode as its type defines it.
    DecodeError,
};

/// Splits a message into type and body after checking the enclosing length exactly.
pub fn body(message: []const u8) ParseError!struct { kind: Type, bytes: []const u8 } {
    @setRuntimeSafety(true);
    if (message.len < 4 or std.mem.readInt(u24, message[1..4], .big) != message.len - 4) return error.InvalidLength;
    return .{ .kind = @fromBackingInt(@intCast(message[0])), .bytes = message[4..] };
}

pub const max_certificates = 16;

/// A Certificate: the context and the DER of each entry, leaf first, and the extensions of the
/// leaf's entry this end asked for.
pub const Certificates = struct {
    context: []const u8,
    count: usize,
    total_bytes: usize,
    /// The leaf's extensions this end asked for.
    leaf: Leaf = .{},
};

/// What the leaf's CertificateEntry carries beside its certificate.
pub const Leaf = struct {
    /// delegated_credential's body (RFC 9345).
    delegated: ?[]const u8 = null,
    /// signed_certificate_timestamp's body (RFC 6962 section 3.3.1): a
    /// SignedCertificateTimestampList, which certificate verification reads.
    scts: ?[]const u8 = null,
    /// status_request's OCSPResponse (RFC 8446 section 4.4.2.1, RFC 6066 section 8): the stapled
    /// status, which certificate verification reads as evidence.
    ocsp: ?[]const u8 = null,
};

/// The CertificateEntry extensions this end solicited.
pub const Accept = struct {
    /// delegated_credential (RFC 9345), on the leaf only.
    delegated: bool = false,
    /// signed_certificate_timestamp (RFC 6962, RFC 8446 section 4.4.2), on the leaf only.
    scts: bool = false,
    /// status_request (RFC 8446 section 4.4.2.1), on the leaf only.
    ocsp: bool = false,
};

/// Parses a Certificate message into `out`. An entry extension is accepted only where `accept`
/// solicited it, and read from the leaf's entry alone: a delegated credential (RFC 9345 section
/// 4.1.1: unsolicited is unexpected_message, on another entry illegal_parameter), SCTs (not
/// empty) and an OCSP status (`statusResponse`), both ignored on another entry. Every other
/// extension is unsolicited.
pub fn certificate(message: []const u8, max_count: usize, max_bytes: usize, out: *[max_certificates][]const u8, accept: Accept) ParseError!Certificates {
    @setRuntimeSafety(true);
    const parsed = try body(message);
    if (parsed.kind != .certificate) return error.InvalidMessage;
    var r: Reader = .{ .bytes = parsed.bytes };
    const context = (try r.vector(u8)).bytes;
    var list = try r.vector(u24);
    try r.finish();
    var count: usize = 0;
    var total: usize = 0;
    var leaf: Leaf = .{};
    while (list.pos != list.bytes.len) {
        const der = (try list.vector(u24)).bytes;
        if (der.len == 0) return error.InvalidMessage;
        var ext: Extensions = .{ .reader = try list.vector(u16) };
        // Where nothing was solicited any extension block is unsolicited, well formed or not.
        while (ext.next() catch |err| return if (accept.delegated or accept.scts or accept.ocsp) err else error.UnsolicitedExtension) |item| {
            switch (item.id) {
                delegated_credential => if (!accept.delegated) return error.UnexpectedMessage,
                signed_certificate_timestamp => if (!accept.scts) return error.UnsolicitedExtension,
                status_request => if (!accept.ocsp) return error.UnsolicitedExtension,
                else => return error.UnsolicitedExtension,
            }
            // Past the leaf a solicited status or SCT list may answer for its own certificate (RFC
            // 8446 sections 4.4.2 and 4.4.2.1) and is ignored, never taking the leaf's place; a
            // delegated credential is the end-entity's alone (RFC 9345 section 4.1.1) (F156).
            if (count != 0) {
                if (item.id == delegated_credential) return error.IllegalParameter;
                continue;
            }
            switch (item.id) {
                delegated_credential => leaf.delegated = item.bytes,
                status_request => leaf.ocsp = try statusResponse(item.bytes),
                else => {
                    if (!sctList(item.bytes)) return error.DecodeError;
                    leaf.scts = item.bytes;
                },
            }
        }
        if (count == @min(max_count, max_certificates)) return error.CertificateLimit;
        total = (aegis.int.Checked(usize).init(total).add(der.len) catch return error.CertificateLimit).raw();
        if (total > max_bytes) return error.CertificateLimit;
        out[count] = der;
        count += 1;
    }
    return .{ .context = context, .count = count, .total_bytes = total, .leaf = leaf };
}

/// The delegated_credential extension's number (RFC 9345 section 4.1).
pub const delegated_credential = 34;
/// The signed_certificate_timestamp extension's number (RFC 6962 section 3.3.1).
pub const signed_certificate_timestamp = 18;

/// Whether `bytes` frames as a SignedCertificateTimestampList (RFC 6962 section 3.3):
/// sct_list<1..2^16-1> of SerializedSCT<1..2^16-1>, exactly. What a server delivers is checked
/// on receipt, as its own list is when configured (F155).
pub fn sctList(bytes: []const u8) bool {
    _ = transparency.List.init(bytes) catch return false;
    return true;
}
/// The status_request extension's number (RFC 6066 section 8).
pub const status_request = 5;
/// CertificateStatusType ocsp (RFC 6066 section 8), the one a client asks for.
const status_ocsp = 1;

/// The OCSPResponse of a CertificateStatus body (RFC 6066 section 8): type ocsp, then
/// opaque OCSPResponse<1..2^24-1>; the verifier reads the response itself.
pub fn statusResponse(bytes: []const u8) ParseError![]const u8 {
    @setRuntimeSafety(true);
    var r: Reader = .{ .bytes = bytes };
    if (try r.int(u8) != status_ocsp) return error.IllegalParameter;
    const response = (try r.vector(u24)).bytes;
    try r.finish();
    if (response.len == 0) return error.DecodeError;
    return response;
}

/// A TLS 1.2 CertificateStatus message: its OCSPResponse.
pub fn certificateStatus(message: []const u8) ParseError![]const u8 {
    @setRuntimeSafety(true);
    const parsed = try body(message);
    if (parsed.kind != .certificate_status) return error.InvalidMessage;
    return statusResponse(parsed.bytes);
}

/// The bytes of a CertificateStatus body for `response`, into a `writer`.
fn putStatus(w: *Writer, response: []const u8) BuildError!void {
    if (response.len == 0 or response.len > 0xffffff) return error.BufferTooSmall;
    try w.int(u8, status_ocsp);
    // Bounded by the u24 maximum just above.
    try w.int(u24, @intCast(response.len));
    try w.put(response);
}

/// A TLS 1.2 CertificateStatus carrying `response` (RFC 6066 section 8).
pub fn buildCertificateStatus(out: []u8, response: []const u8) BuildError![]u8 {
    @setRuntimeSafety(true);
    var w: Writer = .{ .bytes = out };
    try header(&w, .certificate_status);
    try putStatus(&w, response);
    return seal(&w);
}

/// Borrowed view of a CertificateRequest.
pub const CertificateRequest = struct {
    context: []const u8,
    /// signature_algorithms body: even-length list of two-byte scheme identifiers.
    schemes: []const u8,
    /// delegated_credential's SignatureSchemeList body (RFC 9345 section 4.1.2), when sent.
    delegated: ?[]const u8 = null,
    /// certificate_authorities (RFC 8446 section 4.2.4): the names the server trusts, each with
    /// its two-byte length, when sent.
    authorities: ?[]const u8 = null,

    /// Whether the server accepts a given scheme for the client's CertificateVerify.
    pub fn accepts(self: CertificateRequest, scheme: u16) bool {
        @setRuntimeSafety(true);
        var at: usize = 0;
        while (at + 2 <= self.schemes.len) : (at += 2) {
            if (std.mem.readInt(u16, self.schemes[at..][0..2], .big) == scheme) return true;
        }
        return false;
    }
};

pub fn certificateRequest(message: []const u8) ParseError!CertificateRequest {
    @setRuntimeSafety(true);
    const parsed = try body(message);
    if (parsed.kind != .certificate_request) return error.InvalidMessage;
    var r: Reader = .{ .bytes = parsed.bytes };
    const context = (try r.vector(u8)).bytes;
    var ext: Extensions = .{ .reader = try r.vector(u16) };
    try r.finish();
    var schemes: ?[]const u8 = null;
    var delegated: ?[]const u8 = null;
    var authorities: ?[]const u8 = null;
    while (try ext.next()) |item| {
        if (item.id == Authorities.extension) {
            authorities = try Authorities.parse(item.bytes);
            continue;
        }
        if (item.id != 13 and item.id != delegated_credential) continue;
        var value: Reader = .{ .bytes = item.bytes };
        const list = (try value.vector(u16)).bytes;
        try value.finish();
        if (list.len < 2 or list.len % 2 != 0) return error.InvalidMessage;
        if (item.id == 13) schemes = list else delegated = list;
    }
    return .{ .context = context, .schemes = schemes orelse return error.MissingExtension, .delegated = delegated, .authorities = authorities };
}

pub const CertificateVerify = struct { scheme: u16, signature: []const u8 };

pub fn certificateVerify(message: []const u8) ParseError!CertificateVerify {
    @setRuntimeSafety(true);
    const parsed = try body(message);
    if (parsed.kind != .certificate_verify) return error.InvalidMessage;
    var r: Reader = .{ .bytes = parsed.bytes };
    const scheme = try r.int(u16);
    const signature = (try r.vector(u16)).bytes;
    try r.finish();
    return .{ .scheme = scheme, .signature = signature };
}

/// Returns verify_data of a Finished message of exactly `len` bytes.
pub fn finished(message: []const u8, len: usize) ParseError![]const u8 {
    @setRuntimeSafety(true);
    const parsed = try body(message);
    if (parsed.kind != .finished or parsed.bytes.len != len) return error.InvalidMessage;
    return parsed.bytes;
}

/// Lifetimes above seven days are illegal (RFC 8446 section 4.6.1).
pub const max_ticket_lifetime = 7 * 24 * 60 * 60;

/// The max_early_data_size of a QUIC ticket that permits early data (RFC 9001 section 4.6.1); there is
/// no other. How much may be sent is the transport's.
pub const quic_early_data = 0xffffffff;

/// `early_data` is the ticket's max_early_data_size, when it permits early data.
pub const Ticket = struct { lifetime: u32, age_add: u32, nonce: []const u8, ticket: []const u8, early_data: ?u32 = null };

/// Validates a NewSessionTicket. Unknown extensions are ignored; early_data is its four-byte limit,
/// whose value the transport may hold it to.
pub fn newSessionTicket(message: []const u8) ParseError!Ticket {
    @setRuntimeSafety(true);
    const parsed = try body(message);
    if (parsed.kind != .new_session_ticket) return error.InvalidMessage;
    var r: Reader = .{ .bytes = parsed.bytes };
    const lifetime = try r.int(u32);
    const age_add = try r.int(u32);
    const nonce = (try r.vector(u8)).bytes;
    const ticket = (try r.vector(u16)).bytes;
    var ext: Extensions = .{ .reader = try r.vector(u16) };
    try r.finish();
    // ticket<1..2^16-1> (RFC 8446 section 4.6.1): an empty one is out of range.
    if (ticket.len == 0) return error.InvalidLength;
    if (lifetime > max_ticket_lifetime) return error.IllegalParameter;
    var early_data: ?u32 = null;
    while (try ext.next()) |item| if (item.id == 42) {
        if (item.bytes.len != 4) return error.InvalidMessage;
        early_data = std.mem.readInt(u32, item.bytes[0..4], .big);
    };
    return .{ .lifetime = lifetime, .age_add = age_add, .nonce = nonce, .ticket = ticket, .early_data = early_data };
}

/// Returns whether the peer asks for an update in return.
pub fn keyUpdate(message: []const u8) ParseError!bool {
    @setRuntimeSafety(true);
    const parsed = try body(message);
    if (parsed.kind != .key_update or parsed.bytes.len != 1) return error.InvalidMessage;
    return switch (parsed.bytes[0]) {
        0 => false,
        1 => true,
        else => error.IllegalParameter,
    };
}

pub const BuildError = Writer.WriteError;

/// A NewSessionTicket; `early_data` is the max_early_data_size of one that permits early data.
pub fn buildNewSessionTicket(out: []u8, ticket: Ticket) BuildError![]u8 {
    @setRuntimeSafety(true);
    var w: Writer = .{ .bytes = out };
    try header(&w, .new_session_ticket);
    try w.int(u32, ticket.lifetime);
    try w.int(u32, ticket.age_add);
    try w.vector(u8, ticket.nonce);
    try w.vector(u16, ticket.ticket);
    if (ticket.early_data) |limit| {
        try w.int(u16, 8);
        try w.put(&.{ 0, 42, 0, 4 });
        try w.int(u32, limit);
    } else try w.int(u16, 0);
    return seal(&w);
}

pub fn header(w: *Writer, kind: Type) BuildError!void {
    try w.int(u8, @backingInt(kind));
    try w.int(u24, 0);
}

pub fn seal(w: *Writer) []u8 {
    @setRuntimeSafety(true);
    // Every builder bounds its body below 2^24 before this length is written.
    std.mem.writeInt(u24, w.bytes[1..4], @intCast(w.pos - 4), .big);
    return w.bytes[0..w.pos];
}

pub fn buildFinished(out: []u8, verify_data: []const u8) BuildError![]u8 {
    @setRuntimeSafety(true);
    var w: Writer = .{ .bytes = out };
    try header(&w, .finished);
    try w.put(verify_data);
    return seal(&w);
}

pub fn buildKeyUpdate(out: []u8, request_peer: bool) BuildError![]u8 {
    @setRuntimeSafety(true);
    var w: Writer = .{ .bytes = out };
    try header(&w, .key_update);
    try w.int(u8, @intFromBool(request_peer));
    return seal(&w);
}

/// A Certificate with an empty context and one entry per DER; the leaf's entry carries the
/// extensions `leaf` gives, every other entry none.
pub fn buildCertificate(out: []u8, context: []const u8, chain: []const []const u8, leaf: Leaf) BuildError![]u8 {
    @setRuntimeSafety(true);
    var w: Writer = .{ .bytes = out };
    try header(&w, .certificate);
    try w.vector(u8, context);
    const list_at = w.pos;
    try w.int(u24, 0);
    for (chain, 0..) |der, i| {
        if (der.len > 0xffffff) return error.BufferTooSmall;
        // Certificate length was just bounded by the u24 maximum.
        try w.int(u24, @intCast(der.len));
        try w.put(der);
        const extensions: Leaf = if (i == 0) leaf else .{};
        const delegated_len = if (extensions.delegated) |bytes| bytes.len + 4 else 0;
        const scts_len = if (extensions.scts) |bytes| bytes.len + 4 else 0;
        const ocsp_len = if (extensions.ocsp) |bytes| bytes.len + 8 else 0;
        if (delegated_len + scts_len + ocsp_len > 0xffff) return error.BufferTooSmall;
        // The extensions were just bounded below the u16 maximum.
        try w.int(u16, @intCast(delegated_len + scts_len + ocsp_len));
        if (extensions.delegated) |credential| {
            try w.int(u16, delegated_credential);
            try w.vector(u16, credential);
        }
        if (extensions.scts) |list| {
            try w.int(u16, signed_certificate_timestamp);
            try w.vector(u16, list);
        }
        if (extensions.ocsp) |response| {
            try w.int(u16, status_request);
            // The extension's length was bounded below the u16 maximum above.
            try w.int(u16, @intCast(response.len + 4));
            try putStatus(&w, response);
        }
    }
    const list_len = w.pos - list_at - 3;
    if (list_len > 0xffffff) return error.BufferTooSmall;
    // The list length was checked against the u24 maximum above.
    std.mem.writeInt(u24, out[list_at..][0..3], @intCast(list_len), .big);
    return seal(&w);
}

/// A CertificateRequest: empty `context` in the handshake, the request's own after it (RFC 8446
/// section 4.3.2), asking for these signature schemes, with delegated_credential listing
/// `delegated` when it is not empty (RFC 9345 section 4.1.2) and certificate_authorities naming
/// `authorities` when it is not empty (RFC 8446 section 4.2.4; checked by `Authorities.validate`).
pub fn buildCertificateRequest(out: []u8, context: []const u8, schemes: []const u16, delegated: []const u16, authorities: []const []const u8) BuildError![]u8 {
    @setRuntimeSafety(true);
    var w: Writer = .{ .bytes = out };
    try header(&w, .certificate_request);
    try w.vector(u8, context);
    const delegated_len: usize = if (delegated.len != 0) 6 + delegated.len * 2 else 0;
    const names_len = Authorities.wireLength(authorities);
    const authorities_len: usize = if (authorities.len != 0) 6 + names_len else 0;
    // Each extension is six bytes of header and its list, bounded by the scheme table and
    // `Authorities.max_bytes`.
    try w.int(u16, @intCast(6 + schemes.len * 2 + delegated_len + authorities_len));
    try schemeList(&w, 13, schemes);
    if (delegated.len != 0) try schemeList(&w, delegated_credential, delegated);
    if (authorities.len != 0) {
        try w.int(u16, Authorities.extension);
        try w.int(u16, @intCast(2 + names_len));
        try w.int(u16, @intCast(names_len));
        try Authorities.write(&w, authorities);
    }
    return seal(&w);
}

/// An extension whose body is a SignatureSchemeList.
fn schemeList(w: *Writer, id: u16, schemes: []const u16) BuildError!void {
    try w.int(u16, id);
    // Bounded by the scheme table.
    try w.int(u16, @intCast(2 + schemes.len * 2));
    try w.int(u16, @intCast(schemes.len * 2));
    for (schemes) |scheme| try w.int(u16, scheme);
}

pub fn buildCertificateVerify(out: []u8, scheme: u16, signature: []const u8) BuildError![]u8 {
    @setRuntimeSafety(true);
    var w: Writer = .{ .bytes = out };
    try header(&w, .certificate_verify);
    try w.int(u16, scheme);
    try w.vector(u16, signature);
    return seal(&w);
}

/// Bytes the CertificateVerify signature covers: 64 spaces, the context label, a zero
/// separator and the transcript hash (RFC 8446 section 4.4.3).
pub const max_signed = 64 + 33 + 1 + 48;
pub fn signedContent(out: *[max_signed]u8, server: bool, transcript: []const u8) []const u8 {
    @setRuntimeSafety(true);
    const label = if (server) "TLS 1.3, server CertificateVerify" else "TLS 1.3, client CertificateVerify";
    @memset(out[0..64], 0x20);
    @memcpy(out[64..][0..label.len], label);
    out[64 + label.len] = 0;
    @memcpy(out[65 + label.len ..][0..transcript.len], transcript);
    return out[0 .. 65 + label.len + transcript.len];
}

test {
    _ = @import("Messages_test.zig");
}
