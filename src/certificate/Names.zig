//! What a certificate or a request says it names, read for a caller that shows it, logs it or maps
//! it to a user: the subjectAltName's entries and a Name's attributes, borrowed from the DER.
//! Reading is no check of a peer: which host a certificate is good for is the verifier's answer to
//! `types.Request.identity`, and no name here is compared to one.
const std = @import("std");
const aegis = @import("aegis");
const Der = @import("../wire/Der.zig");
const Extensions = @import("Extensions.zig");
const Name = @import("Name.zig");

pub const Error = Extensions.Error;

/// One subjectAltName entry (RFC 5280 section 4.2.1.6), its text as the certificate has it.
pub const AltName = union(enum) {
    /// A host name, maybe with a leading `*.`; ASCII, an internationalized one as its A-labels.
    dns: []const u8,
    /// A mailbox, `local@domain`.
    email: []const u8,
    uri: []const u8,
    ip: Address,
    /// A directory name: a Name's DER, for `attributes` and `write`.
    directory: []const u8,
    /// Another form (otherName, ediPartyName, registeredID): its context tag and its content.
    other: Other,

    pub const Address = union(enum) { v4: [4]u8, v6: [16]u8 };
    pub const Other = struct { tag: u8, value: []const u8 };
};

/// The entries of a subjectAltName in their order.
pub const AltNames = struct {
    /// Private: the rest of the extension's SEQUENCE.
    rest: Der.Reader,

    /// Those of an extension's value; none for null, a certificate without the extension.
    pub fn init(value: ?[]const u8) Error!AltNames {
        return .{ .rest = if (value) |der| try Extensions.sequence(der) else .{ .bytes = "" } };
    }

    /// The next entry, held to the rules a certificate's names are parsed under; null after the last.
    pub fn next(names: *AltNames) Error!?AltName {
        @setRuntimeSafety(true);
        if (names.rest.empty()) return null;
        const entry = try names.rest.next();
        try Extensions.general(entry, false);
        return switch (entry.tag) {
            0x81 => .{ .email = entry.value },
            0x82 => .{ .dns = entry.value },
            0x86 => .{ .uri = entry.value },
            // `general` takes four bytes or sixteen.
            0x87 => .{ .ip = if (entry.value.len == 4) .{ .v4 = entry.value[0..4].* } else .{ .v6 = entry.value[0..16].* } },
            0xa4 => .{ .directory = entry.value },
            else => .{ .other = .{ .tag = entry.tag, .value = entry.value } },
        };
    }
};

/// What a Name's attribute is, by its OID (X.520, RFC 4519, PKCS#9).
pub const Kind = enum {
    common_name,
    surname,
    serial_number,
    country,
    locality,
    state,
    street,
    organization,
    organizational_unit,
    title,
    postal_code,
    given_name,
    user_id,
    domain_component,
    email,
    /// Any other; `Attribute.oid` says which.
    other,

    const table = std.StaticStringMap(Kind).initComptime(.{
        .{ "\x55\x04\x03", .common_name },
        .{ "\x55\x04\x04", .surname },
        .{ "\x55\x04\x05", .serial_number },
        .{ "\x55\x04\x06", .country },
        .{ "\x55\x04\x07", .locality },
        .{ "\x55\x04\x08", .state },
        .{ "\x55\x04\x09", .street },
        .{ "\x55\x04\x0a", .organization },
        .{ "\x55\x04\x0b", .organizational_unit },
        .{ "\x55\x04\x0c", .title },
        .{ "\x55\x04\x11", .postal_code },
        .{ "\x55\x04\x2a", .given_name },
        .{ "\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x01", .user_id },
        .{ "\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19", .domain_component },
        .{ "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01", .email },
    });

    /// The short name `write` gives the attribute; null for `other`.
    fn descriptor(kind: Kind) ?[]const u8 {
        return switch (kind) {
            .common_name => "CN",
            .surname => "sn",
            .serial_number => "serialNumber",
            .country => "C",
            .locality => "L",
            .state => "ST",
            .street => "STREET",
            .organization => "O",
            .organizational_unit => "OU",
            .title => "title",
            .postal_code => "postalCode",
            .given_name => "givenName",
            .user_id => "UID",
            .domain_component => "DC",
            .email => "emailAddress",
            .other => null,
        };
    }
};

/// One attribute of a Name.
pub const Attribute = struct {
    kind: Kind,
    /// The type's OID, its content bytes.
    oid: []const u8,
    /// The value: its DER tag, its content and the whole of it.
    value: Der.Element,
    /// Whether it stands in one RelativeDistinguishedName with the attribute before it.
    joined: bool,

    /// The value as UTF-8, from any of the string types a Name may use: borrowed from the
    /// certificate where it is UTF-8 there, else written to `buffer`, for which three times the
    /// value's length is always enough. A TeletexString is read as Latin-1, as other readers do.
    /// `NotText` when the value is no string.
    pub fn text(attribute: Attribute, buffer: []u8) error{ NotText, NoSpaceLeft }![]const u8 {
        @setRuntimeSafety(true);
        var characters: Characters = try .init(attribute.value);
        if (characters.tag != tag_teletex and characters.width() == 1) {
            if (!std.unicode.utf8ValidateSlice(attribute.value.value)) return error.NotText;
            return attribute.value.value;
        }
        var len: usize = 0;
        while (try characters.next()) |c| {
            var encoded: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(c, &encoded) catch return error.NotText;
            if (n > buffer.len - len) return error.NoSpaceLeft;
            @memcpy(buffer[len..][0..n], encoded[0..n]);
            len += n;
        }
        return buffer[0..len];
    }
};

/// A Name's attributes in their order, the most general first as a certificate lays them out.
pub const Attributes = struct {
    /// Private: the RelativeDistinguishedNames not yet begun, and the rest of the one being read.
    sets: Der.Reader,
    set: Der.Reader = .{ .bytes = "" },

    /// Those of a Name's DER (`Certificate.subject` or `issuer`, `AltName.directory`), validated.
    pub fn init(name: []const u8) Error!Attributes {
        try Name.validate(name);
        return .{ .sets = (try Der.single(name, 0x30)).reader() };
    }

    /// The next attribute; null after the last.
    pub fn next(attributes: *Attributes) Error!?Attribute {
        @setRuntimeSafety(true);
        const joined = !attributes.set.empty();
        if (!joined) {
            if (attributes.sets.empty()) return null;
            attributes.set = (try attributes.sets.expect(0x31)).reader();
        }
        var pair = (try attributes.set.expect(0x30)).reader();
        const oid = (try pair.expect(0x06)).value;
        const value = try pair.next();
        try pair.finish();
        return .{ .kind = Kind.table.get(oid) orelse .other, .oid = oid, .value = value, .joined = joined };
    }
};

const tag_teletex = 20;

/// The characters of a string value.
const Characters = struct {
    tag: u8,
    bytes: []const u8,
    at: usize = 0,

    fn init(value: Der.Element) error{NotText}!Characters {
        return switch (value.tag) {
            // UTF8String, NumericString, PrintableString, TeletexString, IA5String, VisibleString,
            // UniversalString, BMPString.
            12, 18, 19, tag_teletex, 22, 26, 28, 30 => .{ .tag = value.tag, .bytes = value.value },
            else => error.NotText,
        };
    }

    /// The bytes of one character, or of the shortest in UTF-8.
    fn width(characters: *const Characters) usize {
        return switch (characters.tag) {
            28 => 4,
            30 => 2,
            else => 1,
        };
    }

    fn next(characters: *Characters) error{NotText}!?u21 {
        @setRuntimeSafety(true);
        const left = characters.bytes[characters.at..];
        if (left.len == 0) return null;
        if (left.len < characters.width()) return error.NotText;
        const step: Step = switch (characters.tag) {
            28 => .{ 4, std.math.cast(u21, std.mem.readInt(u32, left[0..4], .big)) orelse return error.NotText },
            30 => .{ 2, std.mem.readInt(u16, left[0..2], .big) },
            tag_teletex => .{ 1, left[0] },
            else => utf8: {
                const n = std.unicode.utf8ByteSequenceLength(left[0]) catch return error.NotText;
                if (n > left.len) return error.NotText;
                var text = (std.unicode.Utf8View.init(left[0..n]) catch return error.NotText).iterator();
                break :utf8 .{ n, text.nextCodepoint().? }; // safe: n bytes, one character
            },
        };
        const n, const c = step;
        if (!std.unicode.utf8ValidCodepoint(c)) return error.NotText;
        characters.at += n;
        return c;
    }

    /// How many bytes a character took, and the character.
    const Step = struct { usize, u21 };
};

/// The most attributes a Name holds (`Name.validate`).
const max_attributes = 128;

/// Writes a Name's DER as RFC 4514 text, `CN=example.com,O=Example,C=PT`: the most specific part
/// first, `+` between the attributes of one part. RFC 4514's short names and RFC 4519's stand for the
/// types of `Kind`, and PKCS#9's address is `emailAddress`; another type is its dotted OID, with its
/// value's DER in hexadecimal. A character that would end a value, or that a terminal acts on instead
/// of showing (a control character, a change of text direction), is escaped, so the text says what the
/// Name says and nothing else.
pub fn write(writer: *std.Io.Writer, name: []const u8) (Error || std.Io.Writer.Error)!void {
    @setRuntimeSafety(true);
    var attributes: Attributes = try .init(name);
    var held: [max_attributes]Attribute = undefined;
    var count: usize = 0;
    while (try attributes.next()) |attribute| : (count += 1) {
        if (count == held.len) return error.DerLimit;
        held[count] = attribute;
    }
    var end = count;
    while (end != 0) {
        // The attributes that stand together, in their order.
        var start = end - 1;
        while (start != 0 and held[start].joined) start -= 1;
        if (end != count) try writer.writeByte(',');
        for (held[start..end], 0..) |attribute, i| {
            if (i != 0) try writer.writeByte('+');
            try writeAttribute(writer, attribute);
        }
        end = start;
    }
}

fn writeAttribute(writer: *std.Io.Writer, attribute: Attribute) std.Io.Writer.Error!void {
    @setRuntimeSafety(true);
    if (attribute.kind.descriptor()) |descriptor| if (isText(attribute.value)) {
        try writer.print("{s}=", .{descriptor});
        return writeValue(writer, attribute.value);
    };
    try writeOid(writer, attribute.oid);
    try writer.print("=#{x}", .{attribute.value.encoded});
}

fn isText(value: Der.Element) bool {
    var characters = Characters.init(value) catch return false;
    while (characters.next() catch return false) |_| {}
    return true;
}

/// A value `isText` took, escaped (RFC 4514 section 2.4).
fn writeValue(writer: *std.Io.Writer, value: Der.Element) std.Io.Writer.Error!void {
    @setRuntimeSafety(true);
    const taken = "isText read the value as text";
    var characters = Characters.init(value) catch aegis.assert.never(taken);
    var first = true;
    while (characters.next() catch aegis.assert.never(taken)) |c| {
        const edge = first or characters.at == characters.bytes.len;
        const special = switch (c) {
            '"', '+', ',', ';', '<', '>', '\\' => true,
            ' ' => edge,
            '#' => first,
            else => false,
        };
        first = false;
        var encoded: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(c, &encoded) catch aegis.assert.never("Characters gives code points UTF-8 has");
        if (special) {
            try writer.writeByte('\\');
            try writer.writeAll(encoded[0..n]);
        } else if (unshown(c)) {
            for (encoded[0..n]) |byte| try writer.print("\\{x:0>2}", .{byte});
        } else try writer.writeAll(encoded[0..n]);
    }
}

/// A character a terminal or a text layout acts on: C0 and C1 controls, line and paragraph
/// separators, and the marks that turn or isolate the direction of text.
fn unshown(c: u21) bool {
    return switch (c) {
        0...0x1f, 0x7f...0x9f, 0x061c, 0x200e, 0x200f, 0x2028...0x202e, 0x2066...0x2069, 0xfeff => true,
        else => false,
    };
}

/// An OID's content bytes in dotted decimal (X.690 section 8.19), an arc past 128 bits in hexadecimal.
fn writeOid(writer: *std.Io.Writer, oid: []const u8) std.Io.Writer.Error!void {
    @setRuntimeSafety(true);
    var arc: u128 = 0;
    var start: usize = 0;
    for (oid, 0..) |byte, i| {
        // 19 groups of seven bits are 133: past 18 the value may not fit.
        if (i - start < 18) arc = (arc << 7) | (byte & 0x7f);
        if (byte & 0x80 != 0) continue;
        if (start != 0) try writer.writeByte('.');
        if (i - start >= 18) {
            try writer.print("0x{x}", .{oid[start .. i + 1]});
        } else if (start == 0) {
            const root: u128 = @min(arc / 40, 2);
            try writer.print("{d}.{d}", .{ root, arc - root * 40 });
        } else try writer.print("{d}", .{arc});
        arc = 0;
        start = i + 1;
    }
}

test {
    _ = @import("Names_test.zig");
}
