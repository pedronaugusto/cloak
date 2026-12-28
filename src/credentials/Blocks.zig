//! PEM read for the projects that use cloak: `Pem.zig`'s reader with the caller's limits, a kind for
//! each label, and what most callers want of a file, its blocks of one kind. `certificates.pem` is
//! its public name.
const std = @import("std");
const aegis = @import("aegis");
const bound = @import("../limit.zig");
const types = @import("../types.zig");
const Pem = @import("Pem.zig");

/// What a block says it holds, by its label (RFC 7468). It is the file's word and no check: the
/// parser the bytes go to judges them.
pub const Kind = enum {
    /// `CERTIFICATE`: `certificate.parse`, `Identity.init`, `Trust.addDer`.
    certificate,
    /// `CERTIFICATE REQUEST`, or `NEW CERTIFICATE REQUEST` as older programs write it:
    /// `Request.parse`.
    certificate_request,
    /// `X509 CRL`: `types.Evidence.crls`.
    crl,
    /// `CMS`, or `PKCS7` for the same structure: `cms.verify`.
    cms,
    /// `PUBLIC KEY`, a SubjectPublicKeyInfo: `certificate.parsePublicKey`.
    public_key,
    /// `PRIVATE KEY`, PKCS#8: `PrivateKey.parse`, as the three below.
    private_key,
    /// `ENCRYPTED PRIVATE KEY`, PKCS#8 under a passphrase.
    encrypted_private_key,
    /// `RSA PRIVATE KEY`, PKCS#1.
    rsa_private_key,
    /// `EC PRIVATE KEY`, SEC 1.
    ec_private_key,
    /// An `RSA PRIVATE KEY` or `EC PRIVATE KEY` encrypted as RFC 1421's `Proc-Type` says: the bytes
    /// are ciphertext, no DER. Give `PrivateKey.parse` the text.
    legacy_encrypted_key,
    /// `EC PARAMETERS`: a curve's name, which `openssl ecparam -genkey` writes before a key.
    ec_parameters,
    /// Any other label; `Block.label` is its text.
    other,

    /// The kind a label names; its letters are matched exactly.
    pub fn of(label: []const u8) Kind {
        return labels.get(label) orelse .other;
    }

    const labels = std.StaticStringMap(Kind).initComptime(.{
        .{ "CERTIFICATE", .certificate },
        .{ "CERTIFICATE REQUEST", .certificate_request },
        .{ "NEW CERTIFICATE REQUEST", .certificate_request },
        .{ "X509 CRL", .crl },
        .{ "CMS", .cms },
        .{ "PKCS7", .cms },
        .{ "PUBLIC KEY", .public_key },
        .{ "PRIVATE KEY", .private_key },
        .{ "ENCRYPTED PRIVATE KEY", .encrypted_private_key },
        .{ "RSA PRIVATE KEY", .rsa_private_key },
        .{ "EC PRIVATE KEY", .ec_private_key },
        .{ "EC PARAMETERS", .ec_parameters },
    });
};

/// How much a text may hold. A text past one of them is `InputLimit`.
pub const Limits = struct {
    /// The whole text, checked before it is read.
    bytes: aegis.units.Bytes(usize) = .literal("1MiB"),
    /// One block, decoded.
    block_bytes: aegis.units.Bytes(usize) = .literal("1MiB"),
    /// Blocks of every kind.
    blocks: types.Limit(.pem_blocks) = .fromRaw(256),
};

/// `InvalidPem`: a marker, label or base64 that RFC 7468 does not allow, text after the last block,
/// or a block without its BEGIN or END line. `InputLimit`: past a limit, or a block of no bytes.
pub const ReadError = Pem.Error;

/// `NoBlock`: the text has no block of the kind asked for. `SeveralBlocks`: it has two or more where
/// one was asked for.
pub const PickError = ReadError || error{ NoBlock, SeveralBlocks };

/// One block, its bytes owned. They may be a private key's, so they are erased when released.
pub const Block = struct {
    kind: Kind,
    /// The label as the text has it, borrowed from the text.
    label: []const u8,
    /// Private: what `der` lends.
    storage: aegis.SecretBytes,

    /// The decoded bytes: DER, except where `kind` says ciphertext. Lent until `deinit`.
    pub fn der(block: *const Block) []const u8 {
        return block.storage.expose();
    }

    pub fn deinit(block: *Block, gpa: std.mem.Allocator) void {
        block.storage.deinit(gpa);
        block.* = undefined;
    }
};

/// Every block of a text in turn, the text borrowed.
pub const Reader = struct {
    /// Private: where the reader is.
    armor: Pem,
    limits: Limits,
    /// Private: how many blocks it gave.
    count: usize = 0,

    /// Reads nothing yet.
    pub fn init(text: []const u8, limits: Limits) Reader {
        return .{ .armor = .init(text), .limits = limits };
    }

    /// The next block, the caller's to release; null after the last. An error ends the reading: the
    /// text is damaged, and what was read before it is no whole file.
    pub fn next(reader: *Reader, gpa: std.mem.Allocator) ReadError!?Block {
        @setRuntimeSafety(true);
        if (bound.over(reader.armor.text.len, reader.limits.bytes)) return error.InputLimit;
        const found = (try reader.armor.frame()) orelse return null;
        if (bound.reached(reader.count, reader.limits.blocks)) return error.InputLimit;
        reader.count += 1;
        var decoded = try Pem.decode(gpa, found, reader.limits.block_bytes.raw());
        const kind: Kind = if (decoded.legacy) .legacy_encrypted_key else .of(decoded.label);
        var block: Block = .{ .kind = kind, .label = decoded.label, .storage = .empty };
        decoded.storage.moveInto(&block.storage);
        return block;
    }
};

/// The blocks of one kind, in the text's order.
pub const Ders = struct {
    /// Their bytes, owned: what `Identity.init`, `types.Request.chain` and `types.Evidence.crls` take.
    items: []const []const u8,
    /// Private: what `items` lends.
    blocks: []Block,
    gpa: std.mem.Allocator,

    pub fn deinit(ders: *Ders) void {
        for (ders.blocks) |*block| block.deinit(ders.gpa);
        ders.gpa.free(ders.blocks);
        ders.gpa.free(ders.items);
        ders.* = undefined;
    }
};

/// Every block of `kind` in `text`, at least one: a chain, the leaf first as servers' files lay it out,
/// or a file of CRLs. Blocks of other kinds are passed over, and the whole text must be sound.
pub fn all(gpa: std.mem.Allocator, text: []const u8, kind: Kind, limits: Limits) PickError!Ders {
    @setRuntimeSafety(true);
    var found: std.ArrayList(Block) = .empty;
    errdefer {
        for (found.items) |*block| block.deinit(gpa);
        found.deinit(gpa);
    }
    var reader: Reader = .init(text, limits);
    while (try reader.next(gpa)) |read| {
        var block = read;
        if (block.kind != kind) {
            block.deinit(gpa);
            continue;
        }
        errdefer block.deinit(gpa);
        try found.append(gpa, block);
    }
    if (found.items.len == 0) return error.NoBlock;
    const items = try gpa.alloc([]const u8, found.items.len);
    errdefer gpa.free(items);
    const blocks = try found.toOwnedSlice(gpa);
    for (items, blocks) |*item, *block| item.* = block.der();
    return .{ .items = items, .blocks = blocks, .gpa = gpa };
}

/// The one block of `kind` in `text`, the caller's to release. Blocks of other kinds are passed over,
/// and the whole text must be sound.
pub fn one(gpa: std.mem.Allocator, text: []const u8, kind: Kind, limits: Limits) PickError!Block {
    @setRuntimeSafety(true);
    var found: ?Block = null;
    errdefer if (found) |*block| block.deinit(gpa);
    var reader: Reader = .init(text, limits);
    while (try reader.next(gpa)) |read| {
        var block = read;
        if (block.kind != kind) {
            block.deinit(gpa);
            continue;
        }
        if (found != null) {
            block.deinit(gpa);
            return error.SeveralBlocks;
        }
        found = block;
    }
    return found orelse error.NoBlock;
}

test {
    _ = @import("Blocks_test.zig");
}
