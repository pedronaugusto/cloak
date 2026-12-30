//! The keys that protect QUIC's packets (RFC 9001 section 5), of version 1 or version 2 (RFC 9369):
//! one direction of one encryption level, in one key phase. Made from a traffic secret a `Handshake`
//! hands over and its suite, or for Initial packets from the client's connection id.
//!
//! What they do is the cipher: seal a packet's payload, open it, and give the mask that hides its
//! header. **The rest is the caller's**, and no call here can check it:
//! - Packet numbers. **A number is sealed once under a key, never twice**, whatever the packet holds
//!   and whether or not the first one was sent: two packets under one number give away what their
//!   payloads differ by and can let others forge more. What was lost is sent again under a new number.
//! - Key phases: when to move to the next keys, how long to keep the last ones, and which of them a
//!   packet that came is for (RFC 9001 sections 6.1 to 6.5).
//! - The limits of use (RFC 9001 section 6.6): the packets sealed under one key, at most 2^23 with
//!   AES-GCM and 2^21.5 with AES-CCM, and the packets of a connection that did not open, at most 2^52
//!   with AES-GCM, 2^36 with ChaCha20-Poly1305 and 2^21.5 with AES-CCM.
//!
//! The keys are expanded once, when they are made, and are only read after that, so tasks may share
//! them. Each call erases the stack its ciphers used before it returns, and that costs the same for
//! one packet as for sixteen: `sealRun`, `openRun` and `maskRun` take several at once.
const std = @import("std");
const aegis = @import("aegis");
const suites = @import("../crypto/Suite.zig");
const Labels = @import("../crypto/Labels.zig");
const Kernels = @import("../crypto/Kernels.zig");
const versions = @import("version.zig");
const Version = versions.Version;

const Keys = @This();

/// The suites of TLS 1.3, as `Handshake.Event`'s secrets name them.
pub const Suite = suites.Suite13;
/// Bytes a sealed packet has over its header and payload.
pub const tag_length = 16;
/// Bytes of ciphertext a header's mask is made from.
pub const sample_length = 16;
/// Bytes of a header's mask: one for its first byte, four for the longest packet number.
pub const mask_length = 5;
/// The longest connection id of QUIC versions 1 and 2 (RFC 9000 section 17.2, which RFC 9369 leaves as
/// it is).
pub const max_connection_id = 20;

/// A packet to seal, where it lies: its number, header, payload and room for the tag.
pub const Sealing = Kernels.Sealing;
/// A packet to open, where it lies: its number, its uncovered header, and the rest of it.
pub const Opening = Kernels.Opening;
/// Whose packets keys protect: the end that seals under them.
pub const Sender = enum { client, server };
/// A connection id is longer than `max_connection_id`.
pub const InitialError = error{InvalidConnectionId};
/// The packet is not one the peer sealed under these keys and this number with this header.
pub const OpenError = error{AuthenticationFailed};

/// Private: the version the keys were made for, and `next` makes the following ones for.
version: Version,
/// Private: the suite's keys.
state: State,

/// What the private field `state` holds: one suite's keys.
pub const State = union(Suite) {
    aes_128_gcm_sha256: Phase(.aes_128_gcm_sha256),
    aes_256_gcm_sha384: Phase(.aes_256_gcm_sha384),
    chacha20_poly1305_sha256: Phase(.chacha20_poly1305_sha256),
    aes_128_ccm_sha256: Phase(.aes_128_ccm_sha256),
};

/// Makes `self` the keys of a traffic secret: the `suite` and `bytes` of a handshake's `secret`
/// event, as they are, for packets of `version`, the one both ends agreed on. The secret is copied, for `next`, so the event may be acknowledged after.
/// Keys are made where they are kept and never copied: each copy is one more to erase. End them with
/// `deinit`. A secret that is not its suite's hash length is a mistake of the program and stops it.
pub fn init(self: *Keys, version: Version, suite: Suite, secret: []const u8) void {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    switch (suite) {
        inline else => |tag| {
            const length = Phase(tag).secret_length;
            aegis.assert.invariant(secret.len == length, "a traffic secret is the suite's hash length");
            self.* = .{ .version = version, .state = @unionInit(State, @tagName(tag), undefined) };
            @field(self.state, @tagName(tag)).init(versions.constants(version), secret[0..length]);
        },
    }
}

/// Makes `self` the keys of the Initial packets `sender` sends (RFC 9001 section 5.2), from the
/// Destination Connection ID of the client's first Initial packet, or of its first after a Retry:
/// the id the server chose there. Both ends make both. They keep nobody out, since the id is in the
/// packet for all to read. `version` is that of the packets: where the two ends move to another
/// version, its Initial packets have keys of their own. After an error `self` holds no keys.
pub fn initInitial(self: *Keys, version: Version, sender: Sender, connection_id: []const u8) InitialError!void {
    @setRuntimeSafety(true);
    if (connection_id.len > max_connection_id) return error.InvalidConnectionId;
    const Hash = std.crypto.hash.sha2.Sha256;
    var common: aegis.Secret([Hash.digest_length]u8) = .init(undefined);
    defer common.deinit();
    Labels.extract(Hash, common.exposeMut(), &versions.constants(version).initial_salt, connection_id);
    var secret: aegis.Secret([Hash.digest_length]u8) = .init(undefined);
    defer secret.deinit();
    const label = switch (sender) {
        .client => "client in",
        .server => "server in",
    };
    Labels.derive(Hash, .tls13, secret.exposeMut(), common.expose(), label, "");
    self.init(version, .aes_128_gcm_sha256, secret.expose());
}

/// Makes `following` the keys of the next key phase (RFC 9001 section 6), for the version these are
/// for: a new packet key and IV, and the header protection key these have, which stays for the whole
/// connection. `following` holds no keys before; these stay as they are, for packets still on their
/// way. Only the application level has key phases.
///
/// When to do it is the caller's. Make the keys to open the next phase with before a packet asks for
/// them: made only then, the time it takes tells an observer that the phase changed (RFC 9001
/// section 6.3).
pub fn next(self: *const Keys, following: *Keys) void {
    @setRuntimeSafety(true);
    aegis.assert.invariant(following != self, "the next keys are made beside these, not over them");
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    switch (self.state) {
        inline else => |*phase, tag| {
            following.* = .{ .version = self.version, .state = @unionInit(State, @tagName(tag), undefined) };
            phase.next(versions.constants(self.version), &@field(following.state, @tagName(tag)));
        },
    }
}

/// Erases the keys. Nothing may be sealed or opened under them after it.
pub fn deinit(self: *Keys) void {
    @setRuntimeSafety(true);
    switch (self.state) {
        inline else => |*phase| phase.deinit(),
    }
    self.* = undefined;
}

/// Encrypts a packet's payload in place and writes its tag. Header protection comes after it: `mask`.
///
/// The number is the caller's to choose and to count: never one already sealed under these keys, and
/// no more of them than the suite's limit (see above).
pub fn seal(self: *const Keys, packet: Sealing) void {
    self.sealRun(&.{packet});
}

/// `seal` for several packets, each under its own number, and the stack erased once behind the last.
pub fn sealRun(self: *const Keys, packets: []const Sealing) void {
    if (packets.len == 0) return;
    switch (self.state) {
        inline else => |*phase, tag| Kernels.sealRun(suites.Keyed(tag), phase.packet.expose(), phase.iv.expose(), packets),
    }
}

/// Decrypts a packet in place, once its tag is checked in constant time, and returns the payload.
/// Take off the header's protection first, with `mask`, and recover the full number.
///
/// A packet that does not open is `AuthenticationFailed`, whatever is wrong with it, and nothing of
/// its payload is anywhere: `sealed` holds no plaintext, and is not to be opened again, for only its
/// last 16 bytes are sure to be as they came. The keys go on as before. Counting such packets
/// against the suite's limit, and refusing a number that was opened before, is the caller's.
pub fn open(self: *const Keys, packet: Opening) OpenError![]u8 {
    var plain: [1]?[]u8 = .{null};
    self.openRun(&.{packet}, &plain);
    return plain[0] orelse return error.AuthenticationFailed;
}

/// `open` for several packets, and the stack erased once behind the last. `plain`, as long as
/// `packets`, takes each packet's payload, or null for one that does not open; the others are opened
/// all the same.
pub fn openRun(self: *const Keys, packets: []const Opening, plain: []?[]u8) void {
    @setRuntimeSafety(true);
    aegis.assert.invariant(plain.len == packets.len, "each packet of a run has a place for its payload");
    if (packets.len == 0) return;
    switch (self.state) {
        inline else => |*phase, tag| Kernels.openRun(suites.Keyed(tag), phase.packet.expose(), phase.iv.expose(), packets, plain),
    }
}

/// The mask of a packet's header (RFC 9001 section 5.4), to put on after sealing and to take off
/// before opening. `sample` is the ciphertext from the fourth byte after the start of the packet
/// number; a packet too short to have it is the caller's to drop. The first byte of the mask is for
/// the header's first byte, its low four bits in a long header and five in a short one; the rest is
/// for the packet number.
///
/// The mask says nothing about whether the packet is genuine: what it uncovers is the sender's only
/// once the packet opens, and nothing about it may show before then, in time either (section 9.5).
pub fn mask(self: *const Keys, sample: *const [sample_length]u8) [mask_length]u8 {
    var masks: [1][mask_length]u8 = undefined;
    self.maskRun(&.{sample}, &masks);
    return masks[0];
}

/// `mask` for several packets, and the stack erased once behind the last. `masks` is as long as
/// `samples`.
pub fn maskRun(self: *const Keys, samples: []const *const [sample_length]u8, masks: [][mask_length]u8) void {
    @setRuntimeSafety(true);
    aegis.assert.invariant(masks.len == samples.len, "each sample of a run has a place for its mask");
    if (samples.len == 0) return;
    switch (self.state) {
        inline else => |*phase, tag| Kernels.maskRun(comptime headerCipher(tag), phase.header.expose(), samples, masks),
    }
}

/// The cipher of a suite's header protection (RFC 9001 sections 5.4.3 and 5.4.4).
fn headerCipher(suite: Suite) Kernels.MaskCipher {
    return switch (suite) {
        .aes_128_gcm_sha256, .aes_128_ccm_sha256 => .aes128,
        .aes_256_gcm_sha384 => .aes256,
        .chacha20_poly1305_sha256 => .chacha20,
    };
}

/// One suite's keys in one phase, in the private field `state`.
pub fn Phase(comptime suite: Suite) type {
    const K = suites.Keyed(suite);
    const Hash = suites.Hash(suite);
    const header_cipher = headerCipher(suite);
    return struct {
        const Self = @This();
        const secret_length = Hash.digest_length;

        /// The traffic secret, for the next phase's.
        secret: aegis.Secret([secret_length]u8),
        iv: aegis.Secret([12]u8),
        packet: aegis.Secret(K.Key),
        header: aegis.Secret(Kernels.MaskKey(header_cipher)),

        const unset: Self = .{ .secret = .init(undefined), .iv = .init(undefined), .packet = .init(undefined), .header = .init(undefined) };

        fn init(self: *Self, constants: *const versions.Constants, secret: *const [secret_length]u8) void {
            self.* = unset;
            self.secret.exposeMut().* = secret.*;
            self.derive(constants);
            var key: aegis.Secret([32]u8) = .init(@splat(0));
            defer key.deinit();
            // As long as the packet key (section 5.1).
            Labels.derive(Hash, .tls13, key.exposeMut()[0..K.key_length], self.secret.expose(), constants.header, "");
            Kernels.expandMask(header_cipher, self.header.exposeMut(), key.expose());
        }

        /// The packet key and IV of the secret.
        fn derive(self: *Self, constants: *const versions.Constants) void {
            var key: aegis.Secret([K.key_length]u8) = .init(undefined);
            defer key.deinit();
            Labels.derive(Hash, .tls13, key.exposeMut(), self.secret.expose(), constants.key, "");
            Labels.derive(Hash, .tls13, self.iv.exposeMut(), self.secret.expose(), constants.iv, "");
            Kernels.expand(K, self.packet.exposeMut(), key.expose());
        }

        fn next(self: *const Self, constants: *const versions.Constants, following: *Self) void {
            following.* = unset;
            Labels.derive(Hash, .tls13, following.secret.exposeMut(), self.secret.expose(), constants.update, "");
            following.derive(constants);
            // Byte by byte in place, so no copy of the round keys passes through this frame.
            @memcpy(std.mem.asBytes(following.header.exposeMut()), std.mem.asBytes(self.header.expose()));
        }

        fn deinit(self: *Self) void {
            self.secret.deinit();
            self.iv.deinit();
            self.packet.deinit();
            self.header.deinit();
        }
    };
}

comptime {
    for (std.enums.values(Suite)) |suite| aegis.assert.invariant(suites.Keyed(suite).tag_length == tag_length, "every suite's tag is tag_length bytes");
    // AES in software keeps its round keys a second time, spread out for its constant-time rounds.
    if (std.crypto.core.aes.has_hardware_support) aegis.assert.invariant(@sizeOf(Keys) <= 1024, "@sizeOf(Keys) <= 1024");
}

test {
    _ = @import("Keys_test.zig");
}
