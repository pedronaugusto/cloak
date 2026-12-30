//! The TLS 1.3 AEADs under a key expanded once and kept: what QUIC seals and opens its packets
//! with, 1,200 bytes at a time, where expanding the key again for each would be a cost of its own.
//! Each has `Key`, the key as it is kept, `expand`, which makes it in place, and `seal` and `open`
//! under it. std's AES-GCM takes its key by value and expands it in every call, so GCM is put
//! together here from std's own AES, counter mode and GHASH; tests hold it equal to std's.
//! AES-CCM is `Ccm.zig`'s, and ChaCha20-Poly1305 has nothing to expand and is std's.
//! A kept key is as secret as the key it is made of: its holder keeps it in an `aegis.Secret`, and
//! these run in the scrubbed frames of `Kernels.zig`.
const std = @import("std");
const aegis = @import("aegis");
const crypto = std.crypto;
const Ghash = crypto.onetimeauth.Ghash;

pub const Aes128Gcm = AesGcm(crypto.core.aes.Aes128);
pub const Aes256Gcm = AesGcm(crypto.core.aes.Aes256);
pub const Aes128Ccm = @import("Ccm.zig").Aes128Ccm;

pub const ChaCha20Poly1305 = struct {
    const Aead = crypto.aead.chacha_poly.ChaCha20Poly1305;
    pub const key_length = Aead.key_length;
    pub const tag_length = Aead.tag_length;
    pub const nonce_length = Aead.nonce_length;

    /// The key itself: ChaCha20 has no schedule.
    pub const Key = [key_length]u8;

    pub fn expand(kept: *Key, key: *const [key_length]u8) void {
        kept.* = key.*;
    }

    pub fn seal(kept: *const Key, c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8) void {
        Aead.encrypt(c, tag, m, ad, npub, kept.*);
    }

    pub fn open(kept: *const Key, m: []u8, c: []const u8, tag: *const [tag_length]u8, ad: []const u8, npub: [nonce_length]u8) crypto.errors.AuthenticationError!void {
        return Aead.decrypt(m, c, tag.*, ad, npub, kept.*);
    }
};

/// AES-GCM (NIST SP 800-38D) with a 12-byte nonce and a 16-byte tag.
fn AesGcm(comptime Aes: type) type {
    return struct {
        pub const key_length = Aes.key_bits / 8;
        pub const tag_length = 16;
        pub const nonce_length = 12;
        const block_length = 16;
        const Context = crypto.core.aes.AesEncryptCtx(Aes);

        /// AES's round keys, and a GHASH that has absorbed nothing, with the powers of its key for
        /// a message of any length: each message starts from a copy.
        pub const Key = struct { aes: Context, hash: Ghash };

        pub fn expand(kept: *Key, key: *const [key_length]u8) void {
            kept.aes = Aes.initEnc(key.*);
            var h: [block_length]u8 = undefined;
            kept.aes.encrypt(&h, &@splat(0));
            kept.hash = Ghash.init(&h);
        }

        /// Seals `m` into `c` (the same length; `c` may be `m`) and writes the tag.
        pub fn seal(kept: *const Key, c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8) void {
            aegis.assert.invariant(c.len == m.len, "GCM seals in place or into an equal buffer");
            crypto.core.modes.ctr(Context, kept.aes, c, m, counterBlock(npub, 2), .big);
            authenticate(kept, tag, &.{ad}, c, npub);
        }

        /// Opens `c` into `m` (the same length; `m` may be `c`). The tag is checked first: on a wrong
        /// one nothing is decrypted and `m` is as it was.
        pub fn open(kept: *const Key, m: []u8, c: []const u8, tag: *const [tag_length]u8, ad: []const u8, npub: [nonce_length]u8) crypto.errors.AuthenticationError!void {
            aegis.assert.invariant(c.len == m.len, "GCM opens in place or into an equal buffer");
            var expected: aegis.Secret([tag_length]u8) = .init(undefined);
            defer expected.deinit();
            authenticate(kept, expected.exposeMut(), &.{ad}, c, npub);
            if (!aegis.secret.equal(tag_length, expected.expose(), tag).declassify("a bad tag drops the packet")) return error.AuthenticationFailed;
            crypto.core.modes.ctr(Context, kept.aes, m, c, counterBlock(npub, 2), .big);
        }

        /// The tag of the ciphertext `c` and of the additional data, given in parts that count as one
        /// string: what authenticates data that lies in several places and encrypts nothing.
        pub fn authenticate(kept: *const Key, tag: *[tag_length]u8, ad: []const []const u8, c: []const u8, npub: [nonce_length]u8) void {
            var hash = kept.hash;
            var ad_length: u64 = 0;
            for (ad) |part| {
                hash.update(part);
                ad_length += part.len;
            }
            hash.pad();
            hash.update(c);
            hash.pad();
            var lengths: [block_length]u8 = undefined;
            std.mem.writeInt(u64, lengths[0..8], ad_length * 8, .big);
            std.mem.writeInt(u64, lengths[8..16], @as(u64, c.len) * 8, .big);
            hash.update(&lengths);
            hash.final(tag);
            var pad: [block_length]u8 = undefined;
            kept.aes.encrypt(&pad, &counterBlock(npub, 1));
            for (tag, pad) |*t, p| t.* ^= p;
        }

        /// A counter block: the nonce, then the counter. Counter 1 masks the tag, and the message
        /// starts at 2.
        fn counterBlock(npub: [nonce_length]u8, counter: u32) [block_length]u8 {
            var block: [block_length]u8 = undefined;
            block[0..nonce_length].* = npub;
            std.mem.writeInt(u32, block[nonce_length..][0..4], counter, .big);
            return block;
        }
    };
}

test {
    _ = @import("Keyed_test.zig");
}
