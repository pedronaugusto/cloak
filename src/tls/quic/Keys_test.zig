//! RFC 9001's sample packets (appendix A), then every suite against std's AEADs under keys derived
//! here from the RFC's own words, and the handshake's secrets through the keys at both ends.
const std = @import("std");
const expect = @import("shakedown").expect;
const suites = @import("../crypto/Suite.zig");
const Handshake = @import("Handshake.zig");
const Keys = @import("Keys.zig");
const QuicLoop = @import("../../testing/QuicLoop.zig").QuicLoop;

fn digits(comptime text: []const u8) usize {
    @setEvalBranchQuota(100 * text.len + 1000);
    var count: usize = 0;
    for (text) |c| {
        if (c != ' ' and c != '\n') count += 1;
    }
    return count;
}

/// The bytes of hexadecimal text as the RFC prints it, in groups and lines.
fn hex(comptime text: []const u8) [digits(text) / 2]u8 {
    return comptime blk: {
        @setEvalBranchQuota(100 * text.len + 1000);
        var close: [digits(text)]u8 = undefined;
        var at: usize = 0;
        for (text) |c| {
            if (c == ' ' or c == '\n') continue;
            close[at] = c;
            at += 1;
        }
        var out: [close.len / 2]u8 = undefined;
        for (&out, 0..) |*byte, i| byte.* = std.fmt.parseInt(u8, close[2 * i ..][0..2], 16) catch @compileError("not hexadecimal: " ++ text);
        break :blk out;
    };
}

/// Puts header protection on, as RFC 9001 section 5.4.1 writes it: `number_at` is where the packet
/// number starts.
fn protect(keys: *const Keys, packet: []u8, number_at: usize) void {
    const length: usize = @as(usize, packet[0] & 0x03) + 1;
    applyMask(keys.mask(packet[number_at + 4 ..][0..Keys.sample_length]), packet, number_at, length);
}

/// Takes it off and says how long the packet number is.
fn unprotect(keys: *const Keys, packet: []u8, number_at: usize) usize {
    const mask = keys.mask(packet[number_at + 4 ..][0..Keys.sample_length]);
    const length: usize = @as(usize, (packet[0] ^ mask[0]) & 0x03) + 1;
    applyMask(mask, packet, number_at, length);
    return length;
}

fn applyMask(mask: [Keys.mask_length]u8, packet: []u8, number_at: usize, length: usize) void {
    const covered: u8 = if (packet[0] & 0x80 != 0) 0x0f else 0x1f;
    packet[0] ^= mask[0] & covered;
    for (packet[number_at..][0..length], mask[1..][0..length]) |*byte, m| byte.* ^= m;
}

/// The connection id of appendix A's client.
const sample_id = hex("8394c8f03e515708");

/// Seals `header` and `payload` as one packet and expects `wanted`, then opens that.
fn expectPacket(keys: *const Keys, number: u62, number_at: usize, header: []const u8, payload: []const u8, wanted: []const u8) !void {
    var buffer: [1200]u8 = undefined;
    const packet = buffer[0..wanted.len];
    try expect.equal(wanted.len, header.len + payload.len + Keys.tag_length);
    @memcpy(packet[0..header.len], header);
    @memcpy(packet[header.len..][0..payload.len], payload);
    const body = packet[header.len..][0..payload.len];
    keys.seal(.{ .number = number, .header = packet[0..header.len], .payload = body, .tag = packet[header.len + payload.len ..][0..Keys.tag_length] });
    protect(keys, packet, number_at);
    try expect.equalSlices(u8, wanted, packet);

    try expect.equal(header.len - number_at, unprotect(keys, packet, number_at));
    try expect.equalSlices(u8, header, packet[0..header.len]);
    const opened = try keys.open(.{ .number = number, .header = packet[0..header.len], .sealed = packet[header.len..] });
    try expect.equalSlices(u8, payload, opened);
}

test "RFC 9001 A.1 and A.2: the client's Initial keys and packet" {
    var keys: Keys = undefined;
    try keys.initInitial(.client, &sample_id);
    defer keys.deinit();
    const phase = &keys.state.aes_128_gcm_sha256;
    try expect.equalSlices(u8, &hex("c00cf151ca5be075ed0ebfb5c80323c4 2d6b7db67881289af4008f1f6c357aea"), phase.secret.expose());
    try expect.equalSlices(u8, &hex("fa044b2f42a3fd3b46fb255c"), phase.iv.expose());
    try expectKeys(.aes_128_gcm_sha256, &keys, &hex("1f369613dd76d5467730efcbe3b1a22d"), &hex("fa044b2f42a3fd3b46fb255c"), &hex("9f50449e04a0e810283a1e9933adedd2"));
    try expect.equal(hex("437b9aec36"), keys.mask(&hex("d1b1c98dd7689fb8ec11d242b123dc9b")));

    // The CRYPTO frame, and PADDING up to 1162 bytes.
    var payload: [1162]u8 = @splat(0);
    const frame = hex(client_crypto);
    payload[0..frame.len].* = frame;
    try expectPacket(&keys, 2, 18, &hex("c300000001088394c8f03e5157080000449e00000002"), &payload, &hex(client_packet));
}

test "RFC 9001 A.1 and A.3: the server's Initial keys and packet" {
    var keys: Keys = undefined;
    try keys.initInitial(.server, &sample_id);
    defer keys.deinit();
    const phase = &keys.state.aes_128_gcm_sha256;
    try expect.equalSlices(u8, &hex("3c199828fd139efd216c155ad844cc81 fb82fa8d7446fa7d78be803acdda951b"), phase.secret.expose());
    try expect.equalSlices(u8, &hex("0ac1493ca1905853b0bba03e"), phase.iv.expose());
    try expectKeys(.aes_128_gcm_sha256, &keys, &hex("cf3a5331653c364c88f0f379b6067e37"), &hex("0ac1493ca1905853b0bba03e"), &hex("c206b8d9b9f0f37644430b490eeaa314"));
    try expect.equal(hex("2ec0d8356a"), keys.mask(&hex("2cd0991cd25b0aac406a5816b6394100")));
    try expectPacket(&keys, 1, 18, &hex("c1000000010008f067a5502a4262b50040750001"), &hex(server_payload), &hex(server_packet));
}

test "RFC 9001 A.5: a ChaCha20-Poly1305 packet with a short header, and the secret after a key update" {
    var keys: Keys = undefined;
    keys.init(.chacha20_poly1305_sha256, &hex("9ac312a7f877468ebe69422748ad00a1 5443f18203a07d6060f688f30f21632b"));
    defer keys.deinit();
    const iv = hex("e0459b3474bdd0e44a41c144");
    try expect.equalSlices(u8, &iv, keys.state.chacha20_poly1305_sha256.iv.expose());
    try expectKeys(
        .chacha20_poly1305_sha256,
        &keys,
        &hex("c6d98ff3441c3fe1b2182094f69caa2e d4b716b65488960a7a984979fb23e1c8"),
        &iv,
        &hex("25a282b9e82f06f21f488917a4fc8f1b 73573685608597d0efcb076b0ab7a7a4"),
    );
    try expect.equal(hex("aefefe7d03"), keys.mask(&hex("5e5cd55c41f69080575d7999c25a5bfb")));
    try expect.equal(hex("e0459b3474bdd0e46d417eb0"), nonceOf(iv, 654360564));
    try expectPacket(&keys, 654360564, 1, &hex("4200bff4"), &hex("01"), &hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));

    var following: Keys = undefined;
    keys.next(&following);
    defer following.deinit();
    try expect.equalSlices(u8, &hex("1223504755036d556342ee9361d25342 1a826c9ecdf3c7148684b36b714881f9"), following.state.chacha20_poly1305_sha256.secret.expose());
}

/// HKDF-Expand-Label with no context, its input written out as RFC 9001 appendix A.1 shows it: the
/// length asked for, then "tls13 " and the label behind their own length, then an empty context.
fn expandLabel(comptime Hash: type, out: []u8, secret: *const [Hash.digest_length]u8, comptime label: []const u8) void {
    const name = "tls13 " ++ label;
    var info: [name.len + 4]u8 = undefined;
    // Digests and keys, at most 48 bytes.
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = name.len;
    info[3..][0..name.len].* = name.*;
    info[info.len - 1] = 0;
    std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.Hmac(Hash)).expand(out, &info, secret.*);
}

fn nonceOf(iv: [12]u8, number: u62) [12]u8 {
    var padded: [12]u8 = undefined;
    std.mem.writeInt(u96, &padded, number, .big);
    for (&padded, iv) |*n, i| n.* ^= i;
    return padded;
}

/// What `keys` seal and mask is what std's ciphers make of this key, IV and header protection key.
fn expectKeys(comptime suite: Keys.Suite, keys: *const Keys, key: *const [suites.Aead(suite).key_length]u8, iv: *const [12]u8, header_key: *const [suites.Aead(suite).key_length]u8) !void {
    const A = suites.Aead(suite);
    const header = "\x41 a header";
    const plain = "frames that fill more than two blocks of either cipher, to the last of the sixty-four and on";
    for ([_]u62{ 0, 1, 0x1234_5678, std.math.maxInt(u62) }) |number| {
        var wanted: [plain.len]u8 = undefined;
        var wanted_tag: [16]u8 = undefined;
        A.encrypt(&wanted, &wanted_tag, plain, header, nonceOf(iv.*, number), key.*);
        var payload = plain.*;
        var tag: [16]u8 = undefined;
        keys.seal(.{ .number = number, .header = header, .payload = &payload, .tag = &tag });
        try expect.equalSlices(u8, &wanted, &payload);
        try expect.equalSlices(u8, &wanted_tag, &tag);

        const sample = wanted[0..16];
        var block: [16]u8 = @splat(0);
        switch (suite) {
            .aes_128_gcm_sha256, .aes_128_ccm_sha256 => std.crypto.core.aes.Aes128.initEnc(header_key.*).encrypt(&block, sample),
            .aes_256_gcm_sha384 => std.crypto.core.aes.Aes256.initEnc(header_key.*).encrypt(&block, sample),
            .chacha20_poly1305_sha256 => std.crypto.stream.chacha.ChaCha20IETF.xor(&block, &block, std.mem.readInt(u32, sample[0..4], .little), header_key.*, sample[4..16].*),
        }
        try expect.equalSlices(u8, block[0..5], &keys.mask(sample));
    }
}

/// A secret for each suite, with no meaning.
fn secretOf(comptime suite: Keys.Suite) [suites.Hash(suite).digest_length]u8 {
    var secret: [suites.Hash(suite).digest_length]u8 = undefined;
    // Below 48.
    for (&secret, 0..) |*byte, i| byte.* = 0x60 + @as(u8, @intCast(i));
    return secret;
}

test "every suite's keys are RFC 9001's derivation, and two key updates on they still are, under the first header key" {
    inline for (comptime std.enums.values(Keys.Suite)) |suite| {
        const Hash = suites.Hash(suite);
        var secret = secretOf(suite);
        var header_key: [suites.Aead(suite).key_length]u8 = undefined;
        expandLabel(Hash, &header_key, &secret, "quic hp");

        var phases: [3]Keys = undefined;
        phases[0].init(suite, &secret);
        defer phases[0].deinit();
        phases[0].next(&phases[1]);
        defer phases[1].deinit();
        phases[1].next(&phases[2]);
        defer phases[2].deinit();
        for (&phases) |*keys| {
            var key: [suites.Aead(suite).key_length]u8 = undefined;
            expandLabel(Hash, &key, &secret, "quic key");
            var iv: [12]u8 = undefined;
            expandLabel(Hash, &iv, &secret, "quic iv");
            try expectKeys(suite, keys, &key, &iv, &header_key);
            var following: [Hash.digest_length]u8 = undefined;
            expandLabel(Hash, &following, &secret, "quic ku");
            secret = following;
        }
    }
}

/// No six bytes of `plain` in a row are anywhere in `memory`.
fn expectNothingOf(plain: []const u8, memory: []const u8) !void {
    for (0..plain.len - 5) |at| try std.testing.expect(std.mem.find(u8, memory, plain[at..][0..6]) == null);
}

test "each bit of a packet and of its number counts, and what is refused leaves nothing of the payload" {
    inline for (comptime std.enums.values(Keys.Suite)) |suite| {
        var keys: Keys = undefined;
        keys.init(suite, &secretOf(suite));
        defer keys.deinit();
        const header = "\x43id\x00\x00\x00\x07";
        const plain = "the frames of one packet, 41 bytes long..";
        const number: u62 = 0x3_0000_0007;
        var packet: [header.len + plain.len + Keys.tag_length]u8 = undefined;
        packet[0..header.len].* = header.*;
        packet[header.len..][0..plain.len].* = plain.*;
        keys.seal(.{ .number = number, .header = packet[0..header.len], .payload = packet[header.len..][0..plain.len], .tag = packet[header.len + plain.len ..] });
        try expectNothingOf(plain, &packet);

        for (0..8 * packet.len) |bit| {
            var bad = packet;
            bad[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            const tag = bad[header.len + plain.len ..].*;
            try expect.failure(error.AuthenticationFailed, keys.open(.{ .number = number, .header = bad[0..header.len], .sealed = bad[header.len..] }));
            try expectNothingOf(plain, &bad);
            // Where a stateless reset has its token.
            try expect.equalSlices(u8, &tag, bad[header.len + plain.len ..]);
        }
        for (0..62) |bit| {
            var bad = packet;
            try expect.failure(error.AuthenticationFailed, keys.open(.{ .number = number ^ (@as(u62, 1) << @intCast(bit)), .header = bad[0..header.len], .sealed = bad[header.len..] }));
            try expectNothingOf(plain, &bad);
        }
        // Cut anywhere, down to nothing.
        for (0..plain.len + Keys.tag_length) |length| {
            var bad = packet;
            try expect.failure(error.AuthenticationFailed, keys.open(.{ .number = number, .header = bad[0..header.len], .sealed = bad[header.len..][0..length] }));
            try expectNothingOf(plain, &bad);
        }
        // Refusals change nothing about the keys.
        try expect.equalSlices(u8, plain, try keys.open(.{ .number = number, .header = packet[0..header.len], .sealed = packet[header.len..] }));
    }
}

test "a run seals, opens and masks as its packets one at a time do, and one that fails stops no other" {
    const count = 16;
    const room = 100;
    inline for (comptime std.enums.values(Keys.Suite)) |suite| {
        var keys: Keys = undefined;
        keys.init(suite, &secretOf(suite));
        defer keys.deinit();
        // Payloads of 3, 9, 15... bytes: whole blocks and parts of one.
        var one: [count][room + Keys.tag_length]u8 = @splat(@splat(0x33));
        var run = one;
        var headers: [count][2]u8 = undefined;
        var sealings: [count]Keys.Sealing = undefined;
        for (&one, &run, &headers, &sealings, 0..) |*alone, *together, *header, *sealing, i| {
            const length = 3 + 6 * i;
            // Below 16, and below 1048.
            header.* = .{ 0x40, @intCast(i) };
            const number: u62 = @intCast(1000 + 3 * i);
            keys.seal(.{ .number = number, .header = header, .payload = alone[0..length], .tag = alone[length..][0..Keys.tag_length] });
            sealing.* = .{ .number = number, .header = header, .payload = together[0..length], .tag = together[length..][0..Keys.tag_length] };
        }
        keys.sealRun(&sealings);
        for (&one, &run) |*alone, *together| try expect.equalSlices(u8, alone, together);

        var samples: [count]*const [Keys.sample_length]u8 = undefined;
        for (&samples, &run) |*sample, *packet| sample.* = packet[0..Keys.sample_length];
        var masks: [count][Keys.mask_length]u8 = undefined;
        keys.maskRun(&samples, &masks);
        for (samples, masks) |sample, mask| try expect.equal(keys.mask(sample), mask);

        var openings: [count]Keys.Opening = undefined;
        for (&openings, sealings) |*opening, sealing| opening.* = .{ .number = sealing.number, .header = sealing.header, .sealed = sealing.payload.ptr[0 .. sealing.payload.len + Keys.tag_length] };
        openings[4].number += 1;
        openings[9].sealed = openings[9].sealed[0 .. Keys.tag_length - 1];
        openings[15].sealed[0] ^= 1;
        var plain: [count]?[]u8 = @splat(null);
        keys.openRun(&openings, &plain);
        for (plain, sealings, 0..) |opened, sealing, i| {
            if (i == 4 or i == 9 or i == 15) {
                try std.testing.expect(opened == null);
                continue;
            }
            const payload = opened orelse return error.PacketRefused;
            try expect.equal(sealing.payload.ptr, payload.ptr);
            try expect.equal(sealing.payload.len, payload.len);
            for (payload) |byte| try expect.equal(@as(u8, 0x33), byte);
        }

        keys.sealRun(&.{});
        keys.openRun(&.{}, &.{});
        keys.maskRun(&.{}, &.{});
    }
}

test "a packet with no frames in it is sealed and opened" {
    inline for (comptime std.enums.values(Keys.Suite)) |suite| {
        var keys: Keys = undefined;
        keys.init(suite, &secretOf(suite));
        defer keys.deinit();
        var tag: [Keys.tag_length]u8 = undefined;
        keys.seal(.{ .number = 0, .header = "header", .payload = &.{}, .tag = &tag });
        try expect.equal(@as(usize, 0), (try keys.open(.{ .number = 0, .header = "header", .sealed = &tag })).len);
        tag[15] ^= 0x80;
        try expect.failure(error.AuthenticationFailed, keys.open(.{ .number = 0, .header = "header", .sealed = &tag }));
    }
}

test "Initial keys take every connection id QUIC version 1 has, none included, and refuse a longer one" {
    const id: [Keys.max_connection_id + 1]u8 = @splat(0x1d);
    var keys: Keys = undefined;
    for (0..Keys.max_connection_id + 1) |length| for ([_]Keys.Sender{ .client, .server }) |sender| {
        try keys.initInitial(sender, id[0..length]);
        keys.deinit();
    };
    try expect.failure(error.InvalidConnectionId, keys.initInitial(.client, &id));
}

/// A packet under `number` sealed by `writer` opens with `reader`, and is masked alike by both.
fn carry(writer: *const Keys, reader: *const Keys, number: u62) !void {
    const header = "\x40header";
    const plain = "what one end says to the other";
    var packet: [plain.len + Keys.tag_length]u8 = undefined;
    packet[0..plain.len].* = plain.*;
    writer.seal(.{ .number = number, .header = header, .payload = packet[0..plain.len], .tag = packet[plain.len..] });
    try expect.equal(writer.mask(packet[0..Keys.sample_length]), reader.mask(packet[0..Keys.sample_length]));
    try expect.equalSlices(u8, plain, try reader.open(.{ .number = number, .header = header, .sealed = &packet }));
}

test "the secrets a handshake gives each end carry packets both ways, before and after a key update" {
    inline for (comptime std.enums.values(Keys.Suite)) |suite| {
        const pair = try QuicLoop(suite).init(std.testing.allocator, .{});
        defer pair.deinit();
        try pair.run();
        // Two levels, two directions.
        try expect.equal(@as(usize, 4), pair.client.secrets.items.len);
        for (pair.client.secrets.items) |*mine| {
            const theirs = for (pair.server.secrets.items) |*candidate| {
                if (candidate.level == mine.level and candidate.direction != mine.direction) break candidate;
            } else return error.MissingSecret;
            var client: Keys = undefined;
            client.init(suite, mine.bytes[0..mine.len]);
            defer client.deinit();
            var server: Keys = undefined;
            server.init(suite, theirs.bytes[0..theirs.len]);
            defer server.deinit();
            const writer = if (mine.direction == .write) &client else &server;
            const reader = if (mine.direction == .write) &server else &client;
            try carry(writer, reader, 0);
            if (mine.level != .application) continue;

            var writer_next: Keys = undefined;
            writer.next(&writer_next);
            defer writer_next.deinit();
            var reader_next: Keys = undefined;
            reader.next(&reader_next);
            defer reader_next.deinit();
            try carry(&writer_next, &reader_next, 1);
            // The phases do not open each other's packets, and what is late still opens.
            try expect.failure(error.AuthenticationFailed, carry(&writer_next, reader, 2));
            try expect.failure(error.AuthenticationFailed, carry(writer, &reader_next, 3));
            try carry(writer, reader, 4);
        }
    }
}

/// Appendix A.2: the client's CRYPTO frame.
const client_crypto =
    \\060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
    \\04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
    \\616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
    \\04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
    \\baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
    \\0d0010000e0403050306030203080408 050806002d00020101001c0002400100
    \\3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
    \\75300901100f088394c8f03e51570806 048000ffff
;

/// Appendix A.2: the protected packet.
const client_packet =
    \\c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
    \\d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
    \\1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
    \\8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
    \\30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
    \\457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
    \\4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
    \\4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
    \\485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
    \\059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
    \\7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
    \\9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
    \\be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
    \\68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
    \\c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
    \\f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
    \\291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
    \\25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
    \\14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
    \\ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
    \\e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
    \\c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
    \\203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
    \\cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
    \\fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
    \\a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
    \\90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
    \\162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
    \\40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
    \\6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
    \\8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
    \\be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
    \\54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
    \\760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
    \\f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
    \\056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
    \\7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
    \\e221af44860018ab0856972e194cd934
;

/// Appendix A.3: the server's ACK and CRYPTO frames.
const server_payload =
    \\02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
    \\88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
    \\0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
    \\020304
;

/// Appendix A.3: the protected packet.
const server_packet =
    \\cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
    \\5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
    \\dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
    \\022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
    \\2158407dd074ee
;
