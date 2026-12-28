//! The TLS 1.2 client handshake, continuing a `Client` whose ServerHello chose TLS 1.2. The
//! server's Certificate, ServerKeyExchange, optional CertificateRequest and ServerHelloDone; then
//! the client's ECDHE share, optional certificate and CertificateVerify, ChangeCipherSpec and
//! Finished; then the server's ChangeCipherSpec and Finished. Only ECDHE with AEAD suites and
//! the extended master secret (RFC 7627); no renegotiation. With a session ticket (RFC 5077) the
//! server may instead resume: its ServerHello echoes the session id, then its ChangeCipherSpec
//! and Finished, then the client's, all from the ticket's master secret; a NewSessionTicket comes
//! before the server's ChangeCipherSpec whenever its ServerHello said so. A ServerHello choosing a
//! PSK suite (RFC 4279) takes the provisioned key's path: no Certificate either way, an optional
//! ServerKeyExchange carrying an identity hint the client ignores, then the client's identity in
//! its ClientKeyExchange; the key authenticates both ends.
const std = @import("std");
const Secret = @import("aegis").Secret;
const certificates = @import("../../certificates.zig");
const suites = @import("../crypto/Suite.zig");
const Prf = @import("../crypto/Prf.zig");
const Exchange = @import("../crypto/Exchange.zig");
const Group = @import("../crypto/Group.zig").Group;
const Flight = @import("Flight.zig");
const Hello = @import("Hello.zig");
const Messages = @import("Messages.zig");
const Messages12 = @import("Messages12.zig");
const PeerChain = @import("PeerChain.zig");
const Possession = @import("Possession.zig");
const Authorities = @import("Authorities.zig");
const Transcripts = @import("Transcripts.zig");
const Terms = @import("Terms.zig");

const Error = @import("Errors.zig").Error;
const Epoch = Flight.Epoch;

/// Bits of `Scratch.cr_types`: the certificate types a CertificateRequest named.
pub const rsa_sign = 1;
pub const ecdsa_sign = 2;

pub fn onServerHello(self: anytype, msg: []const u8, hello: Hello.ServerHello12, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    self.version = .tls12;
    self.state.version = .tls12;
    // The offered ticket is spent whether or not it resumed.
    defer self.releaseOffer();
    if (hello.resumed) {
        // The parser accepts the echo only when a ticket went with the session id.
        const entry = self.offered12.?.entry;
        // A session resumes with the suite it was made with.
        if (entry.suite.tls12().? != hello.suite) return error.IllegalParameter;
        try self.state.markResumed();
        self.resumed = true;
        self.authenticated = entry.authenticated;
        self.origin = entry.origin;
        self.auth_expires = entry.auth_expires;
        self.group = entry.group;
        self.pin = entry.pin;
    } else if (hello.suite.authentication() == .psk) {
        // The provisioned key authenticates both ends: no certificate to type, verify or pin.
        if (hello.raw_server_key or hello.raw_client_key) return error.IllegalParameter;
        try self.state.markPsk12();
        self.external_used = true;
        self.authenticated = true;
        self.kept.psk_identity = self.key12().?.identity;
    } else {
        // RFC 7250: a client pinning the server's key refuses the X.509 a server that did not
        // select the raw key would send, before anything is verified.
        if (self.options.hello.raw_server_key and !hello.raw_server_key) return error.UnsupportedCertificate;
        self.scratch.?.peer_raw = hello.raw_server_key;
        self.scratch.?.client_raw = hello.raw_client_key;
        // RFC 6962 section 3.3.1: TLS 1.2 delivers the SCTs in the ServerHello.
        try self.keepScts(hello.scts);
        // RFC 6066 section 8: a CertificateStatus may follow the Certificate.
        self.state.flags.ocsp12 = hello.ocsp and !hello.raw_server_key;
    }
    self.state.flags.ticket12 = hello.ticket;
    try self.state.advance(.server_hello, epoch, .parsed, boundary);
    const scratch = self.scratch.?;
    self.suite12 = hello.suite;
    self.tls12 = try Flight.Secrets12.create(self.gpa);
    @memcpy(self.tls12.?.randoms[0..32], scratch.random.expose());
    @memcpy(self.tls12.?.randoms[32..64], hello.random);
    for (self.options.hello.alpn) |offered| if (std.mem.eql(u8, offered, hello.alpn)) {
        self.alpn = offered;
    };
    self.srtp = hello.srtp;
    self.noteConnectionId(hello.connection_id);
    try self.limitRecords(hello.record_size_limit, .tls12);
    // The TLS 1.3 key shares play no part in a TLS 1.2 exchange.
    self.eraseShares();
    // A datagram client that offered both versions hashed its hello both ways until now.
    scratch.transcripts.choose12();
    try scratch.transcripts.commit(msg);
    if (self.resumed) {
        // The session's master secret, and the keys of both directions from it and the new randoms.
        @memcpy(self.tls12.?.master.exposeMut(), self.offered12.?.entry.secretBytes());
        switch (hello.suite) {
            inline else => |suite| self.tls12.?.deriveKeys(suites.Hash12(suite), suite, .client),
        }
        self.keyLog("CLIENT_RANDOM", self.tls12.?.master.expose());
    }
}

pub fn receive(self: anytype, kind: Messages.Type, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    switch (kind) {
        .certificate => try onCertificate(self, msg, epoch, boundary),
        .certificate_status => try onCertificateStatus(self, msg, epoch, boundary),
        .server_key_exchange => if (self.external_used) try onPskHint(self, msg, epoch, boundary) else try onServerKeyExchange(self, msg, epoch, boundary),
        .certificate_request => try onCertificateRequest(self, msg, epoch, boundary),
        .server_hello_done => try onServerHelloDone(self, msg, epoch, boundary),
        .new_session_ticket => try onTicket(self, msg, epoch, boundary),
        .finished => try onFinished(self, msg, epoch, boundary),
        // A server asking to renegotiate. cloak never renegotiates: while negotiating the request
        // is ignored, as RFC 5246 section 7.4.1.1 says, and afterwards refused with a warning.
        .hello_request => {
            if (msg.len != 4) return error.DecodeError;
            if (self.established) try self.push(.refuse_renegotiation);
        },
        else => return error.UnexpectedMessage,
    }
}

fn onCertificate(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.certificate, epoch, .parsed, boundary);
    const scratch = self.scratch.?;
    // The chain outlives this call: a verification request borrows it until answered.
    if (self.held.len != 0) self.gpa.free(self.held);
    self.held = &.{};
    self.scratch.?.leaf_key = null;
    self.held = try self.gpa.dupe(u8, msg);
    if (scratch.peer_raw) {
        // The one SubjectPublicKeyInfo, which a pin names (RFC 7250 section 3).
        const spki = try Messages12.rawKey(self.held);
        if (spki.len == 0) return error.EmptyCertificate;
        scratch.chain[0] = spki;
        scratch.chain_len = 1;
        self.pin = try Possession.pinnedKey(scratch.chain[0..1], self.options.verify.raw_key.pins);
        try scratch.transcripts.commit(msg);
        try self.state.advance(.verify_chain, .initial, .chain, true);
        self.authenticated = true;
        return;
    }
    const limits = self.options.limits;
    const count = try Messages12.certificate(self.held, limits.certificates, limits.chain_bytes, &scratch.chain);
    if (count == 0) return error.EmptyCertificate;
    scratch.chain_len = count;
    try scratch.transcripts.commit(msg);
    // A CertificateStatus may come next (RFC 6066 section 8; a server that answered the
    // extension may still send none): the chain is verified once it has, or has not.
    if (self.state.flags.ocsp12) return;
    return verifyChain(self);
}

/// The server's stapled status (RFC 6066 section 8), then the chain's verification with it.
fn onCertificateStatus(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.certificate_status, epoch, .parsed, boundary);
    const staple = try Messages.certificateStatus(msg);
    try self.scratch.?.transcripts.commit(msg);
    try self.keepOcsp(staple);
    return verifyChain(self);
}

/// The chain's check by the verification policy: at once for none or a pinned leaf, by the
/// caller's verifier for full verification.
fn verifyChain(self: anytype) Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    switch (self.options.verify) {
        .none => try self.state.advance(.verify_chain, .initial, .chain, true),
        .full => self.need_now = if (self.now == null) .time else .verify,
        .leaf_key => |leaf| {
            // The leaf's key is the trust: its pin, and nothing else of the chain.
            self.pin = try Possession.pinnedLeaf(scratch.chain[0], leaf.pins);
            try self.state.advance(.verify_chain, .initial, .chain, true);
            self.authenticated = true;
        },
        // unreachable: the ServerHello refused a server that did not select the raw key.
        .raw_key => unreachable,
    }
}

/// The certificate's key must be one the suite authenticates with: ECDSA suites take EC and
/// EdDSA keys (RFC 8422), RSA suites take RSA keys.
fn suiteKey(suite: suites.Suite12, key: certificates.certificate.PublicKey) Error!void {
    const ok = switch (suite.authentication()) {
        .ecdsa => key == .ec or key == .ed25519,
        .rsa => key == .rsa,
        // A PSK suite has no certificate (its path never verifies one).
        .psk => false,
    };
    if (!ok) return error.UnsupportedKey;
}

/// A ServerKeyExchange where a CertificateStatus might have come: no status, so the chain is
/// verified now and the key exchange taken after it (`takeHeldKeyExchange`).
fn holdKeyExchange(self: anytype, msg: []const u8, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    scratch.held_ske = try self.gpa.dupe(u8, msg);
    scratch.held_ske_boundary = boundary;
    try verifyChain(self);
    if (self.need() == .none) try takeHeldKeyExchange(self);
}

/// The held ServerKeyExchange, once the chain before it is verified.
pub fn takeHeldKeyExchange(self: anytype) Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    if (scratch.held_ske.len == 0) return;
    const msg = scratch.held_ske;
    defer self.gpa.free(msg);
    scratch.held_ske = &.{};
    try onServerKeyExchange(self, msg, .initial, scratch.held_ske_boundary);
}

fn onServerKeyExchange(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() == .server_chain12 and self.state.flags.ocsp12 and self.scratch.?.held_ske.len == 0 and self.need() == .none) return holdKeyExchange(self, msg, boundary);
    if (self.state.phase() != .server_key_exchange12) return error.UnexpectedMessage;
    const scratch = self.scratch.?;
    const ske = try Messages12.serverKeyExchange(msg);
    if (!std.mem.containsAtLeast(Group, self.options.hello.groups, 1, &.{ske.group})) return error.UnofferedSelection;
    const key = scratch.leaf_key orelse try Possession.peerKey(scratch.chain[0], scratch.peer_raw);
    try suiteKey(self.suite12.?, key);
    var content_buf: [Messages12.max_signed]u8 = undefined;
    const content = Messages12.signedParams(&content_buf, self.tls12.?.clientRandom(), self.tls12.?.serverRandom(), ske.params);
    var taken: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
    try Possession.verifyMessage12(ske.scheme, Hello.peerSchemes(self.options.hello.peer_schemes, &Hello.schemes12, &taken), key, content, ske.signature);
    self.peer_scheme = @fromBackingInt(ske.scheme);
    try self.state.advance(.server_key_exchange, epoch, .possession, boundary);
    try scratch.transcripts.commit(msg);
    if (self.options.keep_peer_leaf) try Possession.keepLeaf(self.gpa, &self.peer_leaf, scratch.chain[0], scratch.peer_raw);
    if (self.options.keep_peer_chain) try PeerChain.prove(self.gpa, &self.peer_chain, &scratch.peer_chain, scratch.chain[0..scratch.chain_len], scratch.peer_raw);
    self.group = ske.group;
    @memcpy(scratch.server_public[0..ske.public.len], ske.public);
    // A classical public value is at most 133 bytes (P-521's), checked by the parser.
    scratch.server_public_len = @intCast(ske.public.len);
}

/// A PSK ServerKeyExchange: an identity hint, unsigned, which names nothing cloak uses.
fn onPskHint(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.server_key_exchange, epoch, .parsed, boundary);
    _ = try Messages12.pskServerKeyExchange(msg);
    try self.scratch.?.transcripts.commit(msg);
}

fn onCertificateRequest(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.certificate_request, epoch, .parsed, boundary);
    const scratch = self.scratch.?;
    const parsed = try Messages12.certificateRequest(msg);
    try scratch.transcripts.commit(msg);
    self.requested_certificate = true;
    var types: u8 = 0;
    for (parsed.types) |kind| switch (kind) {
        1 => types |= rsa_sign,
        64 => types |= ecdsa_sign,
        else => {},
    };
    scratch.cr_types = types;
    scratch.cr_named = self.namedCredentials(parsed.authorities);
    const keep = @min(parsed.schemes.len, scratch.cr_schemes.len) & ~@as(usize, 1);
    @memcpy(scratch.cr_schemes[0..keep], parsed.schemes[0..keep]);
    // At most 1024 bytes are kept.
    scratch.cr_len = @intCast(keep);
}

fn onServerHelloDone(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.server_hello_done, epoch, .parsed, boundary);
    try Messages12.serverHelloDone(msg);
    try self.scratch.?.transcripts.commit(msg);
    if (self.external_used) return sendPskFlight(self);
    // The client's own ECDHE key comes from fresh entropy, after the server named the group.
    self.need_now = .{ .entropy = .{ .len = Exchange.entropyLength(self.group.?) } };
}

/// The entropy for the client's ECDHE share: send the flight.
pub fn onEntropy(self: anytype, entropy: []const u8) Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() != .local_flight12) return error.UnexpectedService;
    const scratch = self.scratch.?;
    scratch.share12 = Exchange.Share.init(self.group.?, entropy) catch return error.InvalidEntropy;
    self.need_now = .none;
    try sendFlight(self);
}

/// The scheme the client certificate signs with, its credential in `self.credential`, or null to
/// answer with an empty certificate: of the credentials whose type the request names and whose key
/// signs under a scheme it lists, the first that chains to an authority it names (RFC 5246
/// section 7.4.4), else the first.
fn chooseCredential(self: anytype) ?Hello.SignatureScheme {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    var pick: Authorities.Pick(Hello.SignatureScheme) = .{};
    for (self.kept.credentials, 0..) |credential, i| {
        if (credential.must_match_issuer and !Authorities.required(scratch.cr_named, i)) continue;
        const scheme = fits12(scratch, credential) orelse continue;
        if (pick.offer(i, scheme, Authorities.marked(scratch.cr_named, i))) break;
    }
    const chosen = pick.chosen() orelse return null;
    self.credential = @intCast(chosen.index); // at most 32 credentials
    return chosen.value;
}

/// The scheme `credential` signs this request with, if the request takes it.
fn fits12(scratch: anytype, credential: Terms.ClientCredential) ?Hello.SignatureScheme {
    @setRuntimeSafety(true);
    const identity = credential.auth.identity;
    // A raw public key (RFC 7250) goes only where the server selected that type, and a chain
    // only where it did not.
    if ((identity.form() == .raw_public_key) != scratch.client_raw) return null;
    const public_key = identity.publicKey();
    const wanted: u8 = switch (public_key) {
        .rsa => rsa_sign,
        // ecdsa_sign stands for EdDSA keys too (RFC 8422 section 5.5); an Ed25519 signature
        // needs the messages the transcript kept from the start.
        .ec => ecdsa_sign,
        .ed25519 => if (scratch.transcripts.keeper != null) ecdsa_sign else return null,
        // ML-DSA is TLS 1.3's only (draft-ietf-tls-mldsa); an agreement key signs nothing.
        .mldsa, .x25519 => return null,
    };
    if (scratch.cr_types & wanted == 0) return null;
    const request: Messages12.CertificateRequest = .{ .types = "", .schemes = scratch.cr_schemes[0..scratch.cr_len] };
    return Possession.chooseClient12(public_key, credential.schemes, request);
}

fn sendFlight(self: anytype) Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    var scheme: ?Hello.SignatureScheme = null;
    if (self.requested_certificate) {
        scheme = chooseCredential(self);
        const message = if (scratch.client_raw) raw: {
            // The raw-key form; empty when this client has no key to present.
            const spki: []const u8 = if (scheme != null) self.kept.credentials[self.credential.?].auth.identity.rawKey().? else "";
            break :raw try Messages12.buildRawKey(try self.reserve(8 + spki.len), spki);
        } else chain: {
            const chain: []const []const u8 = if (scheme != null) self.kept.credentials[self.credential.?].auth.chain() else &.{};
            var total: usize = 16;
            for (chain) |der| total += der.len + 3;
            break :chain try Messages12.buildCertificate(try self.reserve(total), chain);
        };
        try self.state.advance(if (scheme != null) .local_certificate else .local_empty_certificate, .initial, .parsed, true);
        try self.queueMessage(.initial, message);
    }
    const share = &scratch.share12.?;
    const exchange = try Messages12.buildClientKeyExchange(try self.reserve(8 + share.wire().len), share.wire());
    try self.state.advance(.local_key_exchange, .initial, .parsed, true);
    try self.queueMessage(.initial, exchange);
    var agreed = try share.agree(scratch.server_public[0..scratch.server_public_len]);
    defer agreed.deinit();
    share.deinit();
    scratch.share12 = null;
    deriveMaster(self, agreed.bytes());
    if (scheme) |chosen| {
        self.sign_scheme = chosen;
        if (chosen == .ed25519) {
            // Ed25519 signs the handshake messages so far, kept whole (RFC 8422 section 5.10).
            const identity = self.kept.credentials[self.credential.?].auth.identity;
            const messages = scratch.transcripts.keptBytes();
            if (identity.noiseLength()) |noise_length| {
                var out: [certificates.PrivateKey.max_signature]u8 = undefined;
                const signature = Possession.sign12(identity, chosen, messages, scratch.sign_noise.expose()[0..noise_length], &out) catch return error.SigningFailed;
                return sendCertificateVerify(self, signature);
            }
            self.need_now = .sign;
            return;
        }
        var digest_buf: [Transcripts.max_digest]u8 = undefined;
        const digest = scratch.transcripts.digestOf(&digest_buf, Possession.transcriptHash12(chosen).?);
        @memcpy(scratch.sign_content.exposeMut()[0..digest.len], digest);
        // A transcript digest is at most 48 bytes.
        scratch.sign_content_len = @intCast(digest.len);
        const identity = self.kept.credentials[self.credential.?].auth.identity;
        // Cloak signs for a key it holds; a key held elsewhere signs the digest for the caller.
        if (identity.noiseLength()) |noise_length| {
            var out: [certificates.PrivateKey.max_signature]u8 = undefined;
            const signature = Possession.signDigest12(identity, chosen, digest, scratch.sign_noise.expose()[0..noise_length], &out) catch return error.SigningFailed;
            return sendCertificateVerify(self, signature);
        }
        self.need_now = .sign;
        return;
    }
    try finishFlight(self);
}

/// The extended master secret from the premaster: the session hash covers the handshake through
/// ClientKeyExchange (RFC 7627).
fn deriveMaster(self: anytype, premaster: []const u8) void {
    @setRuntimeSafety(true);
    switch (self.suite12.?) {
        inline else => |suite| {
            const Hash = suites.Hash12(suite);
            var digest_buf: [Transcripts.max_digest]u8 = undefined;
            const session_hash = self.scratch.?.transcripts.digestOf(&digest_buf, Hash.digest_length);
            Prf.masterSecret(Hash, self.tls12.?.master.exposeMut(), premaster, session_hash);
        },
    }
    self.keyLog("CLIENT_RANDOM", self.tls12.?.master.expose());
}

/// The provisioned key's flight: the identity in ClientKeyExchange, the premaster from the key
/// alone (RFC 4279 section 2), then ChangeCipherSpec and Finished.
fn sendPskFlight(self: anytype) Error!void {
    @setRuntimeSafety(true);
    const psk = self.key12().?;
    const exchange = try Messages12.buildPskClientKeyExchange(try self.reserve(8 + psk.identity.len), psk.identity);
    try self.state.advance(.local_key_exchange, .initial, .parsed, true);
    try self.queueMessage(.initial, exchange);
    var premaster_owner: Secret([Messages12.max_premaster]u8) = .init(undefined);
    defer premaster_owner.deinit();
    const premaster = premaster_owner.exposeMut();
    deriveMaster(self, Messages12.pskPremaster(premaster, psk.secret));
    try finishFlight(self);
}

/// A signature from the caller's signer for a key cloak does not hold, checked before use.
pub fn onSignature(self: anytype, signature: []const u8) Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const own = self.kept.credentials[self.credential.?].auth.identity.publicKey();
    if (self.sign_scheme == .ed25519) {
        Possession.verifyMessage12(@backingInt(self.sign_scheme), &.{self.sign_scheme}, own, scratch.transcripts.keptBytes(), signature) catch return error.BadSignature;
    } else {
        const digest = scratch.sign_content.expose()[0..scratch.sign_content_len];
        Possession.verifyDigest12(@backingInt(self.sign_scheme), &.{self.sign_scheme}, own, digest, signature) catch return error.BadSignature;
    }
    self.need_now = .none;
    try sendCertificateVerify(self, signature);
}

fn sendCertificateVerify(self: anytype, signature: []const u8) Error!void {
    @setRuntimeSafety(true);
    const message = try Messages.buildCertificateVerify(try self.reserve(8 + signature.len), @backingInt(self.sign_scheme), signature);
    try self.state.advance(.local_certificate_verify, .initial, .possession, true);
    try self.queueMessage(.initial, message);
    try finishFlight(self);
}

/// ChangeCipherSpec, the client write keys, then Finished under them. The server's keys wait
/// for its ChangeCipherSpec. A resumed session derived both directions at the ServerHello.
fn finishFlight(self: anytype) Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    try self.state.advance(.local_ccs, .initial, .parsed, true);
    try self.push(.change_cipher_spec);
    switch (self.suite12.?) {
        inline else => |suite| {
            const Hash = suites.Hash12(suite);
            if (!self.resumed) self.tls12.?.deriveKeys(Hash, suite, .client);
            try self.tls12.?.release(self, .write);
            var digest_buf: [Transcripts.max_digest]u8 = undefined;
            var verify_data: [Prf.verify_length]u8 = undefined;
            Prf.finished(Hash, &verify_data, self.tls12.?.master.expose(), true, scratch.transcripts.digestOf(&digest_buf, Hash.digest_length));
            const message = try Messages.buildFinished(try self.reserve(4 + verify_data.len), &verify_data);
            try self.state.advance(.local_finished, .application, .finished, true);
            try self.queueMessage(.application, message);
        },
    }
}

/// The server's ChangeCipherSpec: its keys protect what follows.
pub fn onCcs(self: anytype) Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.ccs, .initial, .parsed, true);
    try self.tls12.?.release(self, .read);
}

fn onFinished(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() != .peer_finished12) return error.UnexpectedMessage;
    const scratch = self.scratch.?;
    const received = try Messages.finished(msg, Prf.verify_length);
    switch (self.suite12.?) {
        inline else => |suite| {
            const Hash = suites.Hash12(suite);
            var digest_buf: [Transcripts.max_digest]u8 = undefined;
            try Prf.checkFinished(Hash, self.tls12.?.master.expose(), false, scratch.transcripts.digestOf(&digest_buf, Hash.digest_length), received);
        },
    }
    try self.state.advance(.finished, epoch, .finished, boundary);
    try scratch.transcripts.commit(msg);
    // The server's Finished covers its NewSessionTicket: only now is the ticket the server's.
    storeTicket(self);
    // A resumed session's client speaks last.
    if (self.resumed) try finishFlight(self);
    self.established = true;
    // A provisioned key authenticated the server whatever the certificate policy.
    self.authenticated = self.external_used or (self.authenticated and self.options.verify != .none);
    try self.push(.complete);
}

/// A NewSessionTicket, exactly where the ServerHello promised one; kept until the server's
/// Finished proves it.
fn onTicket(self: anytype, msg: []const u8, epoch: Epoch, boundary: bool) Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.ticket, epoch, .parsed, boundary);
    const ticket = try Messages12.newSessionTicket(msg);
    try self.scratch.?.transcripts.commit(msg);
    self.dropTicket12();
    // An empty ticket: the server changed its mind (RFC 5077 section 3.3). A session on a
    // provisioned key keeps none: the key, not a ticket, is how it starts again.
    if (ticket.ticket.len == 0 or self.options.resumption == null or self.external_used) return;
    self.ticket12 = try self.gpa.dupe(u8, ticket.ticket);
    self.ticket12_hint = ticket.lifetime_hint;
}

/// Keeps the session's ticket for a later connection, as the TLS 1.3 client does: it expires with
/// its lifetime hint (or none), the maximum age from the full handshake, or the server
/// authentication's expiry. One the cache cannot keep is dropped.
fn storeTicket(self: anytype) void {
    @setRuntimeSafety(true);
    defer self.dropTicket12();
    const resumption = self.options.resumption orelse return;
    if (self.ticket12.len == 0) return;
    const now = self.now orelse return;
    const now_s = certificates.types.RealSeconds.fromTimestampClamped(now, .down).raw();
    const max_age = certificates.types.Seconds.fromIoDurationClamped(resumption.max_age, .down).raw();
    const by_age: i64 = std.math.cast(i64, @as(i96, self.origin) + max_age) orelse std.math.maxInt(i64);
    var expires = @min(by_age, self.auth_expires);
    if (self.ticket12_hint != 0) expires = @min(expires, now_s +| @as(i64, self.ticket12_hint));
    if (expires <= now_s) return;
    // A ticket the cache does not keep leaves the next connection a full handshake.
    _ = resumption.cache.store(.{
        .key = &self.cache_key,
        .ticket = self.ticket12,
        .version = .tls12,
        .suite = suites.Suite.from12(self.suite12.?),
        .secret = self.tls12.?.master.expose(),
        .group = self.group.?,
        .age_add = 0,
        .received_ms = certificates.types.RealMilliseconds.fromTimestampClamped(now, .down).raw(),
        .expires = expires,
        .origin = self.origin,
        .auth_expires = self.auth_expires,
        .authenticated = self.authenticated and self.options.verify != .none,
        .pin = self.pin,
        .lasting = self.cache_lasting,
    });
}
