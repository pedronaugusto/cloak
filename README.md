# cloak

Work in progress: credentials, certificate verification and a TLS 1.3 and TLS 1.2 client and server for Zig. Both roles exist as a stream and a sans-I/O connection, TLS 1.3 also as a QUIC handshake, and DTLS 1.3 and 1.2 over datagrams; sessions resume from tickets (TLS 1.2's only when asked).

## Install

Requires Zig 0.17.1. The fetch pins the release by its hash:

```sh
zig fetch --save "git+https://github.com/pedronaugusto/cloak#v0.28.0"
```

The package a project fetches is cloak's build files, its Zig sources and the s2n-bignum
assembly it compiles: 1.9 MB compressed, 8.3 MiB unpacked. Its test data (the Wycheproof,
limbo and ACVP vectors, the keys and certificates its tests read) stays in the repository.

## Stability

cloak is 0.x and tracks Zig 0.17.x. A breaking change comes only in a minor release
(0.23 to 0.24), with a CHANGELOG entry saying what changed and what to write instead; a
patch release never breaks.

## Usage

Load trust before traffic, freeze it, and verify chains against the snapshot. The time and the identity are always said; a client's or a signer's chain, which has no name to check, says `.identity = .none` and its `.purpose`:

<!-- BEGIN GENERATED zig build docs -- usage -->
```zig
const std = @import("std");
const cloak = @import("cloak");

pub fn authenticate(
    gpa: std.mem.Allocator,
    roots: []const []const u8,
    chain: []const []const u8,
    name: []const u8,
    time: std.Io.Timestamp,
) !cloak.types.Verification {
    @setRuntimeSafety(true);
    var trust = cloak.Trust.init(gpa);
    defer trust.deinit();
    for (roots) |der| try trust.addDer(der, .{});
    const snapshot = try trust.freeze();
    defer snapshot.deinit();
    return snapshot.verify(gpa, .{ .chain = chain, .time = time, .identity = .{ .dns = name } });
}
```
<!-- END GENERATED zig build docs -- usage -->

The returned receipt owns the selected DER path; its caller calls `deinit()`. A snapshot of the system's policy (`Trust.addSystem`) is verified by the same call: on macOS and Windows the system is asked, on the calling task, then the snapshot's own roots. A caller that keeps generations of its own, or completes verifications elsewhere, builds a `types.Request` for `verify.indexed` or `NativeVerification` and checks the receipt against the unchanged request before accepting the completion. Snapshot generations are scoped to their builder; reload across owners also changes the caller's policy generation and completion token.

`PrivateKey.parse` owns its material and wipes it on final release. An RSA key's numbers are checked to agree; that its factors are prime is its generator's to ensure, and every RSA signature is checked against the public key before it leaves. A passphrase is borrowed only for the parse call. `Identity.init` copies the chain, checks the leaf key and retains the key; `ClientAuth` shares that immutable identity.

A server's credentials from the PEM files it is configured with. `certificates.pem` reads any PEM text (RFC 7468) strictly and within limits: `all` gives every block of a kind, `one` the only one, and `Reader` each block in turn with what its label says it is, for certificates, requests, CRLs, keys and CMS alike:

<!-- BEGIN GENERATED zig build docs -- credentials -->
```zig
const std = @import("std");
const cloak = @import("cloak");

/// What a server presents, from the two PEM files it is configured with: its chain, the leaf first,
/// and its key.
pub fn loadIdentity(gpa: std.mem.Allocator, chain_pem: []const u8, key_pem: []const u8) !cloak.Identity {
    @setRuntimeSafety(true);
    const key = try cloak.PrivateKey.parse(gpa, key_pem, .{});
    defer key.deinit();
    var chain = try cloak.certificates.pem.all(gpa, chain_pem, .certificate, .{});
    defer chain.deinit();
    return cloak.Identity.init(gpa, chain.items, key, .{});
}
```
<!-- END GENERATED zig build docs -- credentials -->

Native system trust uses `NativeVerification` with an empty explicit-anchor list. Without an executor the system is asked on the calling task. A caller that must not wait past a deadline gives a bounded executor and keeps the deadline itself, abandoning the job when it passes. The executor owns the completion until it runs and releases it, including after abandonment and during shutdown. The driver applies portable floors to the exact OS-selected chain before returning a receipt. See [ownership and integration](docs/design.md).

A TLS client over any `std.Io` reader and writer:

<!-- BEGIN GENERATED zig build docs -- session -->
```zig
const std = @import("std");
const cloak = @import("cloak");

pub fn fetch(
    gpa: std.mem.Allocator,
    io: std.Io,
    stream: std.Io.net.Stream,
    roots: cloak.Trust.Snapshot,
    host: []const u8,
) !void {
    @setRuntimeSafety(true);
    var transport_in: [16 * 1024]u8 = undefined;
    var transport_out: [16 * 1024]u8 = undefined;
    var reader = stream.reader(io, &transport_in);
    var writer = stream.writer(io, &transport_out);
    var session: cloak.tls.Session = undefined;
    var plain_in: [4096]u8 = undefined;
    var plain_out: [4096]u8 = undefined;
    try session.open(gpa, io, .fromStream(&reader), .fromStream(&writer), &plain_in, &plain_out, .{
        .identity = .{ .dns = host },
        .trust = .{ .snapshot = roots },
        .alpn = &.{"http/1.1"},
    });
    defer session.deinit();
    try session.writer().print("GET / HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{host});
    try session.writer().flush();
    var response: [4096]u8 = undefined;
    const n = try session.reader().readSliceShort(&response);
    std.mem.doNotOptimizeAway(response[0..n]);
    try session.finish();
}
```
<!-- END GENERATED zig build docs -- session -->

The server side of the same session. Cloak signs the CertificateVerify with the key of the chosen credential for ECDSA on P-256, P-384 and P-521, Ed25519, RSA (RSA-PSS) and ML-DSA. A credential made with `Identity.initExternal` (or `initExternalPem`, from a PEM chain) holds no key: `signer` signs for it (`SignRequest.signWith` signs with a `PrivateKey` held elsewhere, a worker thread or another process), and the connection checks the signature against the leaf before it sends it.

<!-- BEGIN GENERATED zig build docs -- serve -->
```zig
const std = @import("std");
const cloak = @import("cloak");

pub fn serve(
    gpa: std.mem.Allocator,
    io: std.Io,
    stream: std.Io.net.Stream,
    credentials: []const cloak.tls.Credential,
) !void {
    @setRuntimeSafety(true);
    var transport_in: [16 * 1024]u8 = undefined;
    var transport_out: [16 * 1024]u8 = undefined;
    var reader = stream.reader(io, &transport_in);
    var writer = stream.writer(io, &transport_out);
    var session: cloak.tls.Session = undefined;
    var plain_in: [4096]u8 = undefined;
    var plain_out: [4096]u8 = undefined;
    try session.accept(gpa, io, .fromStream(&reader), .fromStream(&writer), &plain_in, &plain_out, .{
        .credentials = credentials,
        .alpn = &.{"http/1.1"},
    });
    defer session.deinit();
    const request = try session.reader().peekGreedy(1);
    std.mem.doNotOptimizeAway(request);
    try session.writer().writeAll("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n");
    try session.writer().flush();
    try session.finish();
}
```
<!-- END GENERATED zig build docs -- serve -->

A server of several hosts, or one whose certificates are in a store, chooses once it has read the client's hello: `chooser` is given the server name, protocols and signature schemes the client offers, may wait for I/O, and answers with a credential, protocols and a client-certificate policy, or with the alert that refuses the client. Give it as `.chooser = &hosts.chooser` in the options of `accept`.

<!-- BEGIN GENERATED zig build docs -- choose -->
```zig
const std = @import("std");
const cloak = @import("cloak");

/// A server of several hosts: each one's credential, chosen by the name a client asks for.
pub const Hosts = struct {
    chooser: Chooser = .{ .choose = choose },
    credentials: []const cloak.tls.Credential,

    const Chooser = cloak.tls.Session.Chooser;

    /// Called once the client's hello is read. A store or an authority is asked here, through `io`.
    fn choose(chooser: *Chooser, _: std.Io, offer: *const Chooser.Offer) std.Io.Cancelable!Chooser.Choice {
        @setRuntimeSafety(true);
        const hosts: *Hosts = @fieldParentPtr("chooser", chooser);
        for (hosts.credentials, 0..) |credential, i| for (credential.names) |name| {
            if (offer.asksFor(name)) return .{ .settings = .{ .credentials = hosts.credentials[i..][0..1] } };
        };
        return .{ .refused = .unrecognized_name };
    }
};
```
<!-- END GENERATED zig build docs -- choose -->

A program that connects, ends and is run again resumes its sessions when it keeps them: give `.resumption = .{ .cache = &cache }` to `open`, save the cache at the end and load it at the start. Another run finds a session by the same server name, settings and trusted roots.

<!-- BEGIN GENERATED zig build docs -- sessions -->
```zig
const std = @import("std");
const cloak = @import("cloak");

/// Takes back the sessions of the last run. Bytes that are damaged, old or another version's cost a
/// full handshake and nothing else. Load them once: a session is for one use.
pub fn restoreSessions(cache: *cloak.tls.SessionCache, saved: []const u8, now: std.Io.Timestamp) !void {
    @setRuntimeSafety(true);
    cache.load(saved, now, .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidSessions, error.StaleSessions, error.UnsupportedVersion => {},
    };
}

/// Hands this run's sessions to `file`, which only its user may read: they hold secrets, as a
/// private key does.
pub fn keepSessions(gpa: std.mem.Allocator, cache: *cloak.tls.SessionCache, file: *std.Io.Writer, now: std.Io.Timestamp) !void {
    @setRuntimeSafety(true);
    var saved = try cache.save(gpa, now);
    defer saved.deinit(gpa);
    try file.writeAll(saved.expose());
    try file.flush();
}
```
<!-- END GENERATED zig build docs -- sessions -->

The same client without I/O is `cloak.tls.Connection`: feed it bytes, write what it holds, and answer its requests for entropy, time and peer verification (`Trust.Snapshot.judge` takes the request as it comes, and `VerifyFailure.of` makes a refusal its answer), and for signing when a key is held elsewhere. `cloak.tls.quic.Handshake` is the record-free form for QUIC (it takes each level's contiguous CRYPTO bytes; packet numbers, reassembly, flow control and amplification stay the QUIC stack's), and `cloak.tls.dtls.Datagram` the DTLS one: hand it each datagram, send what it writes, call it again at its timeout, and seal application datagrams with it. A DTLS server meets an unknown address with `cloak.tls.dtls.Cookies` first, which answers statelessly until the client proves it can receive. Verification has no default: pass a trust snapshot, a verifier of your own, or `.none` and accept an unauthenticated connection.

`cloak.tls.quic.Keys` protects the packets of QUIC version 1 and version 2 under a secret the handshake gave, or a client's first connection id for the Initial ones: `seal`, `open`, the header's `mask`, and `next` for the keys of the following key phase. Each takes one packet, or several at once for less. A packet number is sealed once under a key and never again: choosing it, key phases and the limits of use are the QUIC stack's. `cloak.tls.quic.retry` makes and checks a Retry packet's tag.

Early data (0-RTT) in QUIC is asked for at each end. A client sets `early_data` beside its session cache, and gives `remember` the server's limits to keep with the session; a server gives its tickets and a `cloak.tls.quic.ReplayGuard`, one for all its connections. The handshake says when some may go out, what the session remembers and whether the server took it. Whoever sees early data can send it again. The guard takes a first message once and refuses it whenever in doubt, but the client may send the same request again on its own, so an application puts in early data only what may happen twice.

<!-- BEGIN GENERATED zig build docs -- packets -->
```zig
const std = @import("std");
const cloak = @import("cloak");

/// Seals one QUIC packet where it lies and hides its header. `packet` is the header, which ends in a
/// packet number of four bytes, then the payload, then 16 bytes of room for the tag. `number` is the
/// whole packet number, and never one these keys sealed before.
pub fn sealPacket(keys: *const cloak.tls.quic.Keys, number: u62, packet: []u8, header_len: usize) void {
    @setRuntimeSafety(true);
    const payload_end = packet.len - 16;
    keys.seal(.{
        .number = number,
        .header = packet[0..header_len],
        .payload = packet[header_len..payload_end],
        .tag = packet[payload_end..][0..16],
    });
    // The sample starts four bytes after the packet number does: here, right behind it.
    const mask = keys.mask(packet[header_len..][0..16]);
    const hidden: u8 = if (packet[0] & 0x80 != 0) 0x0f else 0x1f;
    packet[0] ^= mask[0] & hidden;
    for (packet[header_len - 4 ..][0..4], mask[1..]) |*byte, m| byte.* ^= m;
}
```
<!-- END GENERATED zig build docs -- packets -->

## Design

One owner per state. Runtime code uses [aegis](https://github.com/pedronaugusto/aegis), [almanac](https://github.com/pedronaugusto/almanac), [ladar](https://github.com/pedronaugusto/ladar), Zig's standard library and native platform trust APIs. Credentials, verification and native services import only lower certificate, wire and value layers. The portable core takes explicit time and trust; it performs no network discovery.

## Scope

Cloak implements credentials (private keys in PKCS#8, SEC 1 and PKCS#1, encrypted or not, PKCS#12 files read into a key and its chain, keys and PKCS#12 files written under a passphrase, and PEM text read and written for any of cloak's DER), certificates' names read (DNS, IP, email, URI and the subject's attributes), certificates, requests and revocation lists written and signed, CMS signatures verified and made (one signer or several, the content embedded or detached), and certificate verification, and a TLS 1.3 and TLS 1.2 client and server: X25519MLKEM768 (TLS 1.3), X25519, P-256 and P-384 key exchange (secp521r1, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768 and MLKEM1024 when listed), AES-GCM and ChaCha20-Poly1305 (AES-CCM, and for the CoAP and LwM2M profiles TLS 1.2's CCM_8, when listed), ECDSA, Ed25519, RSA and ML-DSA (TLS 1.3) certificates signed and verified, post-quantum authentication when required (ML-DSA along the peer's whole path), ALPN, SNI, a server's certificate, protocols and client policy chosen once the ClientHello is read, client certificates, the peer's chain as presented and as verified kept when asked, key updates (TLS 1.3), exporters, session resumption (TLS 1.3 PSK-DHE, and TLS 1.2 tickets when both ends ask, with a client ticket cache, kept across runs when the caller stores it, and server ticket keys the caller rotates), Encrypted Client Hello (with configs the caller supplies; a server makes each `tls.ech.Key` once, which checks it, and shares it among its connections), certificate compression (with codecs the caller supplies), provisioned PSKs (TLS 1.3 PSK-DHE, and TLS 1.2 plain PSK with the CCM suites for the CoAP and LwM2M profiles, when listed), raw public keys trusted by their pins (RFC 7250, both versions), leaf certificates trusted by their key's pin alone, delegated credentials (RFC 9345, TLS 1.3, both roles, issued with a certificate's key), Certificate Transparency (RFC 6962 SCTs, embedded or delivered, checked against the caller's logs and policy), record size limits (RFC 8449, both versions, streams and datagrams) and certificate_authorities (RFC 8446 section 4.2.4, both roles, a preference among each end's credentials), as a stream, a sans-I/O connection and (TLS 1.3) a QUIC handshake, with the keys of QUIC's packets (version 1, RFC 9001, and version 2, RFC 9369). DTLS 1.3 and 1.2 carry the same handshake over datagrams, with stateless cookies, retransmission, ACKs, fragmentation to the path's MTU, replay windows, key updates, connection IDs (RFC 9146, and DTLS 1.3's NewConnectionId and RequestConnectionId), Encrypted Client Hello (DTLS 1.3) and use_srtp, whose SRTP keys it exports for WebRTC. On Linux and FreeBSD either direction of a connection can move to the kernel's TLS record layer (kTLS) after the handshake, for sendfile and fewer copies; the connection keeps the rest of TLS. TLS 1.2 and DTLS 1.2 are the modern subset only: ECDHE with AEAD suites (and the PSK suites when listed) and the extended master secret, no renegotiation. Early data (0-RTT) is QUIC's alone, and off until the client asks for it and the server gives it a replay guard; TLS over streams and DTLS neither offer nor accept it, by design. Cloak has had no independent security review. No application protocol, dialer or resolver lives here.

The build exposes one module, `cloak`, with `cloak.certificates` for certificates, keys and trust and
`cloak.tls` for TLS as namespaces; the credential names are also at the root. TLS builds on the certificates, which reach the native trust store, so a separate module for either would build the same code and fetch the same packages. On macOS that store is Security, opened from the system on first use rather than linked, so an Apple target builds on any host without an SDK. Zig analyzes only what you use. DTLS is `cloak.tls.dtls`, a namespace of the same module.

## Platforms

Portable verification uses explicit trust. Linux and BSD system policy loads bounded root files. macOS and Windows system policy requires native verification with network retrieval disabled; `tls.Session` does it for a snapshot of that policy, and roots added besides it are trusted by the portable verifier when the system refuses a chain. The kernel record layer (`cloak.tls.offload`) is Linux's and FreeBSD's (13 or later), both versions and directions: every cipher but AES-256-CCM and CCM_8 on Linux, AES-GCM and ChaCha20-Poly1305 on FreeBSD. `offload.linux.probe` and `offload.freebsd.probe` say what the running kernel takes. TLS 1.3 key updates in it need Linux 6.14 or later; on an older kernel and on FreeBSD an offloaded connection closes cleanly where its own update would be due, and one from the peer ends it.

## Built with

cloak ships with aegis (secrets, limits and preconditions), almanac (the dates in certificates) and ladar (which processor features its field routines may use). [preflight](https://github.com/pedronaugusto/preflight) (the build and CI gate) and [shakedown](https://github.com/pedronaugusto/shakedown) (the tests) are dev dependencies, which [bay](https://github.com/pedronaugusto/bay) gives cloak's own development and a project that depends on cloak never sees.

## Testing

Development runs through bay.

```sh
bay test -Dtest-filter=trust
bay lint
bay check
bay bench
```

CI plans come from `bay plan`. Benchmarks compile in CI; measurements run by hand in ReleaseFast. `bay check-wasm` checks that the wasm32 core imports nothing from its host and runs its vectors (natively, and as 32-bit x86 on x86_64 Linux). `bay fuzz` fuzzes the check properties, with corpora and findings kept outside the package. Source functions explicitly retain runtime safety in ReleaseFast; optimized parser, credential and service checks are part of lint, and so is the secrets campaign: no traffic secret, record key or private key is left on the stack or in released memory wherever a caller lets a connection go.

## Licence

MIT; see [LICENSE](LICENSE). Code cloak takes from elsewhere keeps its own licence
beside it: the vendored s2n-bignum assembly is Apache-2.0 OR ISC OR MIT-0 (`src/crypto/vendor/s2n-bignum/LICENSE`
and `NOTICE`), and the vendored fiat-crypto code is MIT OR Apache-2.0 OR BSD-1-Clause,
taken under MIT (`src/crypto/vendor/fiat/COPYRIGHT` and `LICENSE-MIT`); their sources and
hashes are in `src/crypto/vendor/PROVENANCE.md`. The fiat-crypto files are its committed
`fiat-zig` output at 1e721c6f18c4, unedited: generated code, proven by fiat-crypto's
machine-checked proofs (its Rocq-verified generator, which its CI reruns to regenerate the
files, failing on any difference). They are outside cloak's lint, named with their hashes in
`ci/preflight.json`'s `vendored` table; cloak's calls into them are linted. Test fixtures keep their licences in
their own directories.

## Security

Report vulnerabilities privately through GitHub private vulnerability reporting,
never in public issues. See [SECURITY.md](SECURITY.md) for supported versions and
the reporting policy.
