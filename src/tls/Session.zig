//! A TLS client stream over `std.Io` readers and writers. It drives a `Connection`: it
//! answers the engine's requests with the system's entropy and clock and the configured
//! verifier (and a signer, for a key cloak does not hold), moves ciphertext between the
//! connection and the transport, and presents plaintext as a `std.Io.Reader` and
//! `std.Io.Writer`.
//!
//! After `open` or `accept` returns, one task may read (`reader`) while another writes
//! (`writer`, `keyUpdate`, `finish`): the connection's halves keep their own record states, and
//! what crosses them (the KeyUpdate a peer's request owes, a key update of its own, an alert) is
//! written under the session's write lock by whichever task holds it. The reading task never
//! waits for that lock: while the writing task holds it (blocked, perhaps, on a peer that is not
//! reading) what the read owes is left for the writer, which writes it before its next record
//! or as it lets the lock go, so neither end can wait on the other's reader. The transport's reader is
//! the reading task's alone, its writer is used under the write lock. Two tasks may not read at
//! once, nor two write at once; `rebind` and `deinit` run with neither. `info`, `diagnostics`,
//! `closeNotified`, `failure` and `exportKeyingMaterial` may be called from either task.
//!
//! A transport write that fails or is canceled ends the session's writing: how much of the sealed
//! records the transport took is not known, so nothing more is sealed or sent, and every later
//! write, flush, key update or `finish` is `WriteFailed` with the first cause in `failure`. What
//! the peer sent can still be read. A read that is canceled, or a wait for the other task, leaves the
//! session whole: the next call goes on, and a failure after it is `failure`'s answer.
//!
//! The session stores `io` for the entropy and clock requests and for the adapters' vtables; open it
//! in place and do not move it afterwards.
const std = @import("std");
const aegis = @import("aegis");
const certificates = @import("../certificates.zig");
const Connection = @import("Connection.zig");
const Server = @import("handshake/Server.zig");
const Suite = @import("crypto/Suite.zig").Suite;
const Version = @import("crypto/Suite.zig").Version;
const Alert = @import("wire/Alert.zig").Alert;
const Group = @import("crypto/Group.zig").Group;

const Session = @This();

/// How the server certificate is checked.
pub const Trust = union(enum) {
    /// No verification: the connection reports itself unauthenticated.
    none,
    /// A retained root snapshot, checked as its policy says: by the portable verifier, or,
    /// for the system's policy on macOS and Windows, by the system's verifier and then the
    /// portable one over the path it chose, with the snapshot's own roots trusted besides.
    snapshot: certificates.Trust.Snapshot,
    /// The caller's verifier, for native or custom policy.
    custom: *Custom,
    /// A raw public key (RFC 7250, TLS 1.3 and 1.2) trusted by its pin, the SHA-256 of its
    /// SubjectPublicKeyInfo; no certificate is taken. `Info.pin` names the one proved.
    raw_keys: []const [32]u8,
    /// A certificate trusted by its leaf's key alone, the SHA-256 of the leaf's
    /// SubjectPublicKeyInfo one of these pins; no path, name, validity, usage or revocation is
    /// checked (curl's pinned public key with peer verification off). A mismatch is
    /// `PinMismatch`; `Info.pin` names the pin proved. `pins` beside it is refused.
    leaf_keys: []const [32]u8,
};

/// The caller's verifier: a field of the caller's own type, which `verify` recovers with
/// `@fieldParentPtr`.
pub const Custom = struct {
    generation: certificates.types.TrustGeneration,
    /// A name for what this verifier trusts that is the same in any process and changes when the
    /// trust does. With one, a client's sessions can be kept across runs (`SessionCache.save`);
    /// without, they are of this process and the generation.
    digest: ?[32]u8 = null,
    /// A verifier that waits (an online status check, a remote policy) waits through `io`, and
    /// returns `error.Canceled` when its task is canceled: the session sends the peer nothing.
    verify: *const fn (custom: *Custom, io: std.Io, gpa: std.mem.Allocator, request: certificates.types.Request) VerifyError!certificates.types.Verification,
};

pub const VerifyError = certificates.verify.VerifyError || error{ OutOfMemory, Failed } || std.Io.Cancelable;

/// Signs the CertificateVerify content for a certificate whose key cloak does not hold: an
/// identity made with `initExternal`, or a key kind cloak does not sign with yet (RSA). It is a
/// field of the caller's own type, which `sign` recovers with `@fieldParentPtr`.
pub const Signer = struct {
    /// Signs `request.content` under `request.scheme` into `out` and returns the length. Content
    /// marked `prehashed` is already the digest of the scheme's hash (a TLS 1.2
    /// CertificateVerify): sign it without hashing again. A signer that waits (an HSM, a KMS)
    /// waits through `io`, and returns `error.Canceled` when its task is canceled: the session
    /// sends the peer nothing. `out` holds `PrivateKey.max_signature` bytes, the longest signature
    /// any scheme makes (`request.signWith(key, noise, out[0..PrivateKey.max_signature])`); a
    /// length past them is `SigningFailed`.
    sign: *const fn (signer: *Signer, io: std.Io, request: SignRequest, out: []u8) SignError!usize,
};

/// Why a signer gave no signature.
pub const SignError = error{SigningFailed} || std.Io.Cancelable;

/// What a signer is asked to sign.
pub const SignRequest = Connection.SignRequest;

/// Chooses what a client is answered with, once its hello is read: a certificate from a store or made
/// on demand, the settings of the host it names. It is a field of the caller's own type, which
/// `choose` recovers with `@fieldParentPtr`; see `ServerOptions.chooser`.
pub const Chooser = struct {
    /// Answers for `offer`, which is lent for the call. A chooser that waits (a store, an authority
    /// that issues) waits through `io`, and returns `error.Canceled` when its task is canceled: the
    /// session sends the peer nothing. One that finds no answer refuses, by the alert that says why
    /// (`Refusal`): `internal_error` for a store that failed. Where the server has `ech_keys` and
    /// opened none of the client's Encrypted Client Hello, the name offered may be the config's public
    /// name: a client refused there never learns the server's own configs, so answer it with a
    /// certificate for that name.
    choose: *const fn (chooser: *Chooser, io: std.Io, offer: *const Offer) std.Io.Cancelable!Choice,

    /// What the client offers.
    pub const Offer = Server.Offer;
    pub const Refusal = Server.Choice.Refusal;

    pub const Choice = union(enum) {
        /// The options the session was accepted with.
        as_made,
        settings: Settings,
        /// No handshake: the client is sent this alert.
        refused: Refusal,
    };

    /// Settings in place of the options', each where it is given; the others stay. The identities
    /// and what a credential holds with them are retained; what else the settings lend is
    /// borrowed for the life of the session, as the options' is. Settings no session could be
    /// accepted with end the handshake with `InvalidChoice`.
    pub const Settings = struct {
        credentials: ?[]const Server.Credential = null,
        /// Signs for a credential whose key cloak does not hold; with none here or in the options
        /// such a credential, chosen, is `SigningFailed`.
        signer: ?*Signer = null,
        alpn: ?[]const []const u8 = null,
        client: ?Client = null,
    };

    /// Whether a client certificate is asked for and how it is checked: the options' `client_auth`,
    /// `client_trust`, `client_policy`, `certificate_authorities` and `accept_delegated`, all
    /// replaced.
    pub const Client = struct {
        auth: Server.Auth,
        trust: Trust = .none,
        policy: certificates.types.Policy = .{},
        certificate_authorities: []const []const u8 = &.{},
        accept_delegated: bool = false,
    };
};

/// A client's cache of session tickets; see `Options.resumption`.
pub const SessionCache = Connection.SessionCache;
/// A server's session-ticket keys; see `ServerOptions.tickets`.
pub const TicketKeys = Connection.TicketKeys;

/// What a connection saw, for a caller that maps it to errors of its own.
pub const Diagnostics = struct {
    /// What ended the connection, when it ended.
    reason: ?Connection.Error = null,
    /// The alert this side sent for a failure of its own.
    alert_sent: ?Alert = null,
    /// The alert the peer sent.
    alert_received: ?Alert = null,
    /// Why the last alert this side tried to send was not written (`Connection.Diagnostics.alert_unsent`).
    alert_unsent: ?Connection.Error = null,
    /// The peer asked for a certificate (or, for a server, this one asks).
    certificate_requested: bool = false,
    /// Why the verifier refused the peer's chain, when it did: the alert names a class
    /// (`unknown_ca`, `certificate_expired`, `bad_certificate`), this the reason, such as
    /// `MissingTransparency` or `Revoked`.
    verification: ?VerifyError = null,
};

/// What the transport's end of stream means for application data.
pub const Eof = enum {
    /// Only an authenticated close_notify ends the stream cleanly.
    strict,
    /// A bare transport end also ends it; for protocols whose framing detects truncation.
    allow,
};

/// The calendar clock behind certificate validity.
pub const Clock = union(enum) {
    real,
    /// A fixed calendar time, for replay and tests.
    fixed: std.Io.Timestamp,
};

pub const Options = struct {
    identity: certificates.types.Identity,
    trust: Trust,
    policy: certificates.types.Policy = .{},
    pins: []const [32]u8 = &.{},
    evidence: certificates.types.Evidence = .{},
    server_name: Connection.ServerName = .identity,
    /// Suites of both versions in preference order; the version follows from the suite.
    suites: []const Suite = Suite.default,
    /// The lowest and highest versions. `min_version = .tls13` refuses TLS 1.2 peers;
    /// `max_version = .tls12` speaks only TLS 1.2.
    min_version: Version = .tls12,
    max_version: Version = .tls13,
    groups: []const Group = Group.default,
    alpn: []const []const u8 = &.{},
    require_alpn: bool = false,
    require_hybrid: bool = false,
    /// The peer authenticates with ML-DSA, its whole path to the anchor (TLS 1.3); a server
    /// requiring it of clients needs a required, verified client certificate.
    require_pq_auth: bool = false,
    /// The signature schemes taken from the peer, in this end's order, restricting cloak's and
    /// never adding to them (FIPS, CNSA or the caller's own policy); borrowed, at most 16.
    peer_schemes: []const @import("handshake/Hello.zig").SignatureScheme = &.{},
    /// What a CertificateRequest is answered with, in this client's order, each with its
    /// delegated credential (RFC 9345): the first the request takes that chains to an authority
    /// it names (RFC 8446 section 4.2.4), else the first; borrowed. At most 32, certificates or
    /// raw keys (RFC 7250) or both, of the type the server selects.
    credentials: []const @import("handshake/Client.zig").Credential = &.{},
    /// certificate_authorities (RFC 8446 section 4.2.4): the DER Names of the anchors this client
    /// trusts, named in a hello offering TLS 1.3, a server's preference among its credentials;
    /// borrowed. None by default; at most 8 KiB on the wire.
    certificate_authorities: []const []const u8 = &.{},
    /// Take a server's delegated credential (RFC 9345): its key proves possession for the
    /// verified certificate that signed it. TLS 1.3, with full verification. Its key signs
    /// under the schemes of `delegated_credentials.schemes` that `peer_schemes` names; a
    /// `peer_schemes` that names none of them is `error.InvalidOptions`.
    accept_delegated: bool = false,
    /// Required when a credential is an identity cloak holds no signing key for; a request names
    /// the credential that signs (`SignRequest.credential`).
    signer: ?*Signer = null,
    /// Answer CertificateRequests after the handshake (RFC 8446 section 4.6.2), TLS 1.3: with
    /// a credential when the request takes one, an empty Certificate otherwise. The reading task signs
    /// (through `signer` for a key held elsewhere) and the answer goes out under the write lock.
    post_handshake_auth: bool = false,
    /// TLS 1.3 resumption from a ticket cache. Under the system's verifier (macOS, Windows) a
    /// session is resumed for at most an hour after the full handshake that verified it: the
    /// system's trust can change without a generation to show it.
    resumption: ?Connection.Resumption = null,
    /// Encrypted Client Hello (RFC 9849): GREASE, or the server's ECHConfigList, which makes it
    /// required (TLS 1.3 only; `EchRejected` when the server does not accept it).
    ech: @import("handshake/Ech.zig").Mode = .off,
    /// GREASE (RFC 8701): reserved values in the hello, which servers must ignore, drawn per
    /// connection; a server that refuses them is found now rather than when a real one comes.
    grease: bool = false,
    /// The hello's extensions in a random order per connection (`Hello.Permutation`), so a server
    /// that depends on one order is found now rather than when a new extension moves it.
    permute_extensions: bool = false,
    /// After `open` fails with `EchRejected` and the server authenticated as the config's public
    /// name: the ECHConfigList it offered for a retry on a new connection, or empty when it
    /// offered none (ECH securely disabled). Allocated with the session's allocator; the caller
    /// frees it. Untouched for any other outcome.
    ech_retry: ?*[]u8 = null,
    /// Certificate decoders to offer (RFC 8879), TLS 1.3 only; borrowed.
    certificate_compression: []const *@import("handshake/Compression.zig").Codec = &.{},
    /// Provisioned keys to offer, borrowed: TLS 1.3 PSK-DHE, plain or imported (RFC 9258), or one
    /// TLS 1.2 plain PSK key with its suites listed (no forward secrecy). A server that selects
    /// one is authenticated by it, with no certificate.
    external_psks: []const @import("handshake/Psk.zig").External = &.{},
    /// record_size_limit (RFC 8449): the most plaintext a protected record sent to this end may
    /// carry, as the extension counts it (64 to 2^14 + 1; TLS 1.3 counts the inner content type).
    /// Always offered; null names the version's maximum. Records are held to it only when the
    /// server answers the extension; this end holds its own records to the limit the peer names.
    record_size_limit: ?u16 = null,
    /// The most plaintext one record this end sends carries, 64 to 2^14 (BoringSSL's and
    /// OpenSSL's max_send_fragment): smaller records for a peer's small buffers or a stream's
    /// latency, handshake records included. A lower record_size_limit from the peer holds over
    /// it; null is 2^14.
    max_fragment: ?u16 = null,
    limits: Connection.Limits = .{},
    compat: bool = true,
    key_log: ?*Connection.KeyLog = null,
    /// Keep the server's leaf certificate for `peerLeaf` (RFC 8705's certificate binding, a
    /// pin checked after the handshake): a copy the connection holds until `deinit`. Off, a
    /// connection keeps none and `peerLeaf` is null.
    keep_peer_leaf: bool = false,
    /// Keep the certificates the server presents and the path its verification accepted for
    /// `peerChain`: a copy the connection holds until `deinit`. Off, a connection keeps none and
    /// `peerChain` is null.
    keep_peer_chain: bool = false,
    eof: Eof = .strict,
    clock: Clock = .real,
    /// Filled when the handshake fails, since the session is gone by then.
    diagnostics: ?*Diagnostics = null,
};

pub const OpenError = Connection.InitError || Connection.Error || Connection.ProvideError || std.Io.Cancelable || error{
    ReadFailed,
    WriteFailed,
    EndOfStream,
    EntropyUnavailable,
    SignerRequired,
    Stalled,
    InvalidOptions,
};

pub const ReadError = error{ ReadFailed, EndOfStream };

gpa: std.mem.Allocator,
io: std.Io,
conn: Connection,
trust: Trust,
signer: ?*Signer,
/// A server's; null for a client.
chooser: ?*Chooser = null,
eof: Eof,
clock: Clock,
/// The caller's key log, handed the session's `Io` with each line (`KeyLogRelay`).
key_log_relay: KeyLogRelay = .{},
/// The first failure behind a `ReadFailed` or `WriteFailed` from an adapter, as an error's
/// integer; zero for none. Read it with `failure`.
failure_code: aegis.Atomic(Code) = .init(.none),
/// The first failure of the reading and the first of the writing, as `failure_code`: the causes
/// `readEnd` and `writeEnd` state. A failure of the connection is one of both.
read_failure_code: aegis.Atomic(Code) = .init(.none),
write_failure_code: aegis.Atomic(Code) = .init(.none),
/// Whether a call was canceled that left the session whole: the cause until something fails.
paused: aegis.Atomic(Paused) = .init(.never),
/// The verifier's refusal of the peer's chain, as an error's integer; zero for none.
verification_code: aegis.Atomic(Code) = .init(.none),
/// The transport's two ends, which say why a read or a write on them failed (`noteFailure`
/// records it; a cancel comes out as `error.Canceled`).
input_end: aegis.io.ReadEnd,
output_end: aegis.io.WriteEnd,
/// The transport's reader, held by the reading task through each read.
reading: aegis.BlockingGuarded(*std.Io.Reader),
/// The transport's writer, held by whichever task writes to the connection's write half or to
/// the transport.
writing: aegis.BlockingGuarded(*std.Io.Writer),
/// Whether a transport write failed, under the write lock: nothing is sealed or sent after it.
write_failed: bool = false,
reader_interface: std.Io.Reader,
writer_interface: std.Io.Writer,

/// Performs the handshake over `input` and `output`, ends that say why a read or a write failed:
/// a canceled transport read or write is `error.Canceled`, and the peer is sent nothing. The
/// session must stay at this address.
pub fn open(
    session: *Session,
    gpa: std.mem.Allocator,
    io: std.Io,
    input: aegis.io.ReadEnd,
    output: aegis.io.WriteEnd,
    read_buffer: []u8,
    write_buffer: []u8,
    options: Options,
) OpenError!void {
    @setRuntimeSafety(true);
    for (options.credentials) |credential| if (credential.auth.identity.noiseLength() == null and options.signer == null) return error.SignerRequired;
    const policy: Connection.Verify = switch (options.trust) {
        .none => .none,
        .snapshot => |snapshot| .{ .full = .{ .trust_generation = snapshot.generation(), .trust_digest = snapshot.digest(), .policy = options.policy, .pins = options.pins, .evidence = options.evidence } },
        .custom => |custom| .{ .full = .{ .trust_generation = custom.generation, .trust_digest = custom.digest, .policy = options.policy, .pins = options.pins, .evidence = options.evidence } },
        .raw_keys => |pins| .{ .raw_key = .{ .pins = pins } },
        .leaf_keys => |pins| .{ .leaf_key = .{ .pins = pins } },
    };
    // The pinned leaf keys are the trust's own: no second list, and no policy to apply.
    switch (options.trust) {
        .leaf_keys => if (options.pins.len != 0 or options.policy.transparency != null) return error.InvalidOptions,
        else => {},
    }
    const conn = try Connection.client(gpa, .{
        .identity = options.identity,
        .verify = policy,
        .server_name = options.server_name,
        .suites = options.suites,
        .min_version = options.min_version,
        .max_version = options.max_version,
        .groups = options.groups,
        .alpn = options.alpn,
        .require_alpn = options.require_alpn,
        .require_hybrid = options.require_hybrid,
        .require_pq_auth = options.require_pq_auth,
        .peer_schemes = options.peer_schemes,
        .accept_delegated = options.accept_delegated,
        .certificate_authorities = options.certificate_authorities,
        .credentials = options.credentials,
        .post_handshake_auth = options.post_handshake_auth,
        .resumption = resumptionFor(options),
        .ech = options.ech,
        .certificate_compression = options.certificate_compression,
        .external_psks = options.external_psks,
        .grease = options.grease,
        .permute_extensions = options.permute_extensions,
        .record_size_limit = options.record_size_limit,
        .max_fragment = options.max_fragment,
        .limits = options.limits,
        .compat = options.compat,
        .key_log = if (options.key_log != null) &session.key_log_relay.relay else null,
        .keep_peer_leaf = options.keep_peer_leaf,
        .keep_peer_chain = options.keep_peer_chain,
    });
    session.* = .{
        .gpa = gpa,
        .io = io,
        .conn = conn,
        .input_end = input,
        .output_end = output,
        .reading = .init(input.reader()),
        .writing = .init(output.writer()),
        .trust = options.trust,
        .signer = options.signer,
        .eof = options.eof,
        .clock = options.clock,
        .key_log_relay = .{ .inner = options.key_log },
        .reader_interface = .{ .vtable = &reader_vtable, .buffer = read_buffer, .seek = 0, .end = 0 },
        .writer_interface = .{ .vtable = &writer_vtable, .buffer = write_buffer },
    };
    errdefer {
        if (options.diagnostics) |report| report.* = session.diagnostics();
        session.conn.deinit();
    }
    session.handshake() catch |err| {
        // The server's retry configs are the caller's copy; without memory for it, that is the error.
        if (options.ech_retry) |out| if (session.conn.echRetryConfigs()) |list| {
            out.* = try gpa.dupe(u8, list);
        };
        return err;
    };
}

/// What the engine writes key-log lines to when a session drives it: the caller's key log, given
/// the session's `Io`, which the engine (with no `Io` of its own) cannot give.
pub const KeyLogRelay = struct {
    relay: Connection.KeyLog = .{ .write = forward },
    inner: ?*Connection.KeyLog = null,

    fn forward(log: *Connection.KeyLog, _: ?std.Io, line: []const u8) void {
        const r: *KeyLogRelay = @fieldParentPtr("relay", log);
        const session: *Session = @alignCast(@fieldParentPtr("key_log_relay", r));
        const inner = r.inner orelse return;
        inner.write(inner, session.io, line);
    }
};

/// The native verifier's verdict is reused for an hour at most.
pub const native_max_age: std.Io.Duration = aegis.units.Duration(.second, i64).fromRaw(60 * 60).toIoDuration();

fn resumptionFor(options: Options) ?Connection.Resumption {
    var resumption = options.resumption orelse return null;
    const native = switch (options.trust) {
        .snapshot => |snapshot| snapshot.systemPolicy() != .portable,
        else => false,
    };
    const Span = aegis.units.Duration(.nanosecond, i96);
    const longest: Span = .fromIoDuration(native_max_age, .exact);
    if (native and Span.fromIoDuration(resumption.max_age, .exact).compare(longest) == .gt) resumption.max_age = native_max_age;
    return resumption;
}

/// What a server session needs: the chains it presents and how it treats a client's certificate.
/// Cloak signs with the keys of its credentials; a `signer` covers the ones it does not hold.
pub const ServerOptions = struct {
    credentials: []const Server.Credential,
    /// Required when a credential is an identity cloak holds no signing key for.
    signer: ?*Signer = null,
    /// Chooses credentials, protocols and the client-certificate policy by what the client offers,
    /// once for each session, before anything is negotiated. `credentials` may then be empty.
    chooser: ?*Chooser = null,
    unknown_name: @FieldType(Server.Options, "unknown_name") = .first,
    /// Suites of both versions in preference order; the version follows from the suite.
    suites: []const Suite = Suite.default,
    /// The lowest and highest versions. `min_version = .tls13` refuses TLS 1.2 peers;
    /// `max_version = .tls12` speaks only TLS 1.2.
    min_version: Version = .tls12,
    max_version: Version = .tls13,
    groups: []const Group = Group.default,
    alpn: []const []const u8 = &.{},
    require_alpn: bool = false,
    require_hybrid: bool = false,
    /// The peer authenticates with ML-DSA, its whole path to the anchor (TLS 1.3); a server
    /// requiring it of clients needs a required, verified client certificate.
    require_pq_auth: bool = false,
    /// The signature schemes taken from the peer, in this end's order, restricting cloak's and
    /// never adding to them (FIPS, CNSA or the caller's own policy); borrowed, at most 16.
    peer_schemes: []const @import("handshake/Hello.zig").SignatureScheme = &.{},
    client_auth: Server.Auth = .none,
    /// How a presented client chain is checked.
    client_trust: Trust = .none,
    client_policy: certificates.types.Policy = .{},
    /// certificate_authorities (RFC 8446 section 4.2.4; RFC 5246 section 7.4.4 in TLS 1.2): the
    /// DER Names of the client anchors every CertificateRequest names, a client's preference
    /// among its credentials; borrowed. None by default; at most 8 KiB on the wire.
    certificate_authorities: []const []const u8 = &.{},
    /// Take a client's delegated credential (RFC 9345): TLS 1.3, a client certificate asked for
    /// and fully verified. Its key signs
    /// under the schemes of `delegated_credentials.schemes` that `peer_schemes` names; a
    /// `peer_schemes` that names none of them is `error.InvalidOptions`.
    accept_delegated: bool = false,
    /// Session tickets to issue and resume from (TLS 1.3, PSK-DHE, never early data). The ring
    /// is shared between sessions and must outlive them; rotate it on the caller's schedule.
    tickets: ?*Connection.TicketKeys = null,
    /// TLS 1.2 session tickets too (RFC 5077), from the same ring: an abbreviated TLS 1.2
    /// handshake reuses the session's master secret with no new key exchange. Off unless asked.
    tls12_tickets: bool = false,
    /// Ask for client certificates after the handshake (`requestCertificate`), TLS 1.3, when the
    /// client offers it; checked by `client_trust` and `client_policy`.
    post_handshake_auth: bool = false,
    /// Encrypted Client Hello keys (RFC 9849), borrowed for the life of the session.
    ech_keys: []const @import("handshake/Ech.zig").Key = &.{},
    /// Certificate encoders (RFC 8879) in the server's order of preference; borrowed.
    certificate_compression: []const *@import("handshake/Compression.zig").Codec = &.{},
    /// Provisioned keys, looked up by the offered identity: TLS 1.3 PSK-DHE, TLS 1.2 plain PSK
    /// when its suites are listed. With them `credentials` may be empty.
    external_psk: ?*@import("handshake/Psk.zig").Lookup = null,
    /// record_size_limit (RFC 8449), answered to a client that offers one: the most plaintext a
    /// protected record sent to this server may carry, as the extension counts it (64 to
    /// 2^14 + 1). Null names the version's maximum. The client's own limit bounds every record
    /// this server seals for it.
    record_size_limit: ?u16 = null,
    /// The most plaintext one record this end sends carries, 64 to 2^14 (BoringSSL's and
    /// OpenSSL's max_send_fragment): smaller records for a peer's small buffers or a stream's
    /// latency, handshake records included. A lower record_size_limit from the peer holds over
    /// it; null is 2^14.
    max_fragment: ?u16 = null,
    limits: Connection.Limits = .{},
    key_log: ?*Connection.KeyLog = null,
    /// Keep the client's leaf certificate for `peerLeaf` (RFC 8705's certificate-bound access
    /// tokens): a copy the connection holds until `deinit`, replaced by a post-handshake answer
    /// that proves another. Off, a connection keeps none and `peerLeaf` is null.
    keep_peer_leaf: bool = false,
    /// Keep the certificates the client presents and the path its verification accepted for
    /// `peerChain`: a copy the connection holds until `deinit`, replaced by a post-handshake answer
    /// that proves another. Off, a connection keeps none and `peerChain` is null.
    keep_peer_chain: bool = false,
    eof: Eof = .strict,
    clock: Clock = .real,
    /// Filled when the handshake fails, since the session is gone by then.
    diagnostics: ?*Diagnostics = null,
};

/// Performs the server handshake over `input` and `output`, as `open` does. The session must stay
/// at this address.
pub fn accept(
    session: *Session,
    gpa: std.mem.Allocator,
    io: std.Io,
    input: aegis.io.ReadEnd,
    output: aegis.io.WriteEnd,
    read_buffer: []u8,
    write_buffer: []u8,
    options: ServerOptions,
) OpenError!void {
    @setRuntimeSafety(true);
    if (options.signer == null) for (options.credentials) |credential| {
        if (credential.identity.noiseLength() == null and !credential.delegated_only) return error.SignerRequired;
    };
    const policy = try clientVerify(options.client_trust, options.client_policy);
    const conn = try Connection.server(gpa, .{
        .credentials = options.credentials,
        .unknown_name = options.unknown_name,
        .suites = options.suites,
        .min_version = options.min_version,
        .max_version = options.max_version,
        .groups = options.groups,
        .alpn = options.alpn,
        .require_alpn = options.require_alpn,
        .require_hybrid = options.require_hybrid,
        .require_pq_auth = options.require_pq_auth,
        .peer_schemes = options.peer_schemes,
        .client_auth = options.client_auth,
        .client_verify = policy,
        .accept_delegated = options.accept_delegated,
        .certificate_authorities = options.certificate_authorities,
        .tickets = options.tickets,
        .tls12_tickets = options.tls12_tickets,
        .post_handshake_auth = options.post_handshake_auth,
        .ech_keys = options.ech_keys,
        .certificate_compression = options.certificate_compression,
        .external_psk = options.external_psk,
        .record_size_limit = options.record_size_limit,
        .max_fragment = options.max_fragment,
        .limits = options.limits,
        .key_log = if (options.key_log != null) &session.key_log_relay.relay else null,
        .keep_peer_leaf = options.keep_peer_leaf,
        .keep_peer_chain = options.keep_peer_chain,
        .choose = options.chooser != null,
    });
    session.* = .{
        .gpa = gpa,
        .io = io,
        .conn = conn,
        .input_end = input,
        .output_end = output,
        .reading = .init(input.reader()),
        .writing = .init(output.writer()),
        .trust = options.client_trust,
        .signer = options.signer,
        .chooser = options.chooser,
        .eof = options.eof,
        .clock = options.clock,
        .key_log_relay = .{ .inner = options.key_log },
        .reader_interface = .{ .vtable = &reader_vtable, .buffer = read_buffer, .seek = 0, .end = 0 },
        .writer_interface = .{ .vtable = &writer_vtable, .buffer = write_buffer },
    };
    errdefer {
        if (options.diagnostics) |report| report.* = session.diagnostics();
        session.conn.deinit();
    }
    try session.handshake();
}

/// How a server's connection checks a client's chain: by `trust` under `policy`.
fn clientVerify(trust: Trust, policy: certificates.types.Policy) error{InvalidOptions}!Connection.Verify {
    return switch (trust) {
        .none => .none,
        .snapshot => |snapshot| .{ .full = .{ .trust_generation = snapshot.generation(), .trust_digest = snapshot.digest(), .policy = policy } },
        .custom => |custom| .{ .full = .{ .trust_generation = custom.generation, .trust_digest = custom.digest, .policy = policy } },
        .raw_keys => |pins| .{ .raw_key = .{ .pins = pins } },
        // The pinned leaf keys are the trust's own: there is no policy to apply.
        .leaf_keys => |pins| if (policy.transparency != null) error.InvalidOptions else .{ .leaf_key = .{ .pins = pins } },
    };
}

pub fn deinit(session: *Session) void {
    session.conn.deinit();
    session.* = undefined;
}

/// Negotiated parameters; null once the session failed. What was returned before stays valid until
/// `deinit`.
pub fn info(session: *const Session) ?Connection.Info {
    return session.conn.info();
}

/// The peer's leaf certificate (DER) as the handshake, or a server's latest post-handshake
/// answer, proved it; see `Connection.peerLeaf`.
pub fn peerLeaf(session: *const Session) ?[]const u8 {
    return session.conn.peerLeaf();
}

/// The certificates the peer presented and the path its verification accepted; see
/// `Connection.peerChain`.
pub fn peerChain(session: *const Session) ?@import("handshake/PeerChain.zig").View {
    return session.conn.peerChain();
}

/// Why the connection ended and the alerts that crossed it, after a failure or a close.
pub fn diagnostics(session: *const Session) Diagnostics {
    const seen = session.conn.diagnostics();
    return .{
        .reason = seen.reason,
        .alert_sent = seen.alert_sent,
        .alert_received = seen.alert_received,
        .alert_unsent = seen.alert_unsent,
        .certificate_requested = session.conn.certificateRequested(),
        .verification = verification: {
            const code = session.verification_code.load(.acquire);
            if (code == .none) break :verification null;
            break :verification @errorCast(@errorFromInt(@backingInt(code)));
        },
    };
}

/// Whether the peer ended its writing with close_notify. Under `eof = .allow` a bare transport
/// end is also `EndOfStream`; this tells a caller whose framing cannot detect truncation (an
/// HTTP body that runs to the close) whether the end was authenticated.
pub fn closeNotified(session: *const Session) bool {
    return session.conn.readClosed();
}

/// The first failure behind a `ReadFailed` or `WriteFailed` from the reader or the writer. A call
/// canceled with the session left whole is `Canceled` here only until something fails; a canceled
/// transport write ends the writing, and is a failure as any other. Where the reading and the
/// writing failed each of its own cause, `readEnd` and `writeEnd` state both.
pub fn failure(session: *const Session) ?anyerror {
    if (noted(&session.failure_code)) |err| return err;
    return if (session.paused.load(.acquire) == .canceled) error.Canceled else null;
}

/// An error as its integer, for an atomic cell; zero for none.
const Code = enum(u16) { none = 0, _ };

fn noted(cell: *const aegis.Atomic(Code)) ?anyerror {
    const code = cell.load(.acquire);
    return if (code == .none) null else @errorFromInt(@backingInt(code));
}

const Paused = enum(u8) { never, canceled };

/// Notes a cancel that left the session whole.
fn notePause(session: *Session) void {
    session.paused.store(.canceled, .release);
}

/// What a failure ended: the reading, the writing, or the connection and so both.
const Ended = enum { reading, writing, both };

/// Keeps the first failure, of the session and of what it ended; a later one does not replace it.
fn noteFailure(session: *Session, ended: Ended, err: anyerror) void {
    const code: Code = @fromBackingInt(@intFromError(err));
    if (ended != .writing) _ = session.read_failure_code.cmpxchgStrong(.none, code, .acq_rel, .acquire);
    if (ended != .reading) _ = session.write_failure_code.cmpxchgStrong(.none, code, .acq_rel, .acquire);
    _ = session.failure_code.cmpxchgStrong(.none, code, .acq_rel, .acquire);
}

/// RFC 5705/8446 keying material; see `Connection.exportKeyingMaterial`.
pub fn exportKeyingMaterial(session: *const Session, out: []u8, label: []const u8, context: ?[]const u8) Connection.ExportError!void {
    return session.conn.exportKeyingMaterial(out, label, context);
}

/// Names the `Io` later reads and writes use for entropy and the clock, for a session that
/// outlives the task that opened it. The session itself stays where it is.
pub fn rebind(session: *Session, io: std.Io) void {
    session.io = io;
}

/// The session's plaintext reader as an end that states its cause, for a layer above that takes
/// ends: why the reading failed, whatever ended the writing.
pub fn readEnd(session: *Session) aegis.io.ReadEnd {
    return .init(&session.reader_interface, session, readCause);
}

/// The session's plaintext writer as an end that states its cause: why the writing failed,
/// whatever ended the reading.
pub fn writeEnd(session: *Session) aegis.io.WriteEnd {
    return .init(&session.writer_interface, session, writeCause);
}

fn readCause(context: *const anyopaque) ?anyerror {
    const session: *const Session = @ptrCast(@alignCast(context));
    return session.causeIn(&session.read_failure_code);
}

fn writeCause(context: *const anyopaque) ?anyerror {
    const session: *const Session = @ptrCast(@alignCast(context));
    return session.causeIn(&session.write_failure_code);
}

/// The failure `half` holds; without one the half goes on, and what stopped it was a cancel.
fn causeIn(session: *const Session, half: *const aegis.Atomic(Code)) ?anyerror {
    if (noted(half)) |err| return err;
    return if (session.paused.load(.acquire) == .canceled) error.Canceled else session.failure();
}

pub fn reader(session: *Session) *std.Io.Reader {
    return &session.reader_interface;
}

pub fn writer(session: *Session) *std.Io.Writer {
    return &session.writer_interface;
}

// ---------------------------------------------------------------- handshake

fn handshake(session: *Session) OpenError!void {
    @setRuntimeSafety(true);
    session.handshakeLoop() catch |err| {
        // A cancelled handshake owes the peer nothing: the engine has not failed, and the caller
        // asked for no more I/O.
        if (err == error.Canceled) return err;
        // A failed handshake leaves an alert queued; the peer is owed it, best effort.
        var held = session.writing.acquireUncancelable(session.io);
        defer held.deinit(session.io);
        if (session.pushOutput(held.value().*)) {} else |push_err| session.noteFailure(.writing, push_err);
        return err;
    };
}

fn handshakeLoop(session: *Session) OpenError!void {
    @setRuntimeSafety(true);
    // One task runs the handshake, before the session is shared: each side of the transport is
    // taken for its own step, and no other task waits for either.
    var stalls: usize = 0;
    while (session.conn.phase() == .handshaking) {
        const served = try session.serve();
        const wrote = try session.pushHandshake(false);
        if (session.conn.phase() != .handshaking) break;
        if (session.conn.request() != null) continue;
        var reading = session.reading.acquireUncancelable(session.io);
        defer reading.deinit(session.io);
        const input = reading.value().*;
        const data = input.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => {
                session.conn.receiveEof() catch |eof_err| return session.transportFailedWith(eof_err);
                return error.EndOfStream;
            },
            error.ReadFailed => return session.transportFailed(error.ReadFailed),
        };
        const n = try session.conn.receive(data);
        input.toss(n);
        if (n == 0 and !served and !wrote) {
            stalls += 1;
            if (stalls > 2) return error.Stalled;
        } else stalls = 0;
    }
    _ = try session.pushHandshake(true);
    // Release the handshake's scratch here, on one task, before two may share the session:
    // `info` reads what it held.
    session.conn.trim();
}

fn transportFailedWith(session: *Session, err: anyerror) error{ReadFailed} {
    session.noteFailure(.both, err);
    return error.ReadFailed;
}

/// A transport read or write that failed: the end's cause is recorded (the interface's error where
/// the end records none), and a cancel comes out as `error.Canceled`, which owes the peer nothing.
/// A failed write, canceled or not, is the last, and is reported under the write lock; a canceled
/// read took nothing, and the next goes on.
fn transportFailed(session: *Session, err: error{ ReadFailed, WriteFailed }) (@TypeOf(err) || std.Io.Cancelable) {
    const cause = switch (err) {
        error.ReadFailed => session.input_end.failure(),
        error.WriteFailed => session.output_end.failure(),
    };
    const canceled = if (cause) |c| c == error.Canceled else false;
    if (err == error.WriteFailed) {
        session.write_failed = true;
        session.noteFailure(.writing, cause orelse err);
    } else if (canceled) {
        session.notePause();
    } else session.noteFailure(.reading, cause orelse err);
    return if (canceled) error.Canceled else err;
}

/// Answers every open request. Returns whether any was answered.
fn serve(session: *Session) OpenError!bool {
    return session.serveUpTo(.waiting);
}

/// How many draws in a row a curve may refuse: P-256 refuses one in 2^32, so a source that gives
/// this many gives no random bytes.
const max_draws = 8;

/// Answers the open requests, `.at_once` as far as one that may wait on someone else: a verifier,
/// a signer or a chooser. Returns whether any was answered.
fn serveUpTo(session: *Session, most: enum { at_once, waiting }) OpenError!bool {
    @setRuntimeSafety(true);
    var answered = false;
    var refused: usize = 0;
    while (session.conn.request()) |request| {
        if (most == .at_once) switch (request.service) {
            .entropy, .time => {},
            .choose, .verify, .sign => return answered,
        };
        answered = true;
        switch (request.service) {
            .entropy => |len| {
                var bytes_owner: aegis.Secret([512]u8) = .init(undefined);
                defer bytes_owner.deinit();
                const bytes = bytes_owner.exposeMut();
                if (len > bytes.len) return error.EntropyUnavailable;
                if (session.io.randomSecure(bytes[0..len])) {
                    session.conn.provide(request.token, .{ .entropy = bytes[0..len] }) catch |err| {
                        // The draw is no scalar of the curve, and the request stays open for another.
                        refused += 1;
                        if (err != error.InvalidEntropy or refused == max_draws) return err;
                    };
                } else |err| switch (err) {
                    // Cancelled, the request stays open and the engine has not failed: no alert.
                    error.Canceled => return error.Canceled,
                    error.EntropyUnavailable => try session.conn.provide(request.token, .entropy_failed),
                }
            },
            .time => try session.conn.provide(request.token, .{ .time = switch (session.clock) {
                .real => std.Io.Clock.real.now(session.io),
                .fixed => |at| at,
            } }),
            .choose => |offer| try session.choose(request.token, &offer),
            .verify => |verify_request| try session.verify(request.token, verify_request),
            .sign => |sign_request| {
                const signer = session.signer orelse {
                    try session.conn.provide(request.token, .signing_failed);
                    continue;
                };
                var signature: [certificates.PrivateKey.max_signature]u8 = undefined;
                const len = signer.sign(signer, session.io, sign_request, &signature) catch |err| switch (err) {
                    // Cancelled, the request stays open and the engine has not failed: no alert.
                    error.Canceled => return error.Canceled,
                    error.SigningFailed => {
                        try session.conn.provide(request.token, .signing_failed);
                        continue;
                    },
                };
                // No scheme makes a signature that long: the signer's length is not one.
                if (len > signature.len) {
                    try session.conn.provide(request.token, .signing_failed);
                    continue;
                }
                try session.conn.provide(request.token, .{ .signature = signature[0..len] });
            },
        }
    }
    return answered;
}

fn choose(session: *Session, token: certificates.types.Token, offer: *const Chooser.Offer) OpenError!void {
    @setRuntimeSafety(true);
    const chooser = session.chooser orelse return session.conn.provide(token, .{ .chosen = .as_made });
    // Cancelled, the request stays open and the engine has not failed: no alert.
    const settings = switch (try chooser.choose(chooser, session.io, offer)) {
        .as_made => return session.conn.provide(token, .{ .chosen = .as_made }),
        .refused => |why| return session.conn.provide(token, .{ .chosen = .{ .refused = why } }),
        .settings => |settings| settings,
    };
    var chosen: Server.Choice.Settings = .{ .credentials = settings.credentials, .alpn = settings.alpn };
    if (settings.client) |client| {
        chosen.client = .{
            .auth = client.auth,
            .verify = clientVerify(client.trust, client.policy) catch |err| switch (err) {
                // A trust and a policy that do not go together: given as a check no server is made
                // with, so the connection answers `InvalidChoice` as for any other such settings.
                error.InvalidOptions => .{ .leaf_key = .{ .pins = &.{} } },
            },
            .certificate_authorities = client.certificate_authorities,
            .accept_delegated = client.accept_delegated,
        };
        session.trust = client.trust;
    }
    if (settings.signer) |signer| session.signer = signer;
    try session.conn.provide(token, .{ .chosen = .{ .settings = chosen } });
}

fn verify(session: *Session, token: certificates.types.Token, request: certificates.types.Request) OpenError!void {
    @setRuntimeSafety(true);
    const result: VerifyError!certificates.types.Verification = switch (session.trust) {
        // A pinned key is checked by the engine and never asks.
        .none, .raw_keys, .leaf_keys => error.Failed,
        .snapshot => |snapshot| snapshot.judge(session.gpa, request, switch (session.clock) {
            .real => .{ .real = session.io },
            .fixed => |at| .{ .fixed = at },
        }),
        .custom => |custom| custom.verify(custom, session.io, session.gpa, request),
    };
    if (result) |verified| {
        var receipt = verified;
        defer receipt.deinit();
        try session.conn.provide(token, .{ .verified = &receipt });
    } else |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        // Cancelled, the request stays open and the engine has not failed: no alert.
        if (err == error.Canceled) return error.Canceled;
        _ = session.verification_code.cmpxchgStrong(.none, @fromBackingInt(@intFromError(err)), .acq_rel, .acquire);
        const why: Connection.VerifyFailure = switch (err) {
            error.NoTrustedPath => .untrusted,
            error.InvalidValidity => .expired,
            error.Revoked => .revoked,
            error.MissingRevocation, error.InvalidRevocation, error.StaleRevocation, error.UnknownRevocation, error.UnsupportedRevocation => .bad_status,
            // A custom verifier's own refusal names no defect of the certificate.
            error.Failed => .unknown,
            else => .bad_certificate,
        };
        session.conn.provide(token, .{ .verification_failed = why }) catch |provide_err| switch (provide_err) {
            // The connection reports the rejection as its own failure.
            error.VerificationRejected => return error.VerificationRejected,
            else => return provide_err,
        };
    }
}

/// Moves the handshake's ciphertext to the transport and flushes it, when any moved or
/// `always`. Returns whether any moved.
fn pushHandshake(session: *Session, always: bool) OpenError!bool {
    var writing = session.writing.acquireUncancelable(session.io);
    defer writing.deinit(session.io);
    const output = writing.value().*;
    const wrote = try session.flushOutput(output);
    if (wrote or always) try session.flushTransport(output);
    return wrote;
}

/// Moves committed ciphertext to the transport writer. Returns whether any moved.
fn flushOutput(session: *Session, output: *std.Io.Writer) OpenError!bool {
    @setRuntimeSafety(true);
    if (session.write_failed) return error.WriteFailed;
    const pending = session.conn.output();
    if (pending.len == 0) return false;
    output.writeAll(pending) catch return session.transportFailed(error.WriteFailed);
    session.conn.acknowledge(pending.len);
    return true;
}

/// Flushes the transport writer.
fn flushTransport(session: *Session, output: *std.Io.Writer) OpenError!void {
    if (session.write_failed) return error.WriteFailed;
    output.flush() catch return session.transportFailed(error.WriteFailed);
}

/// Moves committed ciphertext to the transport and flushes it.
fn pushOutput(session: *Session, output: *std.Io.Writer) OpenError!void {
    @setRuntimeSafety(true);
    if (try session.flushOutput(output)) try session.flushTransport(output);
}

/// What the read half owes the peer, written by the reading task when the write lock is free;
/// when the writing task holds it, that task writes it (`releaseWrite`). A write that failed, now
/// or before, has its cause recorded: what is owed can go nowhere, and the read goes on.
fn pushOwed(session: *Session) std.Io.Cancelable!void {
    @setRuntimeSafety(true);
    var held = session.writing.tryAcquire() orelse return;
    defer session.releaseWrite(&held);
    if (session.write_failed) return;
    session.pushOutput(held.value().*) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => session.noteFailure(.writing, err),
    };
}

/// Lets the write lock go, then takes it back for what the read half came to owe while it was
/// held: the reader found it held and left it. A connection that failed under the lock sealed its
/// alert there, the write's own failure or the reader's: the peer is given it first, best effort.
fn releaseWrite(session: *Session, held: *@TypeOf(session.writing).Guard) void {
    if (session.conn.phase() == .failed and !session.write_failed) {
        session.pushOutput(held.value().*) catch |err| session.noteFailure(.writing, err);
    }
    held.deinit(session.io);
    while (session.conn.owes()) {
        var again = session.writing.tryAcquire() orelse return;
        const pushed = session.pushOutput(again.value().*);
        again.deinit(session.io);
        pushed catch |err| return session.noteFailure(.writing, err);
    }
}

// ---------------------------------------------------------------- reading

const reader_vtable: std.Io.Reader.VTable = .{ .stream = readerStream };

fn fromReader(r: *std.Io.Reader) *Session {
    return @alignCast(@fieldParentPtr("reader_interface", r)); // the interface is a field of a Session, aligned for the Session
}

fn readerStream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
    const session = fromReader(r);
    var held = session.reading.acquire(session.io) catch |err| switch (err) {
        error.Canceled => {
            session.notePause();
            return error.ReadFailed;
        },
    };
    defer held.deinit(session.io);
    const view = session.plaintext(held.value().*) catch |err| switch (err) {
        error.EndOfStream => return error.EndOfStream,
        error.Canceled => {
            session.notePause();
            return error.ReadFailed;
        },
        else => return error.ReadFailed,
    };
    const n = limit.minInt(view.len);
    const written = try w.write(view[0..n]);
    session.conn.consume(written);
    return written;
}

/// Blocks until plaintext is available; a clean close is `EndOfStream`.
fn plaintext(session: *Session, input: *std.Io.Reader) (ReadError || OpenError)![]const u8 {
    @setRuntimeSafety(true);
    while (true) {
        const view = session.conn.readable();
        if (view.len != 0) return view;
        try session.readMore(input);
    }
}

/// Waits for the transport's next bytes and takes them into the connection, answering what they
/// ask and pushing what they owe the peer. A request an earlier read was canceled in the middle of
/// answering is answered first, for the peer may send nothing until it is. A clean close is
/// `EndOfStream`.
fn readMore(session: *Session, input: *std.Io.Reader) (ReadError || OpenError)!void {
    @setRuntimeSafety(true);
    if (session.conn.readClosed()) return error.EndOfStream;
    if (session.conn.request() != null) return session.answerPeer();
    // About to wait: an idle session holds no record or message buffers. With input here
    // already, the record it starts takes the last one's buffer over.
    if (input.bufferedLen() == 0) session.conn.trim();
    const data = input.peekGreedy(1) catch |err| switch (err) {
        error.EndOfStream => {
            if (session.eof == .allow) return error.EndOfStream;
            session.conn.receiveEof() catch |eof_err| return session.transportFailedWith(eof_err);
            return error.EndOfStream;
        },
        error.ReadFailed => return session.transportFailed(error.ReadFailed),
    };
    const n = session.conn.receive(data) catch |err| return session.failRead(err);
    input.toss(n);
    return session.answerPeer();
}

/// Answers what the connection asks and pushes what the read half owes the peer.
fn answerPeer(session: *Session) (ReadError || OpenError)!void {
    @setRuntimeSafety(true);
    _ = session.serve() catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return session.failRead(err),
    };
    // A KeyUpdate, a post-handshake answer or a warning the read owes the peer.
    if (session.conn.owes()) try session.pushOwed();
}

/// A read that ends the connection: its cause is recorded, and the peer sent the fatal alert it
/// owes.
fn failRead(session: *Session, err: anyerror) error{ReadFailed} {
    session.noteFailure(.both, err);
    session.pushOwed() catch |push_err| session.noteFailure(.writing, push_err);
    return error.ReadFailed;
}

/// What `takeArrived` found the session to be.
pub const Arrived = enum {
    /// Open, with nothing for `reader()`. The start of a record may be here, or a request whose
    /// answer waits on a signer or a verifier: the next read goes on with it.
    open,
    /// Open, with plaintext waiting for `reader()`. What came after it has not been looked at.
    plaintext,
    /// The peer ended its writing with close_notify.
    closed,
    /// The session failed, now or before; `failure` has the cause.
    failed,
};

/// Takes in, as the reading task, what the transport's reader already holds in its buffer, and
/// says how that leaves the session: for one kept idle, whose peer may have closed it meanwhile.
/// Tickets, key updates and alerts are handled as a read handles them, and plaintext is kept for
/// `reader()`. It never waits. The transport is not read: a caller that knows it has bytes reads
/// them into its reader's buffer first, and again until it has none. Nor is it written: what the
/// peer is owed goes out with the next write or read. `failed` leaves the alert unsent: fine for a
/// connection that is closed next. While another task reads, nothing is taken. `Canceled` leaves
/// the session as it was.
pub fn takeArrived(session: *Session) std.Io.Cancelable!Arrived {
    @setRuntimeSafety(true);
    var held = session.reading.tryAcquire() orelse return session.standing();
    defer held.deinit(session.io);
    const input = held.value().*;
    while (true) {
        if (session.reader_interface.bufferedLen() != 0 or session.conn.readable().len != 0) return .plaintext;
        if (session.standing() != .open) return session.standing();
        _ = session.serveUpTo(.at_once) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                session.noteFailure(.both, err);
                return .failed;
            },
        };
        const arrived = input.buffered();
        const n = session.conn.receive(arrived) catch |err| switch (session.standing()) {
            // The request just answered let a close_notify behind it through.
            .closed => return .closed,
            else => {
                session.noteFailure(.both, err);
                return .failed;
            },
        };
        input.toss(n);
        if (n != 0 or session.conn.readable().len != 0) continue;
        if (session.standing() == .open) session.conn.trim();
        return session.standing();
    }
}

/// How the session stands, its unread plaintext aside.
fn standing(session: *const Session) Arrived {
    if (session.conn.phase() == .failed) return .failed;
    return if (session.conn.readClosed()) .closed else .open;
}

pub const AwaitError = ReadError || std.Io.Cancelable || error{
    /// The session keeps no post-handshake authentication.
    PostAuthUnavailable,
    /// Plaintext came ahead of the answer and the reader's buffer is full: read it, then wait
    /// again.
    ReadBufferFull,
};

/// Reads, as the reading task, until the answer to request `number` (`requestCertificate`) is
/// checked, and returns the outcome: for a server whose peer sends nothing more until it is
/// answered, as an HTTP/1.1 client waiting for its response. Plaintext that comes first is kept
/// in the reader's buffer for `reader()`, as far as it holds. A refused answer ends the session
/// (`ReadFailed`, its cause in `failure`). Cancelled waiting for the read lock or for entropy, it
/// is `Canceled` and the session stays as it was; a transport read canceled is `Canceled` too
/// (its end says so), and any other failed transport read is `ReadFailed`, its cause in `failure`.
pub fn awaitCertificate(session: *Session, number: u64) AwaitError!Connection.PostAuthOutcome {
    @setRuntimeSafety(true);
    var held = try session.reading.acquire(session.io);
    defer held.deinit(session.io);
    while (true) {
        const outcome = session.conn.postAuthentication() orelse {
            if (session.conn.phase() == .failed) return error.ReadFailed;
            return error.PostAuthUnavailable;
        };
        if (outcome.generation >= number) return outcome;
        const view = session.conn.readable();
        if (view.len == 0) {
            session.readMore(held.value().*) catch |err| return switch (err) {
                error.EndOfStream => error.EndOfStream,
                error.Canceled => error.Canceled,
                else => error.ReadFailed,
            };
            continue;
        }
        const r = &session.reader_interface;
        if (r.end == r.buffer.len and r.seek != 0) {
            const kept = r.end - r.seek;
            @memmove(r.buffer[0..kept], r.buffer[r.seek..r.end]);
            r.seek = 0;
            r.end = kept;
        }
        const n = @min(view.len, r.buffer.len - r.end);
        if (n == 0) return error.ReadBufferFull;
        @memcpy(r.buffer[r.end..][0..n], view[0..n]);
        r.end += n;
        session.conn.consume(n);
    }
}

// ---------------------------------------------------------------- writing

const writer_vtable: std.Io.Writer.VTable = .{ .drain = writerDrain, .flush = writerFlush };

fn fromWriter(w: *std.Io.Writer) *Session {
    return @alignCast(@fieldParentPtr("writer_interface", w)); // the interface is a field of a Session, aligned for the Session
}

fn writerDrain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
    const session = fromWriter(w);
    var held = session.writing.acquire(session.io) catch |err| switch (err) {
        error.Canceled => {
            session.notePause();
            return error.WriteFailed;
        },
    };
    defer session.releaseWrite(&held);
    const output = held.value().*;
    const last = data[data.len - 1];
    if (data.len == 1 and splat == 1 and last.len < w.buffer.len) {
        // A piece the buffer has no room for: its start fills the buffer, which goes out as one
        // record, and its rest waits in the buffer.
        const n = @min(last.len, w.buffer.len - w.end);
        @memcpy(w.buffer[w.end..][0..n], last[0..n]);
        session.sendAll(output, w.buffer[0 .. w.end + n]) catch return error.WriteFailed;
        w.end = last.len - n;
        @memcpy(w.buffer[0..w.end], last[n..]);
        return last.len;
    }
    session.sendAll(output, w.buffer[0..w.end]) catch return error.WriteFailed;
    w.end = 0;
    if (data.len == 1 and splat == 1) {
        session.sendAll(output, last) catch return error.WriteFailed;
        return last.len;
    }
    // Several slices share records, in the buffer just emptied or, where that is shorter, here.
    var short_owner: aegis.Secret([1024]u8) = .init(undefined);
    defer short_owner.deinit();
    const short: []u8 = short_owner.exposeMut();
    var pieces: Pieces = .{ .session = session, .output = output, .buffer = if (w.buffer.len > short.len) w.buffer else short };
    return pieces.sendSplat(data, splat) catch error.WriteFailed;
}

/// The slices of one write, gathered so that short ones share a record.
const Pieces = struct {
    session: *Session,
    output: *std.Io.Writer,
    /// What is gathered, `buffer[0..len]`; sent whenever it is full.
    buffer: []u8,
    len: usize = 0,

    /// Sends `data`, its last slice `splat` times; returns its length.
    fn sendSplat(self: *Pieces, data: []const []const u8, splat: usize) !usize {
        @setRuntimeSafety(true);
        var sent: usize = 0;
        for (data[0 .. data.len - 1]) |slice| {
            try self.add(slice);
            sent += slice.len;
        }
        const last = data[data.len - 1];
        switch (last.len) {
            0 => {},
            1 => try self.repeat(last[0], splat),
            else => for (0..splat) |_| try self.add(last),
        }
        try self.send();
        return sent + last.len * splat;
    }

    fn add(self: *Pieces, bytes: []const u8) !void {
        @setRuntimeSafety(true);
        var rest = bytes;
        while (rest.len != 0) {
            // What would fill the buffer by itself is sealed where it lies.
            if (self.len == 0 and rest.len >= self.buffer.len) return self.session.sendAll(self.output, rest);
            const n = @min(rest.len, self.buffer.len - self.len);
            @memcpy(self.buffer[self.len..][0..n], rest[0..n]);
            try self.took(n);
            rest = rest[n..];
        }
    }

    fn repeat(self: *Pieces, byte: u8, count: usize) !void {
        @setRuntimeSafety(true);
        var left = count;
        while (left != 0) {
            const n = @min(left, self.buffer.len - self.len);
            @memset(self.buffer[self.len..][0..n], byte);
            try self.took(n);
            left -= n;
        }
    }

    /// Counts `n` more bytes gathered, and sends them all once the buffer is full.
    fn took(self: *Pieces, n: usize) !void {
        self.len += n;
        if (self.len == self.buffer.len) try self.send();
    }

    fn send(self: *Pieces) !void {
        try self.session.sendAll(self.output, self.buffer[0..self.len]);
        self.len = 0;
    }
};

fn writerFlush(w: *std.Io.Writer) std.Io.Writer.Error!void {
    const session = fromWriter(w);
    var held = session.writing.acquire(session.io) catch |err| switch (err) {
        error.Canceled => {
            session.notePause();
            return error.WriteFailed;
        },
    };
    defer session.releaseWrite(&held);
    return session.flushLocked(held.value().*);
}

fn flushLocked(session: *Session, output: *std.Io.Writer) std.Io.Writer.Error!void {
    const w = &session.writer_interface;
    session.sendAll(output, w.buffer[0..w.end]) catch return error.WriteFailed;
    w.end = 0;
    _ = session.flushOutput(output) catch |err| {
        session.noteFailure(.writing, err);
        return error.WriteFailed;
    };
    session.flushTransport(output) catch return error.WriteFailed;
    // Idle until the next write: no output buffer held.
    session.conn.trimOutput();
}

fn sendAll(session: *Session, output: *std.Io.Writer, bytes: []const u8) !void {
    @setRuntimeSafety(true);
    if (session.write_failed) return error.WriteFailed;
    var rest = bytes;
    while (rest.len != 0) {
        const n = session.conn.send(rest) catch |err| {
            session.noteFailure(if (session.conn.phase() == .failed) .both else .writing, err);
            return err;
        };
        if (n == 0) {
            // The output backlog is full: move it to the transport first.
            if (!try session.flushOutput(output)) return error.Stalled;
            continue;
        }
        rest = rest[n..];
    }
    _ = try session.flushOutput(output);
}

pub const RequestError = Connection.RequestError || OpenError || std.Io.Writer.Error || std.Io.Cancelable;

/// Asks the client for a certificate after the handshake, as the writing task: the request
/// goes out now, after what was written so far. Returns the generation its answer completes;
/// the reading task takes the answer and asks for its verification, and `postAuthentication`
/// reaches that generation once it is checked. Gate what the request was made for on it.
pub fn requestCertificate(session: *Session) RequestError!u64 {
    var held = try session.writing.acquire(session.io);
    defer session.releaseWrite(&held);
    const output = held.value().*;
    try session.flushLocked(output);
    const number = try session.conn.requestCertificate();
    _ = try session.flushOutput(output);
    try session.flushTransport(output);
    return number;
}

/// The post-handshake authentications completed and the last one's verdict; null when the
/// session keeps none. From either task.
pub fn postAuthentication(session: *const Session) ?Connection.PostAuthOutcome {
    return session.conn.postAuthentication();
}

pub const FinishError = std.Io.Writer.Error || Connection.FinishError || OpenError || std.Io.Cancelable;

pub const KeyUpdateError = Connection.SendError || OpenError || std.Io.Writer.Error || std.Io.Cancelable;

/// New write keys, as the writing task, after what was written so far; with `request_peer` the
/// peer is asked for new keys of its own too. TLS 1.3 only (`NoKeyUpdate` in TLS 1.2).
pub fn keyUpdate(session: *Session, request_peer: bool) KeyUpdateError!void {
    var held = try session.writing.acquire(session.io);
    defer session.releaseWrite(&held);
    const output = held.value().*;
    try session.flushLocked(output);
    try session.conn.keyUpdate(request_peer);
    _ = try session.flushOutput(output);
    try session.flushTransport(output);
}

/// Sends close_notify and flushes, as the writing task. Reading may continue until the peer
/// closes too.
pub fn finish(session: *Session) FinishError!void {
    var held = try session.writing.acquire(session.io);
    defer session.releaseWrite(&held);
    const output = held.value().*;
    try session.flushLocked(output);
    try session.conn.finish();
    _ = try session.flushOutput(output);
    try session.flushTransport(output);
}

test {
    _ = @import("Session_test.zig");
    _ = @import("Duplex_test.zig");
}
