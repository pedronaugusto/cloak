//! The TLS 1.3 server handshake. Like the client it takes whole handshake messages with their
//! epoch and record alignment and queues messages, traffic secrets and requests for the
//! services it never performs itself: entropy, time, client verification and, for a key cloak
//! does not hold, signing. A key it holds signs inside the machine. Policy
//! lives in `Options`; the checked state table, transcript and key schedule are the same ones
//! the client uses.
const std = @import("std");
const bound = @import("../../limit.zig");
const Der = @import("../../wire/Der.zig");
const aegis = @import("aegis");
const work = @import("../../crypto/work.zig");
const certificates = @import("../../certificates.zig");
const types = certificates.types;
const suites = @import("../crypto/Suite.zig");
const Suite13 = suites.Suite13;
const Suite = suites.Suite;
const Version = suites.Version;
const Labels = @import("../crypto/Labels.zig");
const Exchange = @import("../crypto/Exchange.zig");
const Group = @import("../crypto/Group.zig").Group;
const Client = @import("Client.zig");
const PostAuth = @import("PostAuth.zig");
const ClientHello = @import("ClientHello.zig");
const Flight = @import("Flight.zig");
const Hello = @import("Hello.zig");
const Messages = @import("Messages.zig");
const PeerChain = @import("PeerChain.zig");
const Exporter = @import("Exporter.zig");
const Possession = @import("Possession.zig");
const Delegation = @import("Delegation.zig");
const transparency = @import("../../verify/transparency.zig");
const Schedule = @import("Schedule.zig");
const State = @import("State.zig");
const Transcripts = @import("Transcripts.zig");
const Messages12 = @import("Messages12.zig");
const Server12 = @import("Server12.zig");
const Ticket = @import("../resumption/Ticket.zig");
const ReplayGuard = @import("../resumption/ReplayGuard.zig");
const Terms = @import("Terms.zig");
const Ech = @import("Ech.zig");
const Compression = @import("Compression.zig");
const Psk = @import("Psk.zig");
const Authorities = @import("Authorities.zig");
const Hpke = @import("../crypto/Hpke.zig");
/// What a client offers, for `Options.choose`.
pub const Offer = @import("Offer.zig");

pub const Epoch = Flight.Epoch;
pub const Emit = Flight.Emit;
pub const Traffic = Flight.Traffic;
pub const Need = Client.Need;
pub const SignRequest = Client.SignRequest;
pub const Verify = Client.Verify;
pub const Limits = Client.Limits;
pub const KeyLog = Client.KeyLog;
pub const Auth = State.Auth;
pub const TicketKeys = @import("../resumption/TicketKeys.zig");

/// A certificate chain the server can present, or a raw public key (RFC 7250, TLS 1.3, for a
/// client that asks for one), and the names it answers for.
pub const Credential = struct {
    identity: certificates.Identity,
    /// Server names this identity answers for: exact, or `*.` plus a domain for one label.
    /// An identity without names answers for any name.
    names: []const []const u8 = &.{},
    /// A delegated credential of the identity's certificate (RFC 9345, role `server`), sent to a
    /// TLS 1.3 client that takes it while it is valid; its key then signs CertificateVerify and
    /// the certificate's key is not used. Retained with the identity.
    delegated: ?Delegation.Credential = null,
    /// The credential signs only through `delegated`, never with the certificate's key: RFC
    /// 9345's server that does not hold that key (its owner issues the short-lived credential).
    /// It is offered only to a TLS 1.3 client that takes its delegated credential while it is
    /// valid, and passed over otherwise; it needs no signer. Requires `delegated`.
    delegated_only: bool = false,
    /// The certificate's SignedCertificateTimestampList (RFC 6962 section 3.3), borrowed: SCTs
    /// logs issued for it as it is, sent to a client that asks (TLS 1.3 in the leaf's entry, TLS
    /// 1.2 in the ServerHello). SCTs embedded in the certificate need nothing here. At most
    /// `max_scts` bytes.
    scts: []const u8 = "",
    /// The certificate's OCSPResponse, DER, borrowed: its stapled status (RFC 6066 section 8),
    /// sent to a client that asks (TLS 1.3 in the leaf's entry, TLS 1.2 as a CertificateStatus).
    /// The caller fetches and refreshes it; cloak checks only that it is an OCSPResponse. At most
    /// `max_ocsp` bytes.
    ocsp: []const u8 = "",
    /// The signature schemes the identity's key signs under, in this server's order, borrowed: a
    /// key held where only some may be used (a module, a policy), or an order other than cloak's.
    /// Empty: every scheme the key can make, in cloak's order. A scheme the key or the version
    /// cannot make is passed over, so one list serves TLS 1.3 and 1.2; it restricts and reorders
    /// cloak's schemes and never adds one. A delegated credential signs under its own. At most
    /// `max_schemes`.
    schemes: []const Hello.SignatureScheme = &.{},
    /// Chosen only when the client's certificate_authorities names an issuer in the chain
    /// (BoringSSL's must-match-issuer): a credential for clients that ask for its authority
    /// alone, never a fallback. With none to choose, `NoMatchingIssuer`.
    must_match_issuer: bool = false,
    pub const max_scts = Hello.max_scts;
    pub const max_schemes = Possession.max_schemes;
    pub const max_ocsp = 16 * 1024;
};

/// Whether `der` reads as an OCSPResponse: a SEQUENCE starting with its responseStatus
/// (RFC 6960 section 4.2.1). The client's verifier judges the rest.
fn ocspResponse(der: []const u8) bool {
    const outer = Der.single(der, 0x30) catch return false;
    var r = outer.reader();
    _ = r.expect(0x0a) catch return false;
    return true;
}

pub const Options = struct {
    /// Suites of both versions in the server's order of preference.
    suites: []const Suite = Suite.default,
    /// The lowest and highest versions accepted; TLS 1.3 is preferred whenever the client offers it.
    min_version: Version = .tls12,
    max_version: Version = .tls13,
    /// Groups in the server's order of preference.
    groups: []const Group = Group.default,
    /// Application protocols in the server's order of preference. When set and the client offers
    /// some, one must match.
    alpn: []const []const u8 = &.{},
    /// Fail when the client offers no protocol at all.
    require_alpn: bool = false,
    require_hybrid: bool = false,
    /// The client authenticates with ML-DSA (`Hello.Options.require_pq_auth`): it needs a
    /// required, verified client certificate, and TLS 1.3.
    require_pq_auth: bool = false,
    /// The signature schemes this server takes from a client's CertificateVerify, in its order
    /// (`Hello.peerSchemes`), borrowed; empty for cloak's. At most `Hello.max_peer_schemes`.
    peer_schemes: []const Hello.SignatureScheme = &.{},
    /// Set by the carrier: `Connection` is a stream, `quic.Handshake` QUIC, `dtls.Datagram` a datagram.
    transport: suites.Transport = .stream,
    /// The server's QUIC transport parameters.
    parameters: []const u8 = "",
    /// In the server's order: a client is answered by the first answering its name that it can
    /// take (`chooseCredential`), any credential answering a name none matches. None only with
    /// `external_psk`: such a server authenticates by provisioned keys alone.
    credentials: []const Credential,
    /// What to do with a server name no credential answers for.
    unknown_name: enum { first, reject } = .first,
    client_auth: Auth = .none,
    /// How a presented client chain is checked; `none` accepts any chain unauthenticated.
    client_verify: Verify = .none,
    /// certificate_authorities (RFC 8446 section 4.2.4; TLS 1.2's field, RFC 5246 section 7.4.4):
    /// the DER Names of the anchors `client_verify` trusts that every CertificateRequest names, a
    /// client's preference among its credentials; borrowed. None by default; at most
    /// `Authorities.max_bytes` on the wire.
    certificate_authorities: []const []const u8 = &.{},
    /// The CertificateRequest takes a client's delegated credential (RFC 9345 section 4.1.2):
    /// TLS 1.3, with full verification of the client's chain. Its key signs under the schemes of
    /// `delegated_credentials.schemes` that `peer_schemes` names; one that names none is refused.
    accept_delegated: bool = false,
    /// Session tickets: issued after each TLS 1.3 handshake and resumed from (PSK-DHE). The
    /// ring is shared, and must outlive the connections using it.
    tickets: ?*TicketKeys = null,
    /// TLS 1.2 session tickets too (RFC 5077), from the same ring. An abbreviated TLS 1.2
    /// handshake reuses the session's master secret with no new key exchange: off unless asked.
    tls12_tickets: bool = false,
    /// QUIC early data (RFC 9001 section 4.6): tickets that permit it, and a caller asked about each
    /// client's (`Terms.EarlyOffer`). None is taken without it. With `tickets`.
    early_data: ?EarlyData = null,
    /// Ask for a client certificate after the handshake when the client offers it (RFC 8446
    /// section 4.6.2), checked by `client_verify`; TLS 1.3 over a stream only.
    post_handshake_auth: bool = false,
    /// Encrypted Client Hello (RFC 9849, shared mode): the configs this server decrypts with,
    /// at most `Ech.max_keys`, their handles borrowed for the life of the connection. A client whose ECH does
    /// not decrypt is answered with the configs marked `retry`.
    ech_keys: []const Ech.Key = &.{},
    /// Certificate encoders (RFC 8879), in the server's order of preference: the first whose
    /// algorithm the client lists compresses the Certificate, when that makes it smaller.
    certificate_compression: []const *Compression.Codec = &.{},
    /// Provisioned keys, looked up by the identity a client offers, for the version negotiated:
    /// TLS 1.3 PSK-DHE, tried before tickets; TLS 1.2 plain PSK when a PSK suite is listed and
    /// chosen. A client that proves one is authenticated by it, with no certificate either way,
    /// and is issued no tickets.
    external_psk: ?*Psk.Lookup = null,
    /// DTLS: connection_id (RFC 9146), answered when a client offers it. Null answers none;
    /// otherwise the connection ID this server receives records with, borrowed; empty: it sends
    /// with the client's but takes none.
    connection_id: ?[]const u8 = null,
    /// DTLS: the SRTP profiles accepted (RFC 5764), in preference order: the first the client
    /// offered is chosen. None answers no use_srtp.
    srtp: []const Hello.Srtp = &.{},
    /// record_size_limit (RFC 8449), answered to a client that sends one: the most a protected
    /// record sent to this server may carry (64 to 2^14 + 1). Null names the version's maximum.
    record_size_limit: ?u16 = null,
    limits: Limits = .{},
    key_log: ?*KeyLog = null,
    /// Keep the client's leaf certificate for `peerLeaf` (RFC 8705's certificate-bound access
    /// tokens): a copy the connection holds until `deinit`, replaced by a post-handshake answer
    /// that proves another. Off, a connection keeps none and `peerLeaf` is null.
    keep_peer_leaf: bool = false,
    /// Keep the certificates the client presents and the path its verification accepted for
    /// `peerChain`: a copy the connection holds until `deinit`, replaced by a post-handshake answer
    /// that proves another. Off, a connection keeps none and `peerChain` is null.
    keep_peer_chain: bool = false,
    /// Ask the caller what to answer the client with once its hello is read (`Service.choose`), before
    /// anything is negotiated. `credentials` may then be empty, for a server that always chooses them.
    choose: bool = false,
    generation: types.ConnectionGeneration = .fromRaw(0),
};

/// What a server takes early data by.
pub const EarlyData = struct {
    /// Admits each first message once. Shared by the handshakes of every connection, and outlives them.
    guard: *ReplayGuard,
    /// What this server promises the clients of its tickets, for its caller to compare with what it
    /// promises when one comes back: sealed in each ticket. Borrowed; at most `Ticket.max_remembered`
    /// bytes.
    remembered: []const u8,
};

/// What a server that read a client's offer answers with (`Options.choose`).
pub const Choice = union(enum) {
    /// The options the connection was made with.
    as_made,
    settings: Settings,
    /// No handshake: the client is sent this alert.
    refused: Refusal,

    /// Settings in place of the options', each where it is given; the others stay. Together they must
    /// be options a server could be made with, or the handshake ends with `InvalidChoice`. The
    /// identities are retained; what else the settings lend (names, SCTs, staples, schemes,
    /// protocols, pins, evidence) is borrowed for the life of the connection, as the options' is.
    pub const Settings = struct {
        credentials: ?[]const Credential = null,
        alpn: ?[]const []const u8 = null,
        client: ?ClientPolicy = null,
    };

    /// Whether a client certificate is asked for and how it is checked: `Options.client_auth`,
    /// `client_verify`, `certificate_authorities` and `accept_delegated`, all four replaced.
    pub const ClientPolicy = struct {
        auth: Auth,
        verify: Verify = .none,
        certificate_authorities: []const []const u8 = &.{},
        accept_delegated: bool = false,
    };

    /// Why no handshake follows, by the alert that says it (RFC 8446 section 6.2).
    pub const Refusal = enum { unrecognized_name, handshake_failure, no_application_protocol, access_denied, internal_error };
};

pub const Info = Client.Info;

/// Tickets sent after each handshake.
pub const tickets_per_handshake = 2;
/// Entropy each ticket draws: its sealing salt and its age obfuscator.
pub const ticket_entropy = Ticket.salt_length + 4;

pub const InitError = Hello.ValidateError || std.mem.Allocator.Error || error{InvalidOptions};
pub const Error = Client.Error || Flight.Error || ClientHello.ParseError || error{
    NoSharedGroup,
    NoSharedSuite,
    NoSignatureScheme,
    UnrecognizedName,
    CertificateRequired,
    UnexpectedCookie,
};

const Server = @This();

gpa: std.mem.Allocator,
options: Options,
state: State.State,
need_now: Need = .none,
/// The caller chose what this client is answered with (`Options.choose`): it is asked once.
chosen: bool = false,
/// What follows once the client's QUIC transport parameters are accepted and its early data is
/// decided on.
deferred: Need = .none,
parameters_accepted: bool = false,
post: ?Emit = null,
held: []u8 = &.{},
scratch: ?*Scratch = null,
suite: ?Suite13 = null,
group: ?Group = null,
alpn: []const u8 = "",
/// DTLS: the SRTP profile chosen.
srtp: ?Hello.Srtp = null,
/// The credential the client is answered with: its index in `options.credentials`; null until
/// one is chosen, and in a handshake a ticket or provisioned key authenticates.
credential: ?u8 = null,
scheme: Hello.SignatureScheme = .ed25519,
keys: ?Keys = null,
/// The client's QUIC transport parameters, owned; freed at deinit.
peer_parameters: []u8 = &.{},
now: ?std.Io.Timestamp = null,
authenticated: bool = false,
/// The index of the pin the client's raw public key matched (RFC 7250).
pin: ?u16 = null,
/// The scheme the client signed its CertificateVerify under.
peer_scheme: ?Hello.SignatureScheme = null,
/// The chosen credential's delegated credential is sent and signs (RFC 9345).
delegating: bool = false,
/// The server proved a raw public key (RFC 7250) in this session's full handshake, this one's or
/// the resumed one's: what its tickets keep and a resumption answers server_certificate_type with.
session_raw: bool = false,
/// The chosen credential's SCTs go to a client that asked for them (RFC 6962).
sends_scts: bool = false,
/// Post-handshake authentication, kept from the client's Finished when the client offered it and
/// the options allow it.
post_auth: ?*PostAuth = null,
/// The client proved possession with its delegated credential.
delegated_used: bool = false,
peer_certificate: bool = false,
/// What is kept of the client's certificates (`keep_peer_leaf`, `keep_peer_chain`), once its chain
/// passed and its key signed; owned, freed at deinit. Null when none was proved, for a raw key, and on
/// resumption.
peer: ?*PeerChain = null,
established: bool = false,
retried: bool = false,
/// The ClientHello is final (not answered by a retry request): the client may send nothing more
/// at the initial level.
answered: bool = false,
ccs_sent: bool = false,
app_read: ?Traffic = null,
/// The client's server name, kept for `info` when the connection is established; owned, freed at
/// deinit.
server_name_copy: []const u8 = &.{},
/// The handshake resumed a session from a ticket.
resumed: bool = false,
/// DTLS: the message_seq of the client's hello, from which DTLS 1.2 numbers both sides'
/// messages in its transcript (RFC 6347 section 4.2.2). The carrier sets it.
first_sequence: u16 = 0,
ech_accepted: bool = false,
/// The handshake uses a provisioned key: TLS 1.3 once its binder checked, TLS 1.2 once a PSK
/// suite is chosen (the key itself proves at the client's Finished).
external: bool = false,
/// The identity of the provisioned key that authenticated the client (an imported key's external
/// identity), owned; empty until one did, freed at deinit.
psk_identity: []const u8 = &.{},
/// DTLS: the first hello was answered statelessly (`resumeRetry`), so the second is also the
/// first this server sees whole: what a first hello records is recorded from it.
stateless_retry: bool = false,
// TLS 1.2.
version: suites.Version = .tls13,
suite12: ?suites.Suite12 = null,
/// TLS 1.2 secrets that outlive the handshake (the exporter needs them), allocated only for a
/// TLS 1.2 connection.
tls12: ?*Flight.Secrets12 = null,
exporter: Exporter = .{},

pub const Scratch = struct {
    /// The chosen credential's stapled OCSP status goes to a client that asked for it (RFC 6066
    /// section 8): a choice of the handshake alone.
    sends_ocsp: bool = false,
    flight: Flight = .{},
    transcripts: Transcripts = .{},
    /// A nonce, and with ECH the inner hello's, which no one else reads.
    client_random: aegis.Secret([32]u8) = .init(@splat(0)),
    session: [32]u8 = @splat(0),
    session_len: u8 = 0,
    server_name: [253]u8 = undefined,
    server_name_len: u8 = 0,
    /// TLS 1.2: the client sent ec_point_formats, so the ServerHello answers it.
    point_formats: bool = false,
    /// RFC 8449: this server's record_size_limit, answering the client's.
    record_size_answer: ?u16 = null,
    /// TLS 1.2: the client signalled secure renegotiation (RFC 5746), so the ServerHello answers it.
    renegotiation_info: bool = false,
    /// The client's key share for the chosen group.
    share: [Exchange.max_share]u8 = undefined,
    share_len: usize = 0,
    first: [32]u8 = @splat(0),
    retry_group: ?Group = null,
    chain: [Messages.max_certificates][]const u8 = undefined,
    chain_len: usize = 0,
    /// The peer's chain and its verified path, copied as the verdict came, for `peer` once its
    /// key signs.
    peer_chain: ?*PeerChain = null,
    sign_content: aegis.Secret([Messages.max_signed]u8) = .init(@splat(0)),
    sign_content_len: u8 = 0,
    /// Fresh noise for the hedged signature, when the credential's key signs here.
    sign_noise: aegis.Secret([certificates.PrivateKey.max_noise]u8) = .init(@splat(0)),
    /// The resumed session's PSK, and each ticket's salt and age obfuscator.
    psk: aegis.Secret([48]u8) = .init(@splat(0)),
    ticket_entropy: aegis.Secret([tickets_per_handshake * ticket_entropy]u8) = .init(@splat(0)),
    /// The offered identity the ServerHello selects.
    psk_index: u16 = 0,
    /// The ClientHello is held until the clock answers: tickets are opened and issued by it.
    hello_held: bool = false,
    /// The client sent psk_key_exchange_modes with PSK-DHE: tickets may be issued.
    takes_tickets: bool = false,
    /// The client-certificate policy a ticket is bound to (`ticketPolicy`), once it is asked for.
    ticket_policy: ?[32]u8 = null,
    /// The client offered early data. On a stream or in datagrams this server never accepts any: its
    /// records are skipped.
    early_offered: bool = false,
    /// QUIC: the client offered early data, this server takes some, and has not said whether it takes
    /// this client's.
    early_open: bool = false,
    /// QUIC: the early data offered goes with the ticket the handshake resumes, under its suite: what
    /// the guard judges it by, and what the ticket remembers.
    early: ?struct { claim: ReplayGuard.Claim, remembered: Ticket.Remembered } = null,
    /// QUIC: the caller wanted the early data and the guard admitted it.
    early_taken: bool = false,
    /// The client offered post_handshake_auth.
    post_auth_offered: bool = false,
    /// Seconds: when the session's tickets expire (from its full handshake), and when the
    /// client's authentication expires.
    session_expires: i64 = std.math.maxInt(i64),
    client_auth_expires: i64 = std.math.maxInt(i64),
    /// Client signature_algorithms, kept to pick the CertificateVerify scheme.
    schemes: [256]u8 = undefined,
    schemes_len: u16 = 0,
    /// The server flight is built; only the CertificateVerify signature is missing.
    signing: bool = false,
    // TLS 1.2: the server's ECDHE share and the ServerKeyExchange content it signs.
    share12: ?Exchange.Share = null,
    params12: [Messages12.max_signed]u8 = undefined,
    params12_len: u8 = 0,
    ech: EchScratch = .{},
    /// The client's compress_certificate list, when it sent one.
    compression: [255]u8 = undefined,
    compression_len: u8 = 0,
    /// DTLS: the client offered connection_id and this server answers it: the client's
    /// connection ID, which records this server sends carry.
    peer_cid: [255]u8 = undefined,
    peer_cid_len: u8 = 0,
    cid_agreed: bool = false,
    /// RFC 7250: the certificate types EncryptedExtensions answers, and whether the client's
    /// Certificate is a raw key.
    server_type: ?Hello.CertificateType = null,
    client_type: ?Hello.CertificateType = null,
    peer_raw: bool = false,
    /// RFC 9345: the client's delegated credential (in `held`) and, once checked, its key.
    delegated: ?[]const u8 = null,
    delegated_key: ?Delegation.Checked = null,
    /// The key of the peer's verified leaf, in `held`: kept from the check that it may sign, so its
    /// CertificateVerify parses nothing again. Null where no chain was verified.
    leaf_key: ?certificates.certificate.PublicKey = null,
};

/// Encrypted Client Hello on the server: whether the first hello's ECH decrypted, the HPKE
/// context a second hello opens under, and the ClientHelloInner in use.
const EchScratch = struct {
    status: enum { none, accepted, rejected } = .none,
    suite: Hpke.Suite = undefined,
    config_id: u8 = 0,
    context: ?Hpke.Context = null,
    /// The first hello's enc, when a stateless retry request opened it: the second opens under
    /// its context again.
    enc: [Hpke.enc_length]u8 = undefined,
    inner: aegis.SecretBytes = .empty,
};

fn Keyed(comptime suite: Suite13) type {
    return struct {
        const K = Schedule.Schedule(suite);
        schedule: K,
        handshake: K.Traffic,
    };
}
pub const Keys = union(Suite13) {
    aes_128_gcm_sha256: Keyed(.aes_128_gcm_sha256),
    aes_256_gcm_sha384: Keyed(.aes_256_gcm_sha384),
    chacha20_poly1305_sha256: Keyed(.chacha20_poly1305_sha256),
    aes_128_ccm_sha256: Keyed(.aes_128_ccm_sha256),
};

/// Whether `options` are ones a server can be made with, and answer a client by once the caller's
/// choice is in them (`final`): a server that asks for a choice may be made with no credential.
fn validate(options: Options, stage: enum { made, final }) InitError!void {
    @setRuntimeSafety(true);
    try Hello.validate(.{ .suites = options.suites, .min_version = options.min_version, .max_version = options.max_version, .groups = options.groups, .alpn = options.alpn, .require_alpn = options.require_alpn or options.transport == .quic, .require_hybrid = options.require_hybrid, .require_pq_auth = options.require_pq_auth, .transport = options.transport, .parameters = options.parameters, .connection_id = options.connection_id, .srtp = options.srtp, .record_size_limit = options.record_size_limit });
    // Provisioned keys may be a server's only authentication; otherwise it needs a credential.
    if (options.credentials.len > 32 or (options.credentials.len == 0 and options.external_psk == null and !(options.choose and stage == .made))) return error.InvalidOptions;
    if (options.require_pq_auth and (options.client_auth != .required or options.client_verify == .none)) return error.InvalidOptions;
    // The schemes taken from a client leave a CertificateRequest of some version it speaks
    // something to list; a handshake of a version left none ends there (`NoSignatureScheme`). A
    // request after the handshake is TLS 1.3's.
    if (options.peer_schemes.len > Hello.max_peer_schemes) return error.InvalidOptions;
    const asks = options.client_auth != .none or options.post_handshake_auth;
    if (options.peer_schemes.len != 0 and asks) {
        var taken: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
        const takes13 = @backingInt(options.max_version) >= @backingInt(Version.tls13) and Hello.peerSchemes(options.peer_schemes, Hello.verifySchemes(.{ .require_pq_auth = options.require_pq_auth }), &taken).len != 0;
        const takes12 = @backingInt(options.min_version) <= @backingInt(Version.tls12) and Hello.peerSchemes(options.peer_schemes, &Hello.schemes12_verify, &taken).len != 0;
        if (!takes13 and (!takes12 or options.post_handshake_auth)) return error.InvalidOptions;
    }
    switch (options.client_verify) {
        .raw_key, .leaf_key => |pinned| if (pinned.pins.len == 0 or pinned.pins.len > Verify.Pins.max_pins or options.client_auth == .none) return error.InvalidOptions,
        else => {},
    }
    for (options.credentials) |credential| {
        for (credential.names) |name| if (name.len == 0 or name.len > 253) return error.InvalidOptions;
        if (credential.schemes.len > Credential.max_schemes) return error.InvalidOptions;
        if (credential.delegated) |delegated| if (delegated.side() != .server or !delegated.belongsTo(credential.identity)) return error.InvalidOptions;
        if (credential.delegated_only and credential.delegated == null) return error.InvalidOptions;
        if (credential.scts.len != 0) {
            if (credential.scts.len > Credential.max_scts or credential.identity.form() != .x509) return error.InvalidOptions;
            _ = transparency.List.init(credential.scts) catch return error.InvalidOptions;
        }
        if (credential.ocsp.len != 0 and (credential.ocsp.len > Credential.max_ocsp or credential.identity.form() != .x509 or !ocspResponse(credential.ocsp))) return error.InvalidOptions;
    }
    if (options.accept_delegated and (options.client_auth == .none or options.client_verify != .full or options.max_version != .tls13)) return error.InvalidOptions;
    if (options.accept_delegated) {
        var taken: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
        if (Delegation.offered(options.peer_schemes, options.require_pq_auth, &taken).len == 0) return error.InvalidOptions;
    }
    if (asks and options.client_verify == .full and bound.none(options.client_verify.full.limits.certificates)) return error.InvalidOptions;
    if (options.limits.message < 1024 or options.limits.handshake < options.limits.message or options.limits.certificates == 0) return error.InvalidOptions;
    // The TLS 1.2 PSK suites are spoken only with provisioned keys to complete them.
    for (options.suites) |suite| if (suite.tls12()) |s12| if (s12.authentication() == .psk and options.external_psk == null) return error.InvalidOptions;
    // Each key was checked when it was made (`Ech.Key.init`).
    if (options.ech_keys.len > Ech.max_keys) return error.InvalidOptions;
    Compression.validate(options.certificate_compression, .compress) catch return error.InvalidOptions;
    // ECH is TLS 1.3: a server that cannot speak it has no use for the keys.
    if (options.ech_keys.len != 0 and options.max_version != .tls13) return error.InvalidOptions;
    if (options.post_handshake_auth and (options.max_version != .tls13 or options.transport != .stream)) return error.InvalidOptions;
    if (options.early_data) |early| if (options.transport != .quic or options.tickets == null or early.remembered.len > Ticket.max_remembered) return error.InvalidOptions;
    // Names go in a CertificateRequest: a server that never sends one has nowhere to put them.
    Authorities.validate(options.certificate_authorities) catch return error.InvalidOptions;
    if (options.certificate_authorities.len != 0 and options.client_auth == .none and !options.post_handshake_auth) return error.InvalidOptions;
}

/// A copy of the credential table, each identity and delegated credential retained; what else it
/// points at is the caller's to keep alive.
fn retainCredentials(gpa: std.mem.Allocator, listed: []const Credential) std.mem.Allocator.Error![]const Credential {
    const credentials = try gpa.dupe(Credential, listed);
    for (credentials) |credential| {
        _ = credential.identity.retain();
        if (credential.delegated) |delegated| _ = delegated.retain();
    }
    return credentials;
}

fn releaseCredentials(gpa: std.mem.Allocator, credentials: []const Credential) void {
    for (credentials) |credential| {
        credential.identity.deinit();
        if (credential.delegated) |delegated| delegated.deinit();
    }
    gpa.free(credentials);
}

pub fn init(gpa: std.mem.Allocator, options: Options) InitError!*Server {
    @setRuntimeSafety(true);
    try validate(options, .made);
    const self = try gpa.create(Server);
    errdefer gpa.destroy(self);
    const credentials = try retainCredentials(gpa, options.credentials);

    self.* = .{
        .gpa = gpa,
        .options = options,
        .state = server_state: {
            var state = State.State.init(.server, options.transport);
            state.auth = options.client_auth;
            break :server_state state;
        },
    };
    self.options.credentials = credentials;
    return self;
}

pub fn deinit(self: *Server) void {
    @setRuntimeSafety(true);
    const gpa = self.gpa;
    self.wipe();
    releaseCredentials(gpa, self.options.credentials);
    if (self.post_auth) |post| post.deinit();
    PeerChain.release(gpa, &self.peer);
    gpa.free(self.peer_parameters);
    gpa.free(self.server_name_copy);
    gpa.free(self.psk_identity);
    self.* = undefined;
    gpa.destroy(self);
}

/// Erases secrets and releases the handshake's buffers. What `info` and `peer` lend is public and
/// stays until `deinit`.
pub fn wipe(self: *Server) void {
    @setRuntimeSafety(true);
    self.releaseScratch();
    if (self.post) |*emit| Flight.eraseEmit(emit);
    self.post = null;
    if (self.app_read) |*traffic| traffic.secret.deinit();
    self.app_read = null;
    if (self.tls12) |secrets| secrets.destroy(self.gpa);
    self.tls12 = null;
    if (self.keys) |*keys| switch (keys.*) {
        inline else => |*k| {
            k.schedule.deinit();
            k.handshake.deinit();
        },
    };
    self.keys = null;
    if (self.held.len != 0) {
        self.gpa.free(self.held);
        self.held = &.{};
    }
    self.state.fail();
}

fn startScratch(self: *Server) std.mem.Allocator.Error!*Scratch {
    @setRuntimeSafety(true);
    const scratch = try self.gpa.create(Scratch);
    scratch.* = .{};
    scratch.transcripts.allow(.{ .message = self.options.limits.message, .handshake = self.options.limits.handshake });
    self.scratch = scratch;
    return scratch;
}

fn releaseScratch(self: *Server) void {
    @setRuntimeSafety(true);
    const scratch = self.scratch orelse return;
    if (scratch.share12) |*share| share.deinit();
    scratch.share12 = null;
    if (scratch.ech.context) |*context| context.deinit();
    scratch.ech.inner.deinit(self.gpa);
    PeerChain.release(self.gpa, &scratch.peer_chain);
    scratch.flight.deinit(self.gpa);
    scratch.transcripts.deinit();
    scratch.psk.deinit();
    scratch.client_random.deinit();
    scratch.sign_content.deinit();
    scratch.sign_noise.deinit();
    scratch.ticket_entropy.deinit();
    // The rest is public: the session id, the server name and the client's key share as the
    // hello carried them, the certificate types and the peer's chain.
    self.gpa.destroy(scratch);
    self.scratch = null;
}

/// A ChangeCipherSpec record arrived; only TLS 1.2 expects one, once, before the client's Finished.
pub fn receiveCcs(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() == .failed) return error.Closed;
    if (self.version != .tls12) return error.UnexpectedMessage;
    errdefer self.state.fail();
    return Server12.onCcs(self);
}

pub fn need(self: *const Server) Need {
    if (self.need_now == .none) if (self.post_auth) |post| return post.need;
    return self.need_now;
}

/// What a client's post-handshake answer is checked against: the handshake's client policy.
fn postPolicy(self: *const Server) PostAuth.Policy {
    return .{ .verify = self.options.client_verify, .limits = self.options.limits, .require_pq_auth = self.options.require_pq_auth };
}

// ---------------------------------------------------------------- services

/// Answers an entropy request: the server random and the key exchange. `InvalidEntropy` is
/// public (a scalar draw outside its range) and leaves the request open.
pub fn provideEntropy(self: *Server, entropy: []const u8) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const expected = switch (self.need_now) {
        .entropy => |e| e.len,
        else => return error.UnexpectedService,
    };
    if (entropy.len != expected) return error.InvalidEntropy;
    if (self.version == .tls12) return Server12.onEntropy(self, entropy);
    const group = self.group.?;
    const exchange_end = 32 + Exchange.respondEntropyLength(group);
    var response = Exchange.respond(group, scratch.share[0..scratch.share_len], entropy[32..exchange_end]) catch |err| return switch (err) {
        error.InvalidEntropy => error.InvalidEntropy,
        error.InvalidShare => error.InvalidShare,
        error.WeakKey => error.WeakKey,
    };
    defer response.deinit();
    self.need_now = .none;
    const noise_end = exchange_end + if (self.pskMode()) 0 else self.signNoiseLength();
    @memcpy(scratch.sign_noise.exposeMut()[0 .. noise_end - exchange_end], entropy[exchange_end..noise_end]);
    @memcpy(scratch.ticket_entropy.exposeMut()[0 .. entropy.len - noise_end], entropy[noise_end..]);
    try self.sendServerFlight(entropy[0..32], &response);
}

pub fn provideTime(self: *Server, now: std.Io.Timestamp) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.established) return self.post_auth.?.provideTime(now);
    if (self.need_now != .time) return error.UnexpectedService;
    self.now = now;
    self.need_now = .none;
    if (self.scratch.?.hello_held) {
        // The ClientHello waited for the clock; it was parsed and checked once already.
        errdefer self.state.fail();
        self.scratch.?.hello_held = false;
        const hello = self.heldHello();
        if (self.version == .tls12) return Server12.answer(self, self.held, &hello);
        return self.answerHello(self.held, &hello);
    }
    self.need_now = .verify;
}

/// The verification request for the pending client chain; valid while `need` is `.verify`.
pub fn verification(self: *const Server, token: types.Token) types.Request {
    @setRuntimeSafety(true);
    if (self.established) return self.post_auth.?.verification(token, self.postPolicy());
    const full = self.options.client_verify.full;
    const scratch = self.scratch.?;
    return .{
        .chain = scratch.chain[0..scratch.chain_len],
        .identity = .none,
        .purpose = .client,
        .time = self.now.?,
        .trust_generation = full.trust_generation,
        .policy_generation = full.policy_generation,
        .token = token,
        .mode = .full,
        .policy = full.policy,
        .pins = full.pins,
        .evidence = full.evidence,
        .limits = full.limits,
        .anchor_policies = full.anchor_policies,
    };
}

pub fn provideVerification(self: *Server, token: types.Token, receipt: *const types.Verification) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.established) return self.post_auth.?.provideVerification(token, receipt, self.postPolicy());
    if (self.need_now != .verify) return error.UnexpectedService;
    receipt.check(self.verification(token)) catch return error.VerificationRejected;
    const scratch = self.scratch.?;
    // The path's leaf is the chain's, byte for byte, and the chain is held until the key signed.
    scratch.leaf_key = try Possession.signer(scratch.chain[0]) orelse return error.KeyUsage;
    if (self.options.require_pq_auth and !Possession.postQuantumPath(receipt.path)) return error.PqAuthenticationRequired;
    if (scratch.delegated) |bytes| {
        const view = Delegation.parse(bytes) catch return error.IllegalParameter;
        const pq = self.options.require_pq_auth;
        const peer = self.options.peer_schemes;
        var signing: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
        var credential: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
        scratch.delegated_key = try Delegation.check(self.gpa, view, scratch.chain[0], .client, types.RealSeconds.fromTimestampClamped(self.now.?, .down).raw(), Hello.peerSchemes(peer, Hello.verifySchemes(.{ .require_pq_auth = pq }), &signing), Delegation.offered(peer, pq, &credential));
    }
    if (self.options.keep_peer_chain) scratch.peer_chain = try PeerChain.init(self.gpa, .{ .leaf = self.options.keep_peer_leaf, .chain = true }, scratch.chain[0..scratch.chain_len], receipt.path);
    try self.state.advance(.verify_chain, if (self.version == .tls12) .initial else .handshake, .chain, true);
    self.authenticated = true;
    // Tickets of this session authenticate the client no longer than the verdict, nor than the
    // delegated credential that proved it.
    scratch.client_auth_expires = types.RealSeconds.fromTimestampClamped(receipt.expires, .down).raw();
    if (receipt.revocation_expires) |until| scratch.client_auth_expires = @min(scratch.client_auth_expires, types.RealSeconds.fromTimestampClamped(until, .down).raw());
    if (scratch.delegated_key) |checked| scratch.client_auth_expires = @min(scratch.client_auth_expires, checked.expires);
    self.need_now = .none;
}

pub fn rejectVerification(self: *Server) void {
    if (self.post_auth) |post| post.rejectVerification();
    self.state.fail();
    self.need_now = .none;
}

pub fn signRequest(self: *const Server) SignRequest {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const credential = self.credential.?;
    if (self.version == .tls12) return .{ .scheme = self.scheme, .content = scratch.params12[0..scratch.params12_len], .credential = credential };
    return .{ .scheme = self.scheme, .content = scratch.sign_content.expose()[0..scratch.sign_content_len], .credential = credential };
}

/// Checks the signature against the credential's public key before it is used.
pub fn provideSignature(self: *Server, signature: []const u8) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.need_now != .sign) return error.UnexpectedService;
    if (self.version == .tls12) return Server12.onSignature(self, signature);
    const key = self.options.credentials[self.credential.?].identity.publicKey();
    Possession.verifyKey(@backingInt(self.scheme), &.{self.scheme}, key, self.signRequest().content, signature) catch return error.BadSignature;
    try self.sendCertificateVerify(signature);
    self.need_now = .none;
}

fn sendCertificateVerify(self: *Server, signature: []const u8) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const dst = try scratch.flight.reserve(self.gpa, 8 + signature.len, self.options.limits.handshake);
    const built = try Messages.buildCertificateVerify(dst, @backingInt(self.scheme), signature);
    try self.state.advance(.certificate_verify, .handshake, .possession, true);
    try self.queueMessage(.handshake, built);
    try self.finishFlight();
}

/// The fresh noise the chosen credential's signature draws with the key exchange's entropy; zero
/// when its key is held elsewhere or signs without noise.
pub fn signNoiseLength(self: *const Server) usize {
    const credential = self.options.credentials[self.credential.?];
    if (self.delegating) return credential.delegated.?.noiseLength();
    return credential.identity.noiseLength() orelse 0;
}

pub fn provideParameters(self: *Server, accept: bool) Client.Error!void {
    if (self.need_now != .parameters) return error.UnexpectedService;
    if (!accept) return error.ParametersRejected;
    self.parameters_accepted = true;
    return self.goOn();
}

/// What the answered hello waits for, each in its turn: the caller's word on the client's transport
/// parameters and on its early data, then the entropy of the flight.
fn goOn(self: *Server) Client.Error!void {
    if (self.options.transport == .quic) {
        // QUIC: the client's transport parameters are provisional, and the server says nothing
        // that depends on them until the caller accepts them.
        if (!self.parameters_accepted) {
            self.need_now = .parameters;
            return;
        }
        if (self.scratch.?.early_open) {
            try self.push(.early_offer);
            self.need_now = .early_data;
            return;
        }
    }
    self.need_now = self.deferred;
    self.deferred = .none;
}

/// The early data a client offers with the ticket it resumes by, lent while the handshake lasts; null
/// when there is none to decide on.
pub fn earlyOffer(self: *const Server) ?Terms.EarlyOffer {
    const scratch = self.scratch orelse return null;
    const early = if (scratch.early) |*early| early else return null;
    return .{ .alpn = self.alpn, .suite = self.suite.?, .remembered = early.remembered.constItems() };
}

/// The caller's word on the early data; the guard has the last one. Taken, the secret that opens it
/// comes before anything of the server's flight.
pub fn provideEarlyData(self: *Server, allow: bool) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.need_now != .early_data) return error.UnexpectedService;
    const scratch = self.scratch.?;
    scratch.early_taken = allow and self.options.early_data.?.guard.admit(&scratch.early.?.claim) == .admitted;
    try self.answerEarly(if (scratch.early_taken) .taken else .refused);
    if (scratch.early_taken) try self.installEarly();
    return self.goOn();
}

/// Tells whether the early data is taken, once, when this server takes any and the client offered it.
fn answerEarly(self: *Server, verdict: Terms.EarlyVerdict) Client.Error!void {
    const scratch = self.scratch.?;
    if (!scratch.early_open) return;
    scratch.early_open = false;
    try self.push(.{ .early_data = verdict });
}

/// The secret that opens the early data, over the ClientHello alone (RFC 8446 section 7.1).
fn installEarly(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    var digest_buf: [Transcripts.max_digest]u8 = undefined;
    switch (self.suite.?) {
        inline else => |tag| {
            const K = Schedule.Schedule(tag);
            const hello_hash = scratch.transcripts.digestOf(&digest_buf, K.length);
            var secret = aegis.Secret([K.length]u8).init(undefined);
            defer secret.deinit();
            K.earlyTraffic(self.options.transport.prefix(), scratch.psk.expose()[0..K.length], hello_hash[0..K.length], secret.exposeMut());
            const emit = try self.claim();
            emit.* = .{ .early_secret = .{ .direction = .read, .traffic = undefined } };
            self.makeTraffic(&emit.early_secret.traffic, tag, secret.expose(), "CLIENT_EARLY_TRAFFIC_SECRET");
        },
    }
}

// ---------------------------------------------------------------- outputs

/// Moves the next output into `out`; see `Flight.pop`.
pub fn pop(self: *Server, out: *Emit) bool {
    @setRuntimeSafety(true);
    const scratch = self.scratch orelse {
        const post = if (self.post) |*post| post else return false;
        Flight.moveEmit(post, out);
        self.post = null;
        return true;
    };
    return scratch.flight.pop(out);
}

pub fn pending(self: *const Server) bool {
    const scratch = self.scratch orelse return self.post != null;
    return scratch.flight.pending();
}

pub fn flightBytes(self: *const Server, start: u32, len: u32) []const u8 {
    return self.scratch.?.flight.bytes(start, len);
}

pub fn recycle(self: *Server) void {
    if (self.scratch) |scratch| scratch.flight.recycle(self.gpa);
}

/// Queues `emit`, which carries no secret.
pub fn push(self: *Server, emit: Emit) Client.Error!void {
    (try self.claim()).* = emit;
}

/// Claims the next output slot; see `Flight.claim`.
pub fn claim(self: *Server) Client.Error!*Emit {
    @setRuntimeSafety(true);
    const scratch = self.scratch orelse {
        if (self.post != null) return error.QueueFull;
        self.post = @as(Emit, .complete);
        return &self.post.?;
    };
    return scratch.flight.claim();
}

pub fn reserve(self: *Server, want: usize) Client.Error![]u8 {
    return self.scratch.?.flight.reserve(self.gpa, want, self.options.limits.handshake);
}

pub fn queueMessage(self: *Server, epoch: Epoch, wire: []const u8) Client.Error!void {
    @setRuntimeSafety(true);
    try self.scratch.?.transcripts.commitOwn(wire);
    try self.scratch.?.flight.queueMessage(epoch, wire.len);
}

fn install(self: *Server, direction: Flight.Direction, epoch: Epoch, suite: Suite13, len: usize, secret: []const u8, label: []const u8) Client.Error!void {
    @setRuntimeSafety(true);
    const emit = try self.claim();
    emit.* = .{ .secret = .{ .direction = direction, .epoch = epoch, .traffic = undefined } };
    self.makeTraffic(&emit.secret.traffic, suite, secret[0..len], label);
}

fn makeTraffic(self: *const Server, out: *Traffic, suite: Suite13, secret: []const u8, label: []const u8) void {
    @setRuntimeSafety(true);
    out.init(suite, secret);
    self.keyLog(label, secret);
}

pub fn keyLog(self: *const Server, label: []const u8, secret: []const u8) void {
    @setRuntimeSafety(true);
    const sink = self.options.key_log orelse return;
    const scratch = self.scratch orelse return;
    var line_owner: aegis.Secret([256]u8) = .init(undefined);
    defer line_owner.deinit();
    const line = line_owner.exposeMut();
    const hex = "0123456789abcdef";
    var at: usize = 0;
    @memcpy(line[at..][0..label.len], label);
    at += label.len;
    line[at] = ' ';
    at += 1;
    for (scratch.client_random.expose()) |b| {
        line[at] = hex[b >> 4];
        line[at + 1] = hex[b & 15];
        at += 2;
    }
    line[at] = ' ';
    at += 1;
    for (secret) |b| {
        line[at] = hex[b >> 4];
        line[at + 1] = hex[b & 15];
        at += 2;
    }
    line[at] = '\n';
    sink.write(sink, null, line[0 .. at + 1]);
}

// ---------------------------------------------------------------- input

/// Consumes one complete handshake message; `boundary` says it ended exactly at its record.
pub fn receive(self: *Server, bytes_in: []const u8, epoch: Epoch, boundary: bool) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() == .failed) return error.Closed;
    if (self.need() != .none) return error.Pending;
    errdefer self.state.fail();
    if (bytes_in.len > self.options.limits.message) return error.HandshakeLimit;
    const parsed = try Messages.body(bytes_in);
    if (self.version == .tls12) return Server12.receive(self, parsed.kind, bytes_in, epoch, boundary);
    if (self.established and parsed.kind != .key_update) return self.onPostAnswer(parsed.kind, bytes_in, epoch);
    switch (parsed.kind) {
        .client_hello => try self.onClientHello(bytes_in, epoch, boundary),
        .certificate => try self.onCertificate(bytes_in, epoch, boundary),
        .certificate_verify => try self.onCertificateVerify(bytes_in, epoch, boundary),
        .finished => try self.onFinished(bytes_in, epoch, boundary),
        .key_update => try self.onKeyUpdate(bytes_in, epoch, boundary),
        else => return error.UnexpectedMessage,
    }
}

/// Whether a client takes a credential of `identity`'s form (RFC 7250's server_certificate_type):
/// X.509 unless it lists only other types, a raw key when it lists one.
fn takesForm(hello: *const ClientHello, identity: certificates.Identity) bool {
    return hello.takesServerForm(identity.form() == .raw_public_key);
}

/// The credential a client is answered with (RFC 8446 section 4.4.2.2, RFC 5246 section 7.4.2),
/// in `self.credential` and `self.scheme`: among the credentials answering its name (each, when
/// none does and `unknown_name` is `.first`), those of a form the client takes that the version's
/// `fit` (`fits13`, `Server12.fits12`) takes; of them the first in the server's order that chains
/// to an authority the client names (RFC 8446 section 4.2.4, a preference), else the first. A
/// credential of another name is never taken: the client would refuse it. Without one, the
/// refusal is the furthest a candidate got: unsupported_certificate only when none is of a form
/// the client takes, `fit`'s refusal otherwise.
pub fn chooseCredential(self: *Server, hello: *const ClientHello, comptime fit: anytype) Client.Error!Possession.Fit {
    @setRuntimeSafety(true);
    const named = for (self.options.credentials) |credential| {
        if (answers(credential, hello.server_name)) break true;
    } else false;
    if (!named and self.options.unknown_name == .reject) return error.UnrecognizedName;
    var refusal: Client.Error = error.UnsupportedCertificate;
    var pick: Authorities.Pick(Possession.Fit) = .{};
    for (self.options.credentials, 0..) |credential, i| {
        if (named and !answers(credential, hello.server_name)) continue;
        if (!takesForm(hello, credential.identity)) continue;
        if (credential.must_match_issuer and !Authorities.matches(credential.identity, hello.authorities)) {
            if (refusal == error.UnsupportedCertificate) refusal = error.NoMatchingIssuer;
            continue;
        }
        const found = fit(self, credential, hello) catch |err| {
            if (refusal == error.UnsupportedCertificate) refusal = err;
            continue;
        };
        if (pick.offer(i, found, Authorities.prefers(credential.identity, hello.authorities))) break;
    }
    const chosen = pick.chosen() orelse return refusal;
    self.credential = @intCast(chosen.index); // at most 32 credentials
    self.scheme = chosen.value.scheme;
    return chosen.value;
}

/// RFC 8449 for the hello this server answers: the client's record_size_limit bounds the records
/// sealed for it from the first, and this server answers with its own, which bounds the records it
/// opens. A value past the version's maximum is taken as the maximum (section 4: a server must not
/// refuse it). The limits go to the carrier before any protected record; QUIC has none.
pub fn limitRecords(self: *Server, hello: *const ClientHello) Client.Error!void {
    @setRuntimeSafety(true);
    self.scratch.?.record_size_answer = null;
    if (self.options.transport == .quic) return;
    const peer = hello.record_size_limit orelse return;
    const max = Flight.RecordLimits.max(self.version);
    const own = @min(self.options.record_size_limit orelse max, max);
    self.scratch.?.record_size_answer = own;
    try self.push(.{ .record_limits = .{ .send = @min(peer, max), .receive = own } });
}

/// Whether `credential` answers for `name`: it has no names, or one matches.
fn answers(credential: Credential, name: []const u8) bool {
    if (credential.names.len == 0) return true;
    for (credential.names) |pattern| if (Offer.nameMatches(pattern, name)) return true;
    return false;
}

/// TLS 1.3: the credential's delegated credential while the client takes it (RFC 9345 section
/// 4.1.1), or else a scheme the client lists for the certificate's key.
fn fits13(self: *const Server, credential: Credential, hello: *const ClientHello) Client.Error!Possession.Fit {
    @setRuntimeSafety(true);
    // The clock is known: `mayDelegate` held the hello for it.
    if (credential.delegated) |delegated| if (hello.delegated) |list| {
        if (delegated.usable(types.RealSeconds.fromTimestampClamped(self.now.?, .down).raw(), list, hello)) return .{ .scheme = delegated.keyScheme(), .delegating = true };
    };
    // A credential that signs only through its delegated credential has nothing else to sign with.
    if (credential.delegated_only) return error.NoSignatureScheme;
    return .{ .scheme = Possession.choose(credential.identity.publicKey(), credential.schemes, hello) orelse return error.NoSignatureScheme };
}

fn onClientHello(self: *Server, wire: []const u8, epoch: Epoch, boundary: bool) Client.Error!void {
    @setRuntimeSafety(true);
    try self.state.advance(.client_hello, epoch, .parsed, boundary);
    // The scratch is the connection's one large allocation, made when a peer first sends a
    // ClientHello the state table accepts; a connection that never speaks holds none.
    if (self.scratch == null) _ = try self.startScratch();
    const second = self.retried;
    var msg = wire;
    var hello = try ClientHello.parse(wire, self.options.transport);
    // RFC 8446 appendix D.5: a hello naming SSL 3.0 or older as its legacy version is refused.
    if (hello.legacyObsolete()) return error.UnsupportedVersion;
    // An ECH this server decrypts replaces the hello by the inner one from here on.
    if (self.options.ech_keys.len != 0) if (try self.openEch(wire, &hello, second)) |inner| {
        msg = inner;
        hello = ClientHello.parse(inner, self.options.transport) catch return error.IllegalParameter;
        try checkInner(&hello);
        if (hello.legacyObsolete()) return error.UnsupportedVersion;
    };
    // The caller chooses by the first hello read whole. One after a retry request says the same of
    // all a choice is made by, so the choice stands.
    if (self.options.choose and !self.chosen) return self.holdHello(msg, .choose);
    return self.greet(msg, &hello);
}

/// Negotiates by a ClientHello whose settings are known, and answers it once the clock is.
fn greet(self: *Server, msg: []const u8, hello: *const ClientHello) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const second = self.retried;
    if (!hello.offers13() or !self.allows13()) {
        // A client without TLS 1.3 (or a server without it): TLS 1.2 when both sides allow it,
        // never after a retry. A fallback retry below this server's highest version is refused
        // as such first, whatever version it names (RFC 7507 section 3).
        if (hello.fallback() and (self.allows13() or !hello.offers12())) return error.InappropriateFallback;
        if (second or !self.allows12() or !hello.offers12()) return error.UnsupportedVersion;
        return Server12.onClientHello(self, msg, hello);
    }
    // A TLS 1.3 hello offers the null compression method alone (RFC 8446 section 4.1.2).
    if (!hello.null_compression_only) return error.IllegalParameter;
    // A DTLS 1.3 hello's cookie field is empty (RFC 9147 section 5.3).
    if (hello.legacy_cookie.len != 0) return error.IllegalParameter;
    if (second) {
        if (!std.mem.eql(u8, &hello.fingerprint(), &scratch.first)) return error.IllegalParameter;
        // A cookie comes back only to a retry request that carried one: the stateless one,
        // which the cookie check already verified.
        if (hello.cookie.len != 0 and !self.stateless_retry) return error.UnexpectedCookie;
    }
    if (!second or self.stateless_retry) {
        scratch.client_random.exposeMut().* = hello.random[0..32].*;
        @memcpy(scratch.session[0..hello.session.len], hello.session);
        // Parsing bounds the session id at 32 bytes.
        scratch.session_len = @intCast(hello.session.len);
        if (self.options.transport == .quic and hello.session.len != 0) return error.IllegalParameter;
        scratch.first = hello.fingerprint();
        @memcpy(scratch.server_name[0..hello.server_name.len], hello.server_name);
        // Parsing bounds a host name at 253 bytes.
        scratch.server_name_len = @intCast(hello.server_name.len);
    }
    if (hello.cookie.len != 0 and !self.stateless_retry) return error.UnexpectedCookie;
    // A hello without pre_shared_key carries signature_algorithms (RFC 8446 section 9.2); one
    // with it needs them only if the server ends up signing (chooseAuthentication).
    if (!hello.has_schemes and !hello.has_psk) return error.MissingExtension;
    if (!hello.has_groups) return error.MissingExtension;
    // Each of supported_groups and key_share requires the other (RFC 8446 section 9.2); an empty
    // share list is allowed and gets a retry request.
    if (!hello.has_shares) return error.MissingExtension;
    if (hello.sharesOutsideGroups()) return error.IllegalParameter;
    // A second hello may not offer early data (RFC 8446 section 4.2.10).
    if (second and hello.early_data) return error.IllegalParameter;
    if (!second) {
        scratch.early_offered = hello.early_data;
        scratch.early_open = hello.early_data and self.options.early_data != null;
    }
    self.scratch.?.takes_tickets = hello.psk_dhe;
    self.scratch.?.post_auth_offered = hello.post_handshake_auth;
    if (hello.compress_certificate) |list| {
        // checkExtension bounded it: one length byte and at most 254 bytes of algorithms.
        @memcpy(self.scratch.?.compression[0..list.len], list);
        self.scratch.?.compression_len = @intCast(list.len); // at most 255 bytes
    } else self.scratch.?.compression_len = 0;
    try self.negotiate(hello, second);
    const group = self.group.?;
    const share = hello.shareFor(group) orelse {
        // No usable share: ask once for the group the server chose.
        if (second) return error.IllegalParameter;
        try self.scratch.?.transcripts.commit(msg);
        return self.sendRetry(group);
    };
    if (share.len != group.clientShareLength()) return error.IllegalParameter;
    // Tickets are opened and issued by the clock, and a delegated credential sent only while
    // valid by it: the hello waits for it.
    if ((self.options.tickets != null or self.mayDelegate(hello)) and self.now == null) return self.holdHello(msg, .time);
    return self.answerHello(msg, hello);
}

/// DTLS: starts from a retry request a stateless cookie check sent for the client's first hello
/// (`dtls.Cookies`): the transcript holds that hello's hash and the request, the table stands
/// after the retry, and the second hello must have the first's `fingerprint`, a share of
/// `group`, `suite` among its offer and the cookie the request carried.
pub fn resumeRetry(self: *Server, suite: Suite13, group: Group, hello_hash: []const u8, fingerprint: [32]u8, retry: []const u8, ech: Ech.Retried) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.options.transport != .datagram or self.state.phase() != .start or self.scratch != null) return error.UnexpectedMessage;
    if (ech != .none and self.options.ech_keys.len == 0) return error.UnexpectedMessage;
    errdefer self.state.fail();
    const scratch = try self.startScratch();
    try self.state.advance(.client_hello, .initial, .parsed, true);
    try self.state.advance(.hello_retry, .initial, .parsed, true);
    try scratch.transcripts.restoreRetry(suite, hello_hash, retry);
    scratch.first = fingerprint;
    scratch.retry_group = group;
    switch (ech) {
        .none => {},
        .rejected => scratch.ech.status = .rejected,
        .accepted => |accepted| {
            scratch.ech.status = .accepted;
            scratch.ech.suite = accepted.suite;
            scratch.ech.config_id = accepted.config_id;
            scratch.ech.enc = accepted.enc;
        },
    }
    self.retried = true;
    self.stateless_retry = true;
    self.suite = suite;
}

/// Keeps the ClientHello and asks for what its answer waits on: the caller's choice
/// (`provideChoice`), or the time (`provideTime`), each of which goes on with it. `msg` may be the
/// hello kept already.
pub fn holdHello(self: *Server, msg: []const u8, wanted: enum { choose, time }) Client.Error!void {
    @setRuntimeSafety(true);
    const kept = try self.gpa.dupe(u8, msg);
    if (self.held.len != 0) self.gpa.free(self.held);
    self.held = kept;
    switch (wanted) {
        .choose => self.need_now = .choose,
        .time => {
            self.scratch.?.hello_held = true;
            self.need_now = .time;
        },
    }
}

/// The ClientHello kept for an answer, which was parsed before it was kept.
fn heldHello(self: *const Server) ClientHello {
    return ClientHello.parse(self.held, self.options.transport) catch aegis.assert.never("the held ClientHello parsed before it was kept");
}

/// What the client offers, for the caller that chooses; valid while `need` is `.choose`.
pub fn clientOffer(self: *const Server) Offer {
    const hello = self.heldHello();
    return .init(&hello);
}

/// Takes the caller's choice and goes on with the ClientHello that waited for it.
pub fn provideChoice(self: *Server, choice: Choice) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.need_now != .choose) return error.UnexpectedService;
    errdefer self.state.fail();
    try self.adopt(switch (choice) {
        .as_made => .{},
        .settings => |settings| settings,
        .refused => return error.ChoiceRefused,
    });
    self.chosen = true;
    self.need_now = .none;
    const hello = self.heldHello();
    return self.greet(self.held, &hello);
}

/// Puts the settings in place of the options', checked as the options were.
fn adopt(self: *Server, settings: Choice.Settings) Client.Error!void {
    @setRuntimeSafety(true);
    var options = self.options;
    if (settings.credentials) |credentials| options.credentials = credentials;
    if (settings.alpn) |alpn| options.alpn = alpn;
    if (settings.client) |client| {
        options.client_auth = client.auth;
        options.client_verify = client.verify;
        options.certificate_authorities = client.certificate_authorities;
        options.accept_delegated = client.accept_delegated;
    }
    validate(options, .final) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidChoice,
    };
    if (settings.credentials) |credentials| {
        // Retained before the others are let go: an identity may be in both.
        options.credentials = try retainCredentials(self.gpa, credentials);
        releaseCredentials(self.gpa, self.options.credentials);
    }
    self.options = options;
    self.state.auth = options.client_auth;
}

/// The ClientHello that a ServerHello answers: a PSK is chosen if one resumes, the hello joins
/// the transcript, and the key exchange's entropy is asked for.
fn answerHello(self: *Server, msg: []const u8, hello: *const ClientHello) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    try self.limitRecords(hello);
    if (hello.has_psk and hello.psk_dhe) try self.choosePsk(msg, hello);
    // A PSK authenticates the handshake: only without one is a credential chosen.
    if (!self.pskMode()) try self.chooseAuthentication(hello);
    try scratch.transcripts.commit(msg);
    const group = self.group.?;
    const share = hello.shareFor(group).?;
    @memcpy(scratch.share[0..share.len], share);
    scratch.share_len = share.len;
    self.answered = true;
    const tickets: usize = if (self.options.tickets != null and self.scratch.?.takes_tickets) tickets_per_handshake * ticket_entropy else 0;
    const noise = if (self.pskMode()) 0 else self.signNoiseLength();
    self.deferred = .{ .entropy = .{ .len = 32 + Exchange.respondEntropyLength(group) + noise + tickets } };
    // Early data that nobody has to be asked about is refused before anything else is said.
    if (scratch.early == null) try self.answerEarly(.refused);
    return self.goOn();
}

/// The credential, its signature scheme and the certificate types of a handshake no PSK
/// authenticates. A server holding provisioned keys alone has nothing to offer it.
fn chooseAuthentication(self: *Server, hello: *const ClientHello) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.options.credentials.len == 0) return error.PskRequired;
    // A server authenticating by certificate needs the client's schemes (RFC 8446 section 4.2.3).
    if (!hello.has_schemes) return error.MissingExtension;
    self.delegating = (try self.chooseCredential(hello, fits13)).delegating;
    const credential = self.options.credentials[self.credential.?];
    self.sends_scts = hello.scts and credential.scts.len != 0;
    self.scratch.?.sends_ocsp = hello.ocsp and credential.ocsp.len != 0;
    self.negotiateTypes(hello);
}

/// Whether the client takes a delegated credential and a credential has one to send.
fn mayDelegate(self: *const Server, hello: *const ClientHello) bool {
    if (hello.delegated == null) return false;
    for (self.options.credentials) |credential| if (credential.delegated != null) return true;
    return false;
}

/// What a ticket must agree with to resume: this policy, this name and protocol, a suite of its
/// hash, its own and the client authentication's lifetimes.
fn resumable(self: *const Server, state: *const Ticket.State, hello: *const ClientHello, now: i64) bool {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    if (state.version != .tls13 or state.datagram != (self.options.transport == .datagram)) return false;
    const suite = state.suite.tls13() orelse return false;
    if (suites.digestLength(suite) != suites.digestLength(self.suite.?)) return false;
    // Issued no later than a minute ahead of this clock, and not yet expired.
    if (now >= state.expires or state.issued > now +| 60) return false;
    if (!std.ascii.eqlIgnoreCase(state.serverName(), scratch.server_name[0..scratch.server_name_len])) return false;
    if (!std.mem.eql(u8, state.alpnBytes(), self.alpn)) return false;
    if (!std.mem.eql(u8, &state.policy, self.ticketPolicy())) return false;
    // A client that does not take the session's type takes no answer a resumption could give.
    if (!hello.takesServerForm(state.server_raw)) return false;
    if (state.client_authenticated) {
        if (now >= state.auth_expires) return false;
    } else if (self.options.client_auth == .required) return false;
    return true;
}

/// The first offered ticket this server opens and may resume, checked by its binder. A ticket it
/// cannot open or resume is passed over for a full handshake; a binder that fails is fatal.
/// A PSK handshake: a resumed session or a provisioned key, no certificate either way.
fn pskMode(self: *const Server) bool {
    return self.resumed or self.external;
}

/// The first offered identity the caller's lookup knows, for a suite of its key's hash and
/// checked by its binder ("ext binder"); a binder that fails is fatal. Identities are compared as
/// exact bytes. An identity no plain key answers is read as an ImportedIdentity (RFC 9258): for
/// this protocol and the suite's hash, its external identity is looked up for an imported key of
/// its context, whose derived key the binder ("imp binder") checks. None found: tickets may still
/// resume, or a full handshake follows.
fn chooseExternal(self: *Server, msg: []const u8, hello: *const ClientHello) Client.Error!bool {
    @setRuntimeSafety(true);
    const lookup = self.options.external_psk orelse return false;
    const scratch = self.scratch.?;
    const hash: Psk.Hash = if (suites.digestLength(self.suite.?) == 48) .sha384 else .sha256;
    const base: Psk.Query = .{ .identity = "", .server_name = scratch.server_name[0..scratch.server_name_len], .alpn = self.alpn, .transport = self.options.transport, .version = .tls13 };
    var index: u16 = 0;
    while (index < 8) : (index += 1) {
        const offer = hello.pskIdentity(index) orelse return false;
        var query = base;
        query.identity = offer.identity;
        var kind: Schedule.BinderKind = .external;
        const found: Psk.External = plain: {
            if (offer.identity.len <= Psk.max_identity) if (lookup.find(lookup, query)) |answer| {
                if (query.takes(answer) and answer.hash == hash) break :plain answer;
            };
            const imported = Psk.ImportedIdentity.parse(offer.identity) orelse continue;
            if (imported.protocol != Psk.targetProtocol(self.options.transport) or imported.kdf != Psk.targetKdf(hash) or imported.identity.len > Psk.max_identity or imported.context.len > Psk.max_context) continue;
            query.identity = imported.identity;
            query.imported = .{ .context = imported.context };
            const answer = lookup.find(lookup, query) orelse continue;
            if (!query.takes(answer)) continue;
            kind = .imported;
            break :plain answer;
        };
        var key_owner: aegis.Secret([48]u8) = .init(undefined);
        defer key_owner.deinit();
        const key = key_owner.exposeMut();
        const secret = if (kind == .imported) derived: {
            Psk.derive(found, self.options.transport.prefix(), offer.identity, key[0..hash.length()]);
            break :derived key[0..hash.length()];
        } else found.secret;
        var digest_buf: [Transcripts.max_digest]u8 = undefined;
        switch (self.suite.?) {
            inline else => |tag| {
                const K = Schedule.Schedule(tag);
                const truncated = scratch.transcripts.digestWith(&digest_buf, K.length, hello.truncated(msg));
                try K.checkBinderOf(self.options.transport.prefix(), kind, secret[0..K.length], truncated[0..K.length], hello.pskBinder(index));
            },
        }
        try self.state.markResumed();
        @memcpy(scratch.psk.exposeMut()[0..secret.len], secret);
        self.external = true;
        self.authenticated = true;
        self.psk_identity = try self.gpa.dupe(u8, query.identity);
        scratch.psk_index = index;
        return true;
    }
    return false;
}

fn choosePsk(self: *Server, msg: []const u8, hello: *const ClientHello) Client.Error!void {
    @setRuntimeSafety(true);
    if (try self.chooseExternal(msg, hello)) return;
    const ring_owner = self.options.tickets orelse return;
    var snapshot = ring_owner.acquire() orelse return;
    defer snapshot.release();
    const now = types.RealSeconds.fromTimestampClamped(self.now.?, .down).raw();
    // A bounded look: a client offers one ticket or a few.
    var index: u16 = 0;
    while (index < 8) : (index += 1) {
        const offer = hello.pskIdentity(index) orelse return;
        var state: Ticket.State = undefined;
        // A ticket this server cannot open is no resumption: the next offered identity is tried.
        if (!Ticket.open(snapshot.ring(), offer.identity, now, &state)) continue;
        defer state.deinit();
        if (!self.resumable(&state, hello, now)) continue;
        const scratch = self.scratch.?;
        var digest_buf: [Transcripts.max_digest]u8 = undefined;
        switch (self.suite.?) {
            inline else => |tag| {
                const K = Schedule.Schedule(tag);
                const truncated = scratch.transcripts.digestWith(&digest_buf, K.length, hello.truncated(msg));
                try K.checkBinder(self.options.transport.prefix(), state.secretBytes()[0..K.length], truncated[0..K.length], hello.pskBinder(index));
            },
        }
        try self.state.markResumed();
        @memcpy(scratch.psk.exposeMut()[0..state.secretBytes().len], state.secretBytes());
        self.resumed = true;
        self.scratch.?.psk_index = index;
        self.scratch.?.session_expires = state.expires;
        self.authenticated = state.client_authenticated;
        self.pin = state.client_pin;
        self.scratch.?.client_auth_expires = if (state.client_authenticated) state.auth_expires else std.math.maxInt(i64);
        self.resumeTypes(hello, state.server_raw);
        self.noteEarly(index, &offer, &state, hello);
        return;
    }
}

/// Whether the early data offered may be taken with the ticket chosen, whose binder was checked: only
/// with the first identity, and under the ticket's own suite (RFC 8446 section 4.2.10; its protocol is
/// this handshake's, `resumable`). What the guard and the caller need to decide on it is kept.
fn noteEarly(self: *Server, index: u16, offer: *const ClientHello.PskIdentity, state: *const Ticket.State, hello: *const ClientHello) void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const early = if (state.early) |*early| early else return;
    if (!scratch.early_open or index != 0 or state.suite.tls13().? != self.suite.?) return;
    scratch.early = .{
        .claim = .{
            .mark = early.mark,
            .issued = early.issued,
            .age = .fromRaw(offer.age -% state.age_add),
            // A binder is a digest, at least 32 bytes.
            .proof = hello.pskBinder(index)[0..ReplayGuard.proof_length].*,
            .now = .fromTimestampClamped(self.now.?, .down),
        },
        .remembered = early.remembered,
    };
}

/// `policyDigest`, worked out once for the handshake: it reads every CRL and OCSP response the
/// policy holds, and the options stay as `init` took them.
pub fn ticketPolicy(self: *const Server) *const [32]u8 {
    const scratch = self.scratch.?;
    if (scratch.ticket_policy == null) scratch.ticket_policy = self.policyDigest();
    return &scratch.ticket_policy.?;
}

/// What a ticket's resumption depends on beyond its session: how this server treats client
/// certificates, by mode, by the schemes it takes from the client's key, by whether their
/// signatures must be post-quantum and by the whole verification policy.
fn policyDigest(self: *const Server) [32]u8 {
    @setRuntimeSafety(true);
    work.count(.ticket_policies);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("cloak ticket policy v1");
    h.update(&.{ @backingInt(self.options.client_auth), @backingInt(std.meta.activeTag(self.options.client_verify)), @intFromBool(self.options.accept_delegated), @intFromBool(self.options.require_pq_auth), @intCast(self.options.peer_schemes.len) }); // `init` bounds the list at `max_peer_schemes`
    for (self.options.peer_schemes) |scheme| {
        var code: [2]u8 = undefined;
        std.mem.writeInt(u16, &code, @backingInt(scheme), .big);
        h.update(&code);
    }
    switch (self.options.client_verify) {
        .none => {},
        .raw_key, .leaf_key => |pinned| {
            var count: [8]u8 = undefined;
            std.mem.writeInt(u64, &count, pinned.pins.len, .big);
            h.update(&count);
            for (pinned.pins) |*pin| h.update(pin);
        },
        .full => |full| {
            const request: types.Request = .{
                .chain = &.{},
                .purpose = .client,
                .time = .zero,
                .trust_generation = full.trust_generation,
                .policy_generation = full.policy_generation,
                .mode = .full,
                .policy = full.policy,
                .pins = full.pins,
                .evidence = full.evidence,
                .limits = full.limits,
                .anchor_policies = full.anchor_policies,
            };
            h.update(&request.digest());
        },
    }
    return h.finalResult();
}

/// Whether this server speaks TLS 1.3.
pub fn allows13(self: *const Server) bool {
    const hello: Hello.Options = .{ .suites = self.options.suites, .min_version = self.options.min_version, .max_version = self.options.max_version, .groups = self.options.groups, .require_hybrid = self.options.require_hybrid, .require_pq_auth = self.options.require_pq_auth, .transport = self.options.transport };
    return hello.allows13();
}

/// Whether this server takes TLS 1.2 clients.
pub fn allows12(self: *const Server) bool {
    const hello: Hello.Options = .{ .suites = self.options.suites, .min_version = self.options.min_version, .max_version = self.options.max_version, .groups = self.options.groups, .require_hybrid = self.options.require_hybrid, .require_pq_auth = self.options.require_pq_auth, .transport = self.options.transport };
    return hello.allows12();
}

/// Chooses suite, group and protocol from the client's offer and the server's preference; the
/// server's order wins. The credential waits for the PSK decision (`chooseAuthentication`).
fn negotiate(self: *Server, hello: *const ClientHello, second: bool) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    if (second and !self.hasRetryGroup(hello)) return error.IllegalParameter;
    // A stateless retry request named its suite; this hello's choice must be the same.
    const retried_suite = if (self.stateless_retry) self.suite else null;
    self.suite = for (self.options.suites) |suite| {
        if (suite.tls13()) |candidate| if (hello.offersSuite(@backingInt(candidate))) break candidate;
    } else return error.NoSharedSuite;
    if (retried_suite) |want| if (want != self.suite.?) return error.IllegalParameter;
    if (second) {
        self.group = scratch.retry_group;
        // A stateless request chose it by the cookie check's own options.
        if (self.options.require_hybrid and !self.group.?.hybrid()) return error.HybridRequired;
    } else {
        self.group = try hello.chooseGroup(self.options.groups, self.options.require_hybrid);
    }
    self.alpn = "";
    if (self.options.alpn.len != 0) {
        if (hello.alpn.len == 0) {
            if (self.options.require_alpn or self.options.transport == .quic) return error.NoApplicationProtocol;
        } else self.alpn = hello.selectAlpn(self.options.alpn) orelse return error.NoApplicationProtocol;
    }
    self.negotiateDatagram(hello);
    if (self.options.transport == .quic) {
        if (hello.parameters == null) return error.MissingExtension;
        if (self.peer_parameters.len == 0) {
            if (hello.parameters.?.len > 64 * 1024) return error.HandshakeLimit;
            self.peer_parameters = try self.gpa.dupe(u8, hello.parameters.?);
        }
    }
    const keep = @min(hello.schemes.len, scratch.schemes.len) & ~@as(usize, 1);
    @memcpy(scratch.schemes[0..keep], hello.schemes[0..keep]);
    // At most 256 bytes are kept.
    scratch.schemes_len = @intCast(keep);
}

/// RFC 7250: the type of each Certificate, answered when the client listed types. The server's is
/// its credential's form; the client's, asked only when a certificate is requested, is the one
/// the client verification takes (a pinned raw key, or X.509), when the client lists it, and
/// otherwise unanswered: the client then sends X.509 or nothing.
pub fn negotiateTypes(self: *Server, hello: *const ClientHello) void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const own: Hello.CertificateType = switch (self.options.credentials[self.credential.?].identity.form()) {
        .x509 => .x509,
        .raw_public_key => .raw_public_key,
    };
    scratch.server_type = if (hello.server_certificate_types != null) own else null;
    self.session_raw = own == .raw_public_key;
    scratch.client_type = null;
    scratch.peer_raw = false;
    if (self.options.client_auth == .none) return;
    const want: Hello.CertificateType = if (self.options.client_verify == .raw_key) .raw_public_key else .x509;
    if (hello.client_certificate_types) |list| if (ClientHello.admitsType(list, @backingInt(want))) {
        scratch.client_type = want;
        scratch.peer_raw = want == .raw_public_key;
    };
}

/// A resumption's certificate types: server_certificate_type answered, when the client sent it,
/// with the type the session's server proved (no answer reads as X.509, so a client taking raw
/// keys alone would refuse a resumption answered with nothing); no client certificate is asked.
pub fn resumeTypes(self: *Server, hello: *const ClientHello, raw: bool) void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    self.session_raw = raw;
    scratch.server_type = if (hello.server_certificate_types == null) null else if (raw) .raw_public_key else .x509;
    scratch.client_type = null;
    scratch.peer_raw = false;
}

/// DTLS: connection IDs when the client offers them and this server answers them, and the
/// first SRTP profile of the server's the client offered.
pub fn negotiateDatagram(self: *Server, hello: *const ClientHello) void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    scratch.cid_agreed = false;
    self.srtp = null;
    if (self.options.transport != .datagram) return;
    if (self.options.connection_id != null) if (hello.connection_id) |cid| {
        @memcpy(scratch.peer_cid[0..cid.len], cid);
        scratch.peer_cid_len = @intCast(cid.len); // a vector<0..255>
        scratch.cid_agreed = true;
    };
    const offered = hello.srtp orelse return;
    self.srtp = for (self.options.srtp) |profile| {
        var at: usize = 0;
        while (at < offered.len) : (at += 2) {
            if (std.mem.readInt(u16, offered[at..][0..2], .big) == @backingInt(profile)) break;
        } else continue;
        break profile;
    } else null;
}

/// The connection ID a ServerHello answers connection_id with, when it does.
pub fn ownConnectionId(self: *const Server) ?[]const u8 {
    return if (self.scratch.?.cid_agreed) self.options.connection_id else null;
}

fn hasRetryGroup(self: *const Server, hello: *const ClientHello) bool {
    const group = self.scratch.?.retry_group orelse return false;
    return hello.shareFor(group) != null;
}

fn sendRetry(self: *Server, group: Group) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    try self.state.advance(.hello_retry, .initial, .parsed, true);
    // A second hello offers no early data (RFC 8446 section 4.2.10).
    try self.answerEarly(.refused);
    var buffer: [128]u8 = undefined;
    const accepted = scratch.ech.status == .accepted;
    const hrr = try Hello.buildRetry(&buffer, self.options.transport, self.echoedSession(), self.suite.?, group, "", accepted);
    scratch.transcripts.select(self.suite.?);
    if (accepted) {
        // The confirmation covers the inner hello and this retry request with its eight
        // bytes zeroed, as built (RFC 9849 section 7.2.1).
        var confirm = scratch.transcripts.fork();
        defer confirm.deinit();
        try confirm.retry(hrr);
        var digest_buf: [Transcripts.max_digest]u8 = undefined;
        switch (self.suite.?) {
            inline else => |tag| {
                const Hash = suites.Hash(tag);
                const digest = confirm.digest(&digest_buf);
                hrr[hrr.len - 8 ..][0..8].* = Ech.confirmation(Hash, self.options.transport, scratch.client_random.expose(), Ech.retry_accept_label, digest[0..Hash.digest_length]);
            },
        }
    }
    try scratch.transcripts.retry(hrr);
    const dst = try self.reserve(hrr.len);
    @memcpy(dst[0..hrr.len], hrr);
    try scratch.flight.queueMessage(.initial, hrr.len);
    try self.sendCompatCcs();
    self.retried = true;
    scratch.retry_group = group;
}

/// The legacy session id a TLS 1.3 ServerHello echoes: the client's on a stream, none in DTLS
/// (RFC 9147 section 5) or QUIC, where a client sends none.
fn echoedSession(self: *const Server) []const u8 {
    const scratch = self.scratch.?;
    return if (self.options.transport == .datagram) "" else scratch.session[0..scratch.session_len];
}

fn sendCompatCcs(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    // Middlebox compatibility is a stream's: never a ChangeCipherSpec of TLS 1.3 in DTLS.
    if (self.ccs_sent or self.scratch.?.session_len == 0 or self.options.transport == .datagram) return;
    self.ccs_sent = true;
    try self.push(.compat_ccs);
}

/// ServerHello, key schedule, EncryptedExtensions, optional CertificateRequest and the
/// Certificate; the CertificateVerify waits on the signature.
fn sendServerFlight(self: *Server, random: []const u8, response: *const Exchange.Response) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const suite = self.suite.?;
    // A ServerHello: its fixed fields, a session id and the largest key share.
    var hello_buffer: [512 + Exchange.max_share]u8 = undefined;
    const hello = try Hello.buildServer(&hello_buffer, self.options.transport, random[0..32], self.echoedSession(), suite, self.group.?, response.wire(), if (self.pskMode()) self.scratch.?.psk_index else null, self.ownConnectionId());
    try self.state.advance(.server_hello, .initial, .parsed, true);
    scratch.transcripts.select(suite);
    if (scratch.ech.status == .accepted) {
        // The last eight bytes of the random confirm ECH: the inner transcript through this
        // ServerHello with those bytes zeroed (RFC 9849 section 7.2).
        const confirmed = hello[4 + 2 + 24 ..][0..8];
        @memset(confirmed, 0);
        var digest_buf: [Transcripts.max_digest]u8 = undefined;
        switch (suite) {
            inline else => |tag| {
                const Hash = suites.Hash(tag);
                const digest = scratch.transcripts.digestWith(&digest_buf, Hash.digest_length, hello);
                confirmed.* = Ech.confirmation(Hash, self.options.transport, scratch.client_random.expose(), Ech.accept_label, digest[0..Hash.digest_length]);
            },
        }
    }
    try scratch.transcripts.commitOwn(hello);
    const dst = try self.reserve(hello.len);
    @memcpy(dst[0..hello.len], hello);
    try scratch.flight.queueMessage(.initial, hello.len);
    try self.sendCompatCcs();
    var digest_buf: [Transcripts.max_digest]u8 = undefined;
    const hello_hash = scratch.transcripts.digest(&digest_buf);
    switch (suite) {
        inline else => |tag| {
            const Hash = suites.Hash(tag);
            const K = Schedule.Schedule(tag);

            const psk: ?*const [K.length]u8 = if (self.pskMode()) scratch.psk.expose()[0..K.length] else null;
            self.keys = @unionInit(Keys, @tagName(tag), .{ .schedule = undefined, .handshake = .{} });
            errdefer self.keys = null;
            const k = &@field(self.keys.?, @tagName(tag));
            try k.schedule.init(self.options.transport.prefix(), psk, response.agreed.bytes(), hello_hash[0..Hash.digest_length], &k.handshake);
        },
    }
    switch (self.keys.?) {
        inline else => |*k, tag| {
            const len = suites.Hash(tag).digest_length;
            try self.install(.write, .handshake, tag, len, k.handshake.server.expose(), "SERVER_HANDSHAKE_TRAFFIC_SECRET");
            try self.install(.read, .handshake, tag, len, k.handshake.client.expose(), "CLIENT_HANDSHAKE_TRAFFIC_SECRET");
        },
    }
    scratch.psk.deinit();
    try self.sendEncrypted();
    // A resumed handshake is authenticated by the PSK: no certificate either way.
    if (self.pskMode()) return self.finishFlight();
    if (self.options.client_auth != .none) try self.sendRequest();
    try self.sendCertificate();
}

fn sendEncrypted(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    var retry_len: usize = 0;
    for (self.options.ech_keys) |key| retry_len += key.wire().len;
    const dst = try self.reserve(1024 + self.options.parameters.len + retry_len);
    const message = try Hello.buildEncrypted(dst, .{
        // RFC 6066 section 3: a resumed session's name is the session's, never acknowledged.
        .server_name = scratch.server_name_len != 0 and !self.resumed,
        .alpn = self.alpn,
        .parameters = if (self.options.transport == .quic) self.options.parameters else null,
        // A client whose ECH did not decrypt (or was GREASE) learns the current configs.
        .ech_retry = if (scratch.ech.status == .rejected) self.options.ech_keys else &.{},
        .srtp = self.srtp,
        // A resumption answers with its session's type (`resumeTypes`); a provisioned key has
        // no certificate type, and a PSK handshake asks for no client certificate.
        .server_certificate_type = if (self.external) null else scratch.server_type,
        .client_certificate_type = if (self.pskMode()) null else scratch.client_type,
        .record_size_limit = scratch.record_size_answer,
        .early_data = scratch.early_taken,
    });
    try self.state.advance(.encrypted_extensions, .handshake, .parsed, true);
    try self.queueMessage(.handshake, message);
}

fn sendRequest(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    var taken: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
    const allowed = Hello.peerSchemes(self.options.peer_schemes, Hello.verifySchemes(.{ .require_pq_auth = self.options.require_pq_auth }), &taken);
    if (allowed.len == 0) return error.NoSignatureScheme;
    var schemes: [Hello.schemes.len]u16 = undefined;
    for (allowed, schemes[0..allowed.len]) |scheme, *slot| slot.* = @backingInt(scheme);
    var credential: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
    const credential_list: []const Hello.SignatureScheme = if (self.options.accept_delegated) Delegation.offered(self.options.peer_schemes, self.options.require_pq_auth, &credential) else &.{};
    var delegated: [Delegation.schemes.len]u16 = undefined;
    for (credential_list, delegated[0..credential_list.len]) |scheme, *slot| slot.* = @backingInt(scheme);
    const dst = try self.reserve(128 + Authorities.wireLength(self.options.certificate_authorities));
    const message = try Messages.buildCertificateRequest(dst, "", schemes[0..allowed.len], delegated[0..credential_list.len], self.options.certificate_authorities);
    try self.state.advance(.certificate_request, .handshake, .parsed, true);
    try self.queueMessage(.handshake, message);
}

fn sendCertificate(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    const identity = self.options.credentials[self.credential.?].identity;
    const credential = self.options.credentials[self.credential.?];
    const leaf: Messages.Leaf = .{
        .delegated = if (self.delegating) credential.delegated.?.wire() else null,
        .scts = if (self.sends_scts) credential.scts else null,
        .ocsp = if (self.scratch.?.sends_ocsp) credential.ocsp else null,
    };
    var total: usize = 64;
    for (identity.entries()) |der| total += der.len + 5;
    if (leaf.delegated) |bytes| total += bytes.len + 4;
    if (leaf.scts) |bytes| total += bytes.len + 4;
    if (leaf.ocsp) |bytes| total += bytes.len + 8;
    const offered = scratch.compression[0..scratch.compression_len];
    const codec = if (offered.len != 0) Compression.choose(self.options.certificate_compression, offered) else null;
    try self.state.advance(.certificate, .handshake, .parsed, true);
    if (codec) |chosen| compressed: {
        // RFC 8879: the CompressedCertificate takes the Certificate's place, in the transcript too.
        const plain_buf = try self.gpa.alloc(u8, total);
        defer self.gpa.free(plain_buf);
        const plain = try Messages.buildCertificate(plain_buf, "", identity.entries(), leaf);
        const dst = try self.reserve(plain.len);
        const message = Compression.build(dst, chosen, plain) orelse break :compressed;
        try self.queueMessage(.handshake, message);
        return self.signCertificate(identity);
    }
    const dst = try self.reserve(total);
    const message = try Messages.buildCertificate(dst, "", identity.entries(), leaf);
    try self.queueMessage(.handshake, message);
    return self.signCertificate(identity);
}

/// The CertificateVerify content over the transcript through the certificate, and its signature.
fn signCertificate(self: *Server, identity: certificates.Identity) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    var digest_buf: [Transcripts.max_digest]u8 = undefined;
    const content = Messages.signedContent(scratch.sign_content.exposeMut(), true, scratch.transcripts.digest(&digest_buf));
    // Signed content is at most 64 + 33 + 1 + 48 bytes.
    scratch.sign_content_len = @intCast(content.len);
    scratch.signing = true;
    if (self.delegating) {
        const delegated = self.options.credentials[self.credential.?].delegated.?;
        var out: [certificates.PrivateKey.max_signature]u8 = undefined;
        const signature = delegated.sign(content, scratch.sign_noise.expose()[0..delegated.noiseLength()], &out) catch return error.SigningFailed;
        return self.sendCertificateVerify(signature);
    }
    // Cloak signs for a key it holds; a key held elsewhere is the caller's to sign with.
    if (identity.noiseLength()) |noise_length| {
        var out: [certificates.PrivateKey.max_signature]u8 = undefined;
        const signature = Possession.sign(identity, self.scheme, content, scratch.sign_noise.expose()[0..noise_length], &out) catch return error.SigningFailed;
        return self.sendCertificateVerify(signature);
    }
    self.need_now = .sign;
}

/// The server Finished, the application secrets, and then the wait for the client.
fn finishFlight(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    const scratch = self.scratch.?;
    var before_buf: [Transcripts.max_digest]u8 = undefined;
    switch (self.keys.?) {
        inline else => |*k, tag| {
            const Hash = suites.Hash(tag);
            const before = scratch.transcripts.digest(&before_buf);
            var verify_data: [Hash.digest_length]u8 = undefined;
            Labels.finished(Hash, k.schedule.prefix, &verify_data, k.handshake.server.expose(), before[0..Hash.digest_length]);
            const dst = try self.reserve(4 + Hash.digest_length);
            const message = try Messages.buildFinished(dst, &verify_data);
            try self.state.advance(.local_finished, .handshake, .finished, true);
            try self.queueMessage(.handshake, message);
            var after_buf: [Transcripts.max_digest]u8 = undefined;
            const after = scratch.transcripts.digest(&after_buf);
            var app: @TypeOf(k.schedule).Traffic = .{};
            defer app.deinit();
            try k.schedule.application(after[0..Hash.digest_length], &app);
            const len = Hash.digest_length;
            try self.install(.write, .application, tag, len, app.server.expose(), "SERVER_TRAFFIC_SECRET_0");
            self.app_read = @as(Traffic, undefined);
            self.makeTraffic(&self.app_read.?, tag, app.client.expose()[0..len], "CLIENT_TRAFFIC_SECRET_0");
            self.keyLog("EXPORTER_SECRET", k.schedule.exporter.expose());
        },
    }
    scratch.signing = false;
}

/// Decrypts the encrypted_client_hello of a ClientHelloOuter (RFC 9849 section 7.1) and returns
/// the reconstructed ClientHelloInner, owned by the scratch; null when the hello is to be used as
/// it is. A first hello tries each key of its config id (a bounded trial) and a failure to decrypt
/// is no error: the server goes on with the outer hello and offers its retry configurations. A
/// second hello after an accepted first must open under the first one's context.
fn openEch(self: *Server, wire: []const u8, outer: *const ClientHello, second: bool) Client.Error!?[]const u8 {
    @setRuntimeSafety(true);
    const e = &self.scratch.?.ech;
    const body = outer.ech orelse {
        if (second and e.status == .accepted) return error.MissingExtension;
        return null;
    };
    const offer = switch (try Ech.parseOffer(body)) {
        // An inner hello comes only out of an outer one, never from the network.
        .inner => return error.IllegalParameter,
        .outer => |o| o,
    };
    if (second and e.status != .accepted) return null;
    const transport = self.options.transport;
    const inner = if (second) inner: {
        // The same config and suite, no new key.
        if (offer.config_id != e.config_id or offer.suite.kdf != e.suite.kdf or offer.suite.aead != e.suite.aead or offer.enc.len != 0) return error.IllegalParameter;
        if (e.context) |*context| {
            // The first hello's context, its next nonce; no third hello, so it is done with.
            defer {
                context.deinit();
                e.context = null;
            }
            break :inner Ech.openUnder(self.gpa, context, wire, offer, transport) catch |err| return switch (err) {
                error.DecryptFailed => error.EchDecryptFailed,
                else => |other| other,
            };
        }
        // A stateless retry request opened the first hello (`resumeRetry`): its context again,
        // from the enc it kept, at the second nonce.
        var context: Hpke.Context = undefined;
        const opened = (try Ech.open(self.gpa, self.options.ech_keys, wire, offer, &e.enc, 1, transport, &context)) orelse return error.EchDecryptFailed;
        context.deinit();
        break :inner opened;
    } else inner: {
        // Made in the scratch, which keeps it for a second hello.
        e.context = @as(Hpke.Context, undefined);
        errdefer e.context = null;
        const opened = (try Ech.open(self.gpa, self.options.ech_keys, wire, offer, offer.enc, 0, transport, &e.context.?)) orelse {
            e.context = null;
            return self.notDecrypted();
        };
        e.suite = offer.suite;
        e.config_id = offer.config_id;
        e.status = .accepted;
        break :inner opened;
    };
    e.inner.deinit(self.gpa);
    e.inner = inner;
    self.ech_accepted = true;
    return e.inner.expose(); // the inner hello, lent for the handshake; the scratch that owns it outlives every use
}

fn notDecrypted(self: *Server) ?[]const u8 {
    self.scratch.?.ech.status = .rejected;
    return null;
}

/// A ClientHelloInner carries the inner marker and offers TLS 1.3 and nothing older, GREASE
/// aside (RFC 9849 section 7.1): no TLS version before 1.3, and in a datagram neither DTLS 1.0
/// nor 1.2, which DTLS numbers above DTLS 1.3 (0xfeff, 0xfefd).
pub fn checkInner(hello: *const ClientHello) Client.Error!void {
    @setRuntimeSafety(true);
    const body = hello.ech orelse return error.IllegalParameter;
    if ((Ech.parseOffer(body) catch return error.IllegalParameter) != .inner) return error.IllegalParameter;
    if (!hello.offers13()) return error.IllegalParameter;
    var at: usize = 0;
    while (at + 2 <= hello.versions.len) : (at += 2) {
        const v = std.mem.readInt(u16, hello.versions[at..][0..2], .big);
        const grease = v & 0x0f0f == 0x0a0a and v >> 8 == v & 0xff;
        if (!grease and (v < 0x0304 or v == 0xfeff or v == 0xfefd)) return error.IllegalParameter;
    }
}

fn onCertificate(self: *Server, msg: []const u8, epoch: Epoch, boundary: bool) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() != .client_certificate) return error.UnexpectedMessage;
    const scratch = self.scratch.?;
    var probe: [Messages.max_certificates][]const u8 = undefined;
    const limits = self.options.limits;
    const accept: Messages.Accept = .{ .delegated = self.options.accept_delegated };
    const parsed = try Messages.certificate(msg, limits.certificates, limits.chain_bytes, &probe, accept);
    if (parsed.context.len != 0) return error.IllegalParameter;
    if (parsed.count == 0) {
        if (self.options.client_auth == .required) return error.CertificateRequired;
        try self.state.advance(.empty_certificate, epoch, .parsed, boundary);
        try scratch.transcripts.commit(msg);
        return;
    }
    try self.state.advance(.certificate, epoch, .parsed, boundary);
    // The chain outlives this call: a verification request borrows it until answered.
    if (self.held.len != 0) self.gpa.free(self.held);
    self.held = &.{};
    self.held = try self.gpa.dupe(u8, msg);
    const reparsed = try Messages.certificate(self.held, limits.certificates, limits.chain_bytes, &scratch.chain, accept);
    scratch.chain_len = reparsed.count;
    scratch.leaf_key = null;
    scratch.delegated = reparsed.leaf.delegated;
    if (scratch.peer_raw) {
        // The raw key this server selected for the client (RFC 7250), one its policy pins.
        self.pin = try Possession.pinnedKey(scratch.chain[0..scratch.chain_len], self.options.client_verify.raw_key.pins);
        try scratch.transcripts.commit(msg);
        try self.state.advance(.verify_chain, .handshake, .chain, true);
        self.authenticated = true;
        return;
    }
    // A chain where only a pinned raw key is trusted: the client did not take that type.
    if (self.options.client_verify == .raw_key) return error.UnsupportedCertificate;
    try scratch.transcripts.commit(msg);
    switch (self.options.client_verify) {
        .none => try self.state.advance(.verify_chain, .handshake, .chain, true),
        .full => self.need_now = if (self.now == null) .time else .verify,
        .leaf_key => |leaf| {
            // The leaf's key is the trust: its pin, and nothing else of the chain.
            self.pin = try Possession.pinnedLeaf(scratch.chain[0], leaf.pins);
            try self.state.advance(.verify_chain, .handshake, .chain, true);
            self.authenticated = true;
        },
        // unreachable: a pinned-key policy took the raw key above or refused the chain.
        .raw_key => unreachable,
    }
}

fn onCertificateVerify(self: *Server, msg: []const u8, epoch: Epoch, boundary: bool) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() != .client_possession) return error.UnexpectedMessage;
    const scratch = self.scratch.?;
    const parsed = try Messages.certificateVerify(msg);
    var digest_buf: [Transcripts.max_digest]u8 = undefined;
    var content_buf: [Messages.max_signed]u8 = undefined;
    const content = Messages.signedContent(&content_buf, false, scratch.transcripts.digest(&digest_buf));
    if (scratch.delegated_key) |checked| {
        // The credential's key signs, under the one scheme the credential names (RFC 9345
        // section 4.1.3): any other is unoffered.
        try Possession.verifyKey(parsed.scheme, &.{checked.scheme}, checked.key, content, parsed.signature);
        self.delegated_used = true;
    } else {
        var taken: [Hello.max_peer_schemes]Hello.SignatureScheme = undefined;
        try Possession.verifyKey(parsed.scheme, Hello.peerSchemes(self.options.peer_schemes, Hello.verifySchemes(.{ .require_pq_auth = self.options.require_pq_auth }), &taken), scratch.leaf_key orelse try Possession.peerKey(scratch.chain[0], scratch.peer_raw), content, parsed.signature);
    }
    self.peer_scheme = @fromBackingInt(parsed.scheme);
    try self.state.advance(.certificate_verify, epoch, .possession, boundary);
    try scratch.transcripts.commit(msg);
    try PeerChain.prove(self.gpa, .{ .leaf = self.options.keep_peer_leaf, .chain = self.options.keep_peer_chain }, &self.peer, &scratch.peer_chain, scratch.chain[0..scratch.chain_len], scratch.peer_raw);
    self.peer_certificate = true;
}

fn onFinished(self: *Server, msg: []const u8, epoch: Epoch, boundary: bool) Client.Error!void {
    @setRuntimeSafety(true);
    if (self.state.phase() != .client_finished) return error.UnexpectedMessage;
    const scratch = self.scratch.?;
    var before_buf: [Transcripts.max_digest]u8 = undefined;
    switch (self.keys.?) {
        inline else => |*k, tag| {
            const Hash = suites.Hash(tag);
            const received = try Messages.finished(msg, Hash.digest_length);
            const before = scratch.transcripts.digest(&before_buf);
            try Labels.checkFinished(Hash, k.schedule.prefix, k.handshake.client.expose(), before[0..Hash.digest_length], received);
            try self.state.advance(.finished, epoch, .finished, boundary);
            try scratch.transcripts.commit(msg);
            var finished_buf: [Transcripts.max_digest]u8 = undefined;
            try k.schedule.complete(scratch.transcripts.digest(&finished_buf)[0..Hash.digest_length]);
            k.handshake.deinit();
            // Every later exchange starts from the transcript through this Finished.
            if (self.options.post_handshake_auth and scratch.post_auth_offered) {
                self.post_auth = try PostAuth.init(self.gpa, .server, tag, &scratch.transcripts, scratch.client_type == .raw_public_key, self.options.require_pq_auth, self.options.peer_schemes, self.options.certificate_authorities);
                self.post_auth.?.keep = .{ .leaf = self.options.keep_peer_leaf, .chain = self.options.keep_peer_chain };
            }
        },
    }
    const emit = try self.claim();
    emit.* = .{ .secret = .{ .direction = .read, .epoch = .application, .traffic = undefined } };
    self.app_read.?.moveInto(&emit.secret.traffic);
    self.app_read = null;
    try self.establish();
    // A provisioned key authenticates the client; otherwise only a fully verified certificate does.
    self.authenticated = self.external or (self.authenticated and self.options.client_verify != .none);
    try self.issueTickets();
    try self.push(.complete);
}

/// NewSessionTickets, sent under the application keys before the connection is complete. A
/// ticket's session expires a lifetime after its full handshake, and no later than the client's
/// authentication; a resumed session's tickets keep the expiry the first ticket had. Nothing is
/// issued without a key that issues now, or to a client that cannot use PSK-DHE.
fn issueTickets(self: *Server) Client.Error!void {
    @setRuntimeSafety(true);
    const ring_owner = self.options.tickets orelse return;
    if (!self.scratch.?.takes_tickets or self.external) return;
    const now = self.now orelse return;
    var snapshot = ring_owner.acquire() orelse return;
    defer snapshot.release();
    const now_s = types.RealSeconds.fromTimestampClamped(now, .down).raw();
    const key = snapshot.ring().issuing(now_s) orelse return;
    var expires = if (self.resumed) self.scratch.?.session_expires else now_s +| snapshot.ring().lifetime;
    if (self.authenticated) expires = @min(expires, self.scratch.?.client_auth_expires);
    if (expires <= now_s) return;
    const scratch = self.scratch.?;
    const keys = &self.keys.?;
    for (0..tickets_per_handshake) |i| {
        const drawn = scratch.ticket_entropy.expose()[i * ticket_entropy ..][0..ticket_entropy];
        var state: Ticket.State = .{
            .suite = Suite.from13(self.suite.?),
            .datagram = self.options.transport == .datagram,
            .issued = now_s,
            .expires = expires,
            .age_add = std.mem.readInt(u32, drawn[Ticket.salt_length..][0..4], .big),
            .client_authenticated = self.authenticated,
            .client_pin = self.pin,
            .auth_expires = if (self.authenticated) self.scratch.?.client_auth_expires else 0,
            .server_raw = self.session_raw,
            .policy = self.ticketPolicy().*,
            .early = if (self.options.early_data) |early| .{
                .mark = early.guard.mark,
                .issued = .fromTimestampClamped(now, .down),
                .remembered = Ticket.Remembered.fromSlice(early.remembered) catch aegis.assert.never("`validate` bounds what is remembered"),
            } else null,
        };
        defer state.deinit();
        @memcpy(state.alpn[0..self.alpn.len], self.alpn);
        state.alpn_len = @intCast(self.alpn.len); // a protocol name is at most 255 bytes
        @memcpy(state.server_name[0..scratch.server_name_len], scratch.server_name[0..scratch.server_name_len]);
        state.server_name_len = scratch.server_name_len;
        // Each ticket of the connection has its own nonce, so its own PSK (RFC 8446 section 4.6.1).
        const nonce = [1]u8{@intCast(i)}; // two tickets
        switch (keys.*) {
            inline else => |*k, tag| {
                const K = Schedule.Schedule(tag);
                k.schedule.ticketSecret(&nonce, state.secret.exposeMut()[0..K.length]) catch |err| switch (err) {
                    error.InvalidLabel => unreachable, // unreachable: a fixed label and a one-byte nonce
                    error.WrongPhase => return error.WrongPhase,
                };
            },
        }
        // The sealed ticket is ciphertext: it goes to the client as it is.
        var sealed_buf: [Ticket.max_length]u8 = undefined;
        const sealed = Ticket.seal(key, drawn[0..Ticket.salt_length], &state, &sealed_buf);
        const lifetime: u32 = @intCast(@min(expires - now_s, Messages.max_ticket_lifetime)); // positive and at most seven days
        const dst = try self.reserve(4 + 4 + 4 + 2 + 2 + sealed.len + 2 + 8);
        const message = try Messages.buildNewSessionTicket(dst, .{ .lifetime = lifetime, .age_add = state.age_add, .nonce = &nonce, .ticket = sealed, .early_data = if (state.early != null) Messages.quic_early_data else null });
        // Post-handshake: sent, never part of the transcript.
        try scratch.flight.queueMessage(.application, message.len);
    }
}

/// A client's answer to a post-handshake CertificateRequest: its Certificate, CertificateVerify
/// and Finished, each only where the outstanding request's exchange stands.
fn onPostAnswer(self: *Server, kind: Messages.Type, msg: []const u8, epoch: Epoch) Client.Error!void {
    @setRuntimeSafety(true);
    const post = self.post_auth orelse return error.UnexpectedMessage;
    if (self.state.phase() != .connected) return error.UnexpectedMessage;
    if (epoch != .application) return error.WrongEpoch;
    switch (kind) {
        .certificate => try post.onCertificate(msg, self.postPolicy()),
        .certificate_verify => try post.onCertificateVerify(msg),
        .finished => {
            try post.onFinished(msg);
            try self.push(.auth_finished);
        },
        else => return error.UnexpectedMessage,
    }
}

fn onKeyUpdate(self: *Server, msg: []const u8, epoch: Epoch, boundary: bool) Client.Error!void {
    @setRuntimeSafety(true);
    // A client's answer comes whole, with nothing between its messages (RFC 8446 section
    // 4.6.2), and so under one key.
    if (self.post_auth) |post| if (post.midFlight()) return error.UnexpectedMessage;
    try self.state.advance(.key_update, epoch, .parsed, boundary);
    try self.push(.{ .key_update = .{ .request_peer = try Messages.keyUpdate(msg) } });
}

// ---------------------------------------------------------------- results

/// The client's Finished checked: the connection is established, and what `info` lends past the
/// scratch is its own.
pub fn establish(self: *Server) std.mem.Allocator.Error!void {
    const scratch = self.scratch.?;
    self.server_name_copy = try self.gpa.dupe(u8, scratch.server_name[0..scratch.server_name_len]);
    self.established = true;
}

/// Releases handshake scratch once the connection is established and every output was read.
pub fn settle(self: *Server) void {
    @setRuntimeSafety(true);
    if (!self.established or self.pending()) return;
    self.releaseScratch();
    if (self.held.len != 0) {
        self.gpa.free(self.held);
        self.held = &.{};
    }
}

/// What was negotiated, once the connection is established; a later failure leaves it.
pub fn info(self: *const Server) ?Info {
    @setRuntimeSafety(true);
    if (!self.established) return null;
    return .{
        .version = self.version,
        .suite = if (self.suite12) |suite| suites.Suite.from12(suite) else suites.Suite.from13(self.suite.?),
        .group = self.group,
        .alpn = self.alpn,
        .server_name = self.server_name_copy,
        .peer_authenticated = self.authenticated,
        .peer_parameters = self.peer_parameters,
        .resumed = self.resumed,
        .ech_accepted = self.ech_accepted,
        .external_psk = if (self.external and self.psk_identity.len != 0) self.psk_identity else null,
        .srtp = self.srtp,
        .pin = self.pin,
        .peer_scheme = self.peer_scheme,
        .delegated_credential = self.delegated_used,
        .credential = self.credential,
    };
}

pub const ExportError = Client.ExportError;

pub fn exportKeyingMaterial(self: *Server, out: []u8, label: []const u8, context: ?[]const u8) ExportError!void {
    return self.exporter.fill(self, out, label, context);
}

/// Erases what `exportKeyingMaterial` derives from, which refuses from then on: for a stream whose
/// halves run on two tasks, where neither may `wipe`. From either half.
pub fn eraseExporter(self: *Server) void {
    self.exporter.erase(self);
}

test {
    _ = @import("Server_test.zig");
}
