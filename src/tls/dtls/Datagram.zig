//! A DTLS association of either role, DTLS 1.3 (RFC 9147) or DTLS 1.2 (RFC 6347): the third
//! carrier of the one handshake, beside `Connection`'s stream records and `quic.Handshake`'s
//! levels. The caller hands it whole datagrams with `receive`, sends what `send` writes into its
//! buffer, calls `send` again when `timeout` passes, answers each `request` through `provide`,
//! seals application datagrams with `write` and takes received ones from `read`. It owns the
//! records, epochs, replay windows, message sequence, reassembly, the flight and its
//! retransmission timer and the DTLS 1.3 ACKs; it performs no I/O and keeps no clock: every call
//! that can arm or fire the timer takes the caller's monotonic `now`.
//!
//! Invalid datagrams are dropped, never fatal: a record that does not parse, authenticate or
//! clear the replay window leaves the association, its timer and its handshake as they were. A
//! handshake message that the engine refuses ends the association as in TLS.
const std = @import("std");
const aegis = @import("aegis");
const certificates = @import("../../certificates.zig");
const types = certificates.types;
const suites = @import("../crypto/Suite.zig");
const Group = @import("../crypto/Group.zig").Group;
const Client = @import("../handshake/Client.zig");
const Server = @import("../handshake/Server.zig");
const Machine = @import("../handshake/Machine.zig");
const PeerChain = @import("../handshake/PeerChain.zig");
const Flight = @import("../handshake/Flight.zig");
const Services = @import("../handshake/Services.zig");
const Messages = @import("../handshake/Messages.zig");
const Alert = @import("../wire/Alert.zig").Alert;
const Record = @import("Record.zig");
const Buffer = @import("../wire/Buffer.zig");
const RecordLimits = @import("../handshake/RecordLimits.zig");
const Hello = @import("../handshake/Hello.zig");
const Psk = @import("../handshake/Psk.zig");
const Ech = @import("../handshake/Ech.zig");
pub const Admission = @import("Admission.zig");

pub const Suite = suites.Suite;
pub const Version = suites.Version;
pub const Verify = Client.Verify;
pub const Resumption = Client.Resumption;
pub const KeyLog = Client.KeyLog;
pub const Info = Client.Info;
pub const Request = Services.Request;
pub const Answer = Services.Answer;
pub const Service = Services.Service;
pub const VerifyFailure = Services.VerifyFailure;
pub const Credential = Server.Credential;
pub const TicketKeys = Server.TicketKeys;
pub const Srtp = Hello.Srtp;

/// The retransmission timer (RFC 9147 section 5.8.2): the first wait, its doubling cap, and how
/// many retransmissions before the handshake gives up; a handshake with nothing it may send again
/// waits as long for the peer. A message after the handshake is never given up on: past the
/// retransmissions it goes again when the peer is next heard from.
pub const Timing = struct {
    initial: std.Io.Duration = .fromSeconds(1),
    max: std.Io.Duration = .fromSeconds(60),
    retransmissions: u8 = 7,
};

pub const Limits = struct {
    handshake: Client.Limits = .{},
    /// Handshake messages buffered ahead of the next expected one, and their bytes.
    incomplete: usize = 16,
    reassembly: usize = 256 * 1024,
    /// The sent flight kept for retransmission.
    flight: usize = 256 * 1024,
};

pub const ServerName = union(enum) {
    identity,
    name: []const u8,
    none,
};

pub const Options = struct {
    identity: types.Identity,
    verify: Verify,
    server_name: ServerName = .identity,
    suites: []const Suite = Suite.default,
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
    peer_schemes: []const @import("../handshake/Hello.zig").SignatureScheme = &.{},
    /// What a CertificateRequest is answered with, in this client's order, each with its
    /// delegated credential (RFC 9345): the first the request takes that chains to an authority
    /// it names (RFC 8446 section 4.2.4), else the first; borrowed. At most 32, certificates or
    /// raw keys (RFC 7250) or both, of the type the server selects.
    credentials: []const @import("../handshake/Client.zig").Credential = &.{},
    /// certificate_authorities (RFC 8446 section 4.2.4): the DER Names of the anchors this client
    /// trusts, named in a hello offering TLS 1.3, a server's preference among its credentials;
    /// borrowed. None by default; at most 8 KiB on the wire.
    certificate_authorities: []const []const u8 = &.{},
    /// Take a server's delegated credential (RFC 9345): its key proves possession for the
    /// verified certificate that signed it. TLS 1.3, with full verification. Its key signs
    /// under the schemes of `delegated_credentials.schemes` that `peer_schemes` names; a
    /// `peer_schemes` that names none of them is `error.InvalidOptions`.
    accept_delegated: bool = false,
    resumption: ?Resumption = null,
    /// Provisioned keys to offer, borrowed: DTLS 1.3 PSK-DHE, plain or imported (RFC 9258), or one
    /// DTLS 1.2 plain PSK key with its suites listed (CoAP's and LwM2M's PSK mode; no forward
    /// secrecy).
    external_psks: []const Psk.External = &.{},
    /// The largest datagram this end sends, without IP and UDP headers.
    mtu: u16 = 1200,
    timing: Timing = .{},
    /// record_size_limit (RFC 8449): the most plaintext a protected record sent to this end may
    /// carry, as the extension counts it (64 to 2^14 + 1; TLS 1.3 counts the inner content type).
    /// Always offered; null names the version's maximum. Records are held to it only when the
    /// server answers the extension; the peer's bounds this end's records; both stand beside the MTU to the limit the peer names.
    record_size_limit: ?u16 = null,
    /// GREASE (RFC 8701): reserved values in the hello, which servers must ignore, drawn per
    /// connection; a server that refuses them is found now rather than when a real one comes.
    grease: bool = false,
    /// Encrypted Client Hello (RFC 9849 with DTLS 1.3). With a config list it is required: the
    /// association is DTLS 1.3 only, and fails with `EchRejected` when the server does not
    /// accept it (`echRetryConfigs`).
    ech: Ech.Mode = .off,
    /// The hello's extensions in a random order per connection (`Hello.Permutation`), so a server
    /// that depends on one order is found now rather than when a new extension moves it.
    permute_extensions: bool = false,
    /// Keep the certificates the server presents and the path its verification accepted for
    /// `peerChain`: a copy the connection holds until `deinit`. Off, a connection keeps none and
    /// `peerChain` is null.
    keep_peer_chain: bool = false,
    limits: Limits = .{},
    key_log: ?*KeyLog = null,
    generation: types.ConnectionGeneration = .fromRaw(0),
    /// Connection IDs (RFC 9146; RFC 9147 section 9): null offers none; otherwise the connection
    /// ID this end receives records with, borrowed for the association's life, at most 255
    /// bytes. Empty: this end puts the server's on its records but takes none. Records carry
    /// them only when the server answers.
    connection_id: ?[]const u8 = null,
    /// use_srtp (RFC 5764), for WebRTC: the SRTP profiles offered in preference order. The one
    /// the server chose is `Info.srtp`, keyed by `srtpKeys`.
    srtp: []const Srtp = &.{},
};

pub const ServerOptions = struct {
    credentials: []const Credential,
    unknown_name: @FieldType(Server.Options, "unknown_name") = .first,
    suites: []const Suite = Suite.default,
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
    peer_schemes: []const @import("../handshake/Hello.zig").SignatureScheme = &.{},
    client_auth: Server.Auth = .none,
    client_verify: Verify = .none,
    /// certificate_authorities (RFC 8446 section 4.2.4; RFC 5246 section 7.4.4 in TLS 1.2): the
    /// DER Names of the client anchors every CertificateRequest names, a client's preference
    /// among its credentials; borrowed. None by default; at most 8 KiB on the wire.
    certificate_authorities: []const []const u8 = &.{},
    /// Take a client's delegated credential (RFC 9345): TLS 1.3, a client certificate asked for
    /// and fully verified. Its key signs
    /// under the schemes of `delegated_credentials.schemes` that `peer_schemes` names; a
    /// `peer_schemes` that names none of them is `error.InvalidOptions`.
    accept_delegated: bool = false,
    tickets: ?*TicketKeys = null,
    tls12_tickets: bool = false,
    /// Encrypted Client Hello keys (RFC 9849 with DTLS 1.3), borrowed for the life of the
    /// association; `Cookies.check` takes the same.
    ech_keys: []const Ech.Key = &.{},
    /// Provisioned keys, looked up by the offered identity: DTLS 1.3 PSK-DHE, DTLS 1.2 plain PSK
    /// when its suites are listed. With them a server needs no credential.
    external_psk: ?*Psk.Lookup = null,
    mtu: u16 = 1200,
    timing: Timing = .{},
    /// record_size_limit (RFC 8449), answered to a client that offers one: the most plaintext a
    /// protected record sent to this server may carry, as the extension counts it (64 to
    /// 2^14 + 1). Null names the version's maximum. The client's own limit bounds every record
    /// this server seals for it.
    record_size_limit: ?u16 = null,
    /// Keep the certificates the client presents and the path its verification accepted for
    /// `peerChain`: a copy the connection holds until `deinit`. Off, a connection keeps none and
    /// `peerChain` is null.
    keep_peer_chain: bool = false,
    limits: Limits = .{},
    key_log: ?*KeyLog = null,
    /// Ask what to answer the client with once its hello is read (`Service.choose`): credentials,
    /// protocols and the client-certificate policy, by the name, protocols and schemes it offers.
    /// `credentials` may then be empty, for a server that always chooses them.
    choose: bool = false,
    generation: types.ConnectionGeneration = .fromRaw(0),
    /// Connection IDs: null answers none; otherwise the connection ID this server receives
    /// records with when the client offers connection IDs, borrowed for the association's life,
    /// at most 255 bytes (the caller finds the association by it: `connectionIdOf`). Empty:
    /// this server puts the client's on its records but takes none.
    connection_id: ?[]const u8 = null,
    /// use_srtp: the SRTP profiles accepted in preference order; the first the client offered is
    /// chosen (`Info.srtp`). A client offering none of them gets no use_srtp answer.
    srtp: []const Srtp = &.{},
};

pub const Phase = enum(u8) { handshaking, connected, closed, failed };

pub const InitError = Client.InitError || error{InvalidOptions};
pub const Error = Client.Error || Record.SealError || error{
    PeerAlert,
    /// An authenticated record its epoch does not carry (application data under DTLS 1.3's
    /// handshake keys, RFC 9147 section 6.1) or that names no content type (RFC 8446 section 5.4).
    UnexpectedRecord,
    HandshakeTimeout,
    FlightLimit,
    Closed,
    NotConnected,
    /// A key failed to open as many records as its AEAD allows (RFC 9147 section 4.5.3).
    ForgeryLimit,
    /// A key update is still waiting for its acknowledgement.
    UpdatePending,
    /// A NewConnectionId or RequestConnectionId of this end still waits for its acknowledgement,
    /// or a request for connection IDs for its answer (RFC 9147 section 9).
    ConnectionIdPending,
    /// Connection IDs were not agreed, or not in the direction asked for, or one handed out
    /// differs in length from this end's own (the length its records are parsed by).
    NoConnectionIds,
    /// The peer asked for connection IDs more than eight times with no NewConnectionId of this
    /// end's made between them.
    TooManyConnectionIdsRequested,
    /// The peer's connection ID leaves a datagram of this end's MTU no room for a record.
    MtuTooSmall,
    /// This end sent message 0xffff, the last message_seq (RFC 9147 section 5.2): it has none
    /// left for another handshake message (F161).
    MessageSequenceExhausted,
};
pub const ProvideError = Error || error{ StaleToken, NoRequest };
pub const SrtpError = error{ NotConnected, NoSrtp };

const Datagram = @This();

const min_mtu = 256;
const max_mtu = 16 * 1024;
/// Records of application data `receive` holds for `read` per call.
const max_readable = 32;
/// The last records of a write epoch, which application data never takes: the alert that ends the
/// association goes under them, and in DTLS 1.3 ACKs and the KeyUpdate that replaces the epoch.
const held_back = 16;
/// Spare connection IDs kept from the peer; more, and those too long for a record at this end's
/// MTU, are discarded (RFC 9147 section 9).
const max_spare_cids = 4;
/// A NewConnectionId hands out at most this many.
pub const max_new_cids = 8;
/// How many RequestConnectionIds may come with no NewConnectionId of this end made between them.
/// RFC 9147 section 9 lets a peer ask again only once its request was fulfilled, and has no mark
/// that ties a NewConnectionId to a request: one sent unasked that crosses a request is its answer
/// to the peer, which may then ask again, and two wait here. This end keeps one NewConnectionId
/// unacknowledged at a time, so two is what crossing makes; a peer that acknowledged several while
/// it waited for a lost message before them takes them together and may ask once for each. Eight
/// leaves room for that. Only the newest request is kept, so more of them take no memory; past
/// eight the association ends with too_many_cids_requested, as section 9 allows.
const max_waiting_requests = 8;

/// A sent message or ChangeCipherSpec, kept until the peer's answer or ACK covers it.
const Sent = struct {
    kind: enum { message, ccs },
    sequence: u16 = 0,
    /// The record epoch it went out under: 0, 1 (DTLS 1.2) or 2 and up (DTLS 1.3).
    epoch: u64,
    /// The message in its TLS form: type, 24-bit length, body.
    bytes: Buffer = .{},
    /// Bytes of the body this transmission has sent, and whether it has more (or, for an empty
    /// message, its one fragment) to send.
    cursor: usize = 0,
    pending: bool = true,
    acked: bool = false,
    /// DTLS 1.3: one bit per body byte an ACK covered, allocated at the first partial ACK.
    covered: []u8 = &.{},
};

/// What a flight is (RFC 9147 section 5.8.4): the handshake's, or one post-handshake message's,
/// each with a state machine of its own that no other kind interrupts.
pub const Category = enum { handshake, ticket, key_update, new_cid, request_cid };

/// A flight this end sent, kept until the peer's answer or ACK covers it: its messages, its
/// retransmission timer and its place among the records ACKs name.
pub const Outgoing = struct {
    category: Category,
    entries: std.ArrayList(Sent) = .empty,
    bytes: usize = 0,
    /// The flight goes out now: `send` writes its fragments.
    transmitting: bool = true,
    deadline: ?std.Io.Timestamp = null,
    backoff: std.Io.Duration,
    retransmissions: u8 = 0,
    /// An ACK made this flight go again before its timer did: at most once a timer period.
    early: bool = false,
    /// A message after the handshake went out as often as the timer allows with no ACK: no timer
    /// runs, and it goes again when the peer is next heard from.
    resting: bool = false,
    /// Tells this flight from an earlier one in the same slot.
    generation: u32,

    fn done(self: *const Outgoing) bool {
        for (self.entries.items) |entry| if (!entry.acked) return false;
        return true;
    }

    fn sent(self: *const Outgoing) bool {
        for (self.entries.items) |entry| if (!entry.acked and entry.pending) return false;
        return true;
    }
};

/// The handshake's flight, two tickets, and one each of KeyUpdate, NewConnectionId and
/// RequestConnectionId.
const max_flights = 6;

/// Which fragment a sent record carried, for the ACKs that name records (RFC 9147 section 7).
pub const Sent_record = struct { epoch: u64, sequence: u64, slot: u8, generation: u32, entry: u16, offset: u32, len: u32 };

/// A handshake message being reassembled, held as the TLS-form message.
const Partial = struct {
    sequence: u16,
    kind: u8,
    epoch: u64,
    /// Type and length header, then the body.
    buf: Buffer,
    /// One bit per body byte received.
    have: []u8,
    received: usize = 0,

    fn total(self: *const Partial) usize {
        return self.buf.view().len - 4;
    }
};

pub const Readable = struct { bytes: []u8 };

gpa: std.mem.Allocator,
hs: Machine,
services: Services,
role: Machine.Role,
mtu: u16,
timing: Timing,
limits: Limits,
/// RFC 8449: what protected records may carry each way, as the handshake negotiated; beside the
/// MTU, which bounds whole datagrams.
record_limits: RecordLimits = .{},
phase_now: Phase = .handshaking,
failure_now: ?Error = null,
alert_sent: ?Alert = null,
alert_received: ?Alert = null,
negotiated: ?Info = null,
// Records.
/// The next record sequence of epoch 0.
plain_sequence: u64 = 0,
/// Write and read epochs, keyed by their number; at most a handshake epoch and two application
/// epochs live at once.
writers: [3]?Record.Epoch = @splat(null),
readers: [3]?Record.Epoch = @splat(null),
/// The epoch new handshake messages and application data go out under.
write_current: u64 = 0,
// Handshake messages: the next message_seq each way. They never wrap (RFC 9147 section 5.2): past
// 0xffff no message is new, and this end can send none (F161).
send_sequence: u32 = 0,
receive_sequence: u32 = 0,
partials: std.ArrayList(Partial) = .empty,
partial_bytes: usize = 0,
/// The flights this side sent, kept for retransmission, and their bytes together.
flights: [max_flights]?Outgoing = @splat(null),
flight_bytes: usize = 0,
generations: u32 = 0,
/// The peer's first message_seq of the flight answering ours (RFC 9147 section 5.8.1): a message
/// below it is one our flight answered, one from it on answers ours.
answer_from: u32 = 0,
/// Part of the peer's answer to our flight arrived. The timer runs on until the whole answer has
/// made the engine speak again (or the handshake ends); then our flight is done.
answered: bool = false,
/// Since when this end, with no flight of its own whose timer would end the handshake, waits for the
/// peer (`mindWait`).
waiting_since: ?std.Io.Timestamp = null,
/// A handshake message in the datagram being received brought bytes not held before.
heard: bool = false,
/// The peer's ChangeCipherSpec (DTLS 1.2) arrived before the message preceding it.
ccs_waiting: bool = false,
/// DTLS 1.3: records of the peer's handshake flight to acknowledge, and whether an ACK is due.
acks: std.ArrayList([2]u64) = .empty,
ack_due: bool = false,
/// When the ACK becomes due (DTLS 1.3): a quarter of the retransmission wait after the first
/// record it names, so the records arriving meanwhile share it; a flight of this end's that
/// answers them first stops it (RFC 9147 section 7.1; BoringSSL's delay, which its test runner
/// holds a peer to).
ack_at: ?std.Io.Timestamp = null,
/// A record joined `acks` since the receive loop last looked.
ack_noted: bool = false,
/// DTLS 1.3: records arrived under keys this end does not hold yet: an ACK of nothing tells the
/// peer to send its flight again (RFC 9147 section 7.1).
empty_ack_due: bool = false,
/// A handshake record joined `acks` in the datagram being received.
acked_now: bool = false,
/// The records the flights went out in, newest last, for the peer's ACKs to name.
sent_records: [64]Sent_record = undefined,
sent_records_len: usize = 0,
sent_records_at: usize = 0,
/// The server has taken the client's first hello: its message_seq numbers the handshake.
started: bool = false,
/// The peer's address is proven (a cookie, a path validated otherwise, or its handshake keys);
/// until then a server sends at most three times what it received (RFC 9147 section 5.1).
validated: bool = true,
received_bytes: usize = 0,
sent_bytes: usize = 0,
// Application data.
readable: [max_readable]Readable = undefined,
readable_len: usize = 0,
readable_at: usize = 0,
close_due: bool = false,
fatal_due: ?Alert = null,
/// DTLS 1.3: the lowest epoch the peer's next handshake message may come under. Past its
/// KeyUpdate, the epoch after: handshake messages do not span key changes (RFC 8446 section 5.1).
message_floor: u64 = 0,
/// DTLS 1.3: the read epochs below `retire_below` are erased once `retire_at` passed: kept a
/// while after a record opened under a newer one, for the records a reordering path still brings
/// (RFC 9147 section 8).
retire_below: u64 = 0,
retire_at: ?std.Io.Timestamp = null,
/// The write epoch the fatal alert goes under: the current one, or DTLS 1.3's handshake epoch
/// while this end's Finished has not gone out, the peer reading no newer one until it has it.
fatal_epoch: u64 = 0,
/// This end's DTLS 1.3 Finished went out: its flight was sent whole once.
finished_sent: bool = false,
// Connection IDs.
/// The one this end receives with, when it offered or answers connection IDs.
own_cid: [Record.max_cid]u8 = undefined,
own_cid_len: u8 = 0,
/// The peer's, which records this end sends carry, once the hellos agreed on connection IDs.
peer_cid: [Record.max_cid]u8 = undefined,
peer_cid_len: u8 = 0,
cids_agreed: bool = false,
/// Whether the hellos' agreement has been read from the engine (at the first keys).
cids_known: bool = false,
/// The newest authenticated record, by epoch and sequence, and whether the last `receive`
/// brought one newer still (RFC 9146 section 6).
newest: ?[2]u64 = null,
received_newest: bool = false,
/// DTLS 1.3: connection IDs the peer handed out for later use, oldest first.
spare_cids: [max_spare_cids][Record.max_cid]u8 = undefined,
spare_cid_lens: [max_spare_cids]u8 = undefined,
spare_cid_count: u8 = 0,
/// What the peer's unanswered RequestConnectionId asks for, the newest where several wait.
cids_requested: u8 = 0,
/// RequestConnectionIds since this end last made a NewConnectionId (`max_waiting_requests`).
cid_requests_waiting: u8 = 0,
/// This end's RequestConnectionId is unanswered.
cid_request_open: bool = false,

pub fn client(gpa: std.mem.Allocator, options: Options) InitError!Datagram {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    try checkCommon(options.mtu, options.timing);
    const identity = Client.reference(options.identity);
    const sni: []const u8 = switch (options.server_name) {
        .identity => switch (identity) {
            .dns => |name| name,
            else => "",
        },
        .name => |name| name,
        .none => "",
    };
    const hs = try Client.init(gpa, .{
        .hello = .{
            .transport = .datagram,
            .suites = options.suites,
            .min_version = options.min_version,
            .max_version = options.max_version,
            .groups = options.groups,
            .sni = sni,
            .alpn = options.alpn,
            .require_alpn = options.require_alpn,
            .require_hybrid = options.require_hybrid,
            .require_pq_auth = options.require_pq_auth,
            .peer_schemes = options.peer_schemes,
            .accept_delegated = options.accept_delegated,
            .certificate_authorities = options.certificate_authorities,
            .connection_id = options.connection_id,
            .srtp = options.srtp,
            .record_size_limit = options.record_size_limit,
        },
        .resumption = options.resumption,
        .external_psks = options.external_psks,
        .grease = options.grease,
        .ech = options.ech,
        .permute_extensions = options.permute_extensions,
        .identity = identity,
        .verify = options.verify,
        .credentials = options.credentials,
        .limits = options.limits.handshake,
        .compat = false,
        .key_log = options.key_log,
        .generation = options.generation,
        .keep_peer_chain = options.keep_peer_chain,
    });
    var self: Datagram = .{
        .gpa = gpa,
        .hs = Machine.forClient(hs),
        .services = .init(options.generation),
        .role = .client,
        .mtu = options.mtu,
        .timing = clamped(options.timing),
        .limits = options.limits,
    };
    self.keepOwnCid(options.connection_id);
    return self;
}

/// A server association for a client `Cookies.check` admitted, or one on a path validated
/// otherwise (`.{}`). With no admission the address is unproven: the association answers at most
/// three times the bytes it received until the client's handshake keys prove it.
pub fn server(gpa: std.mem.Allocator, options: ServerOptions, admission: ?Admission) InitError!Datagram {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    try checkCommon(options.mtu, options.timing);
    const hs = try Server.init(gpa, .{
        .transport = .datagram,
        .suites = options.suites,
        .min_version = options.min_version,
        .max_version = options.max_version,
        .groups = options.groups,
        .alpn = options.alpn,
        .require_alpn = options.require_alpn,
        .require_hybrid = options.require_hybrid,
        .require_pq_auth = options.require_pq_auth,
        .peer_schemes = options.peer_schemes,
        .credentials = options.credentials,
        .unknown_name = options.unknown_name,
        .client_auth = options.client_auth,
        .client_verify = options.client_verify,
        .certificate_authorities = options.certificate_authorities,
        .accept_delegated = options.accept_delegated,
        .tickets = options.tickets,
        .tls12_tickets = options.tls12_tickets,
        .ech_keys = options.ech_keys,
        .external_psk = options.external_psk,
        .limits = options.limits.handshake,
        .key_log = options.key_log,
        .choose = options.choose,
        .generation = options.generation,
        .keep_peer_chain = options.keep_peer_chain,
        .connection_id = options.connection_id,
        .srtp = options.srtp,
        .record_size_limit = options.record_size_limit,
    });
    var self: Datagram = .{
        .gpa = gpa,
        .hs = .{ .state = .{ .server = hs } },
        .services = .init(options.generation),
        .role = .server,
        .mtu = options.mtu,
        .timing = clamped(options.timing),
        .limits = options.limits,
        .validated = admission != null,
    };
    errdefer self.hs.deinit();
    self.keepOwnCid(options.connection_id);
    if (admission) |admitted| if (admitted.retry) |*retry| {
        // The association starts where the stateless retry request left the handshake.
        var buffer: [320]u8 = undefined;
        const hrr = Hello.buildRetry(&buffer, .datagram, "", retry.suite, if (retry.asked) retry.group else null, retry.cookieBytes(), retry.ech == .accepted) catch return error.InvalidOptions;
        if (retry.ech == .accepted) Ech.confirmRetry(.datagram, retry.suite, &retry.ech.accepted.random, retry.helloHash(), hrr) catch return error.InvalidOptions;
        self.hs.resumeRetry(retry.suite, retry.group, retry.helloHash(), retry.fingerprint, hrr, retry.ech) catch return error.InvalidOptions;
    };
    return self;
}

/// The engine validated the option: at most 255 bytes.
fn keepOwnCid(self: *Datagram, cid: ?[]const u8) void {
    const own = cid orelse return;
    @memcpy(self.own_cid[0..own.len], own);
    self.own_cid_len = @intCast(own.len); // validated at 255 bytes
}

/// A wait at std's resolution, for the timers' arithmetic: checked, the unit carried.
const Span = aegis.units.Duration(.nanosecond, i96);

/// A quarter of `wait`, rounded toward zero: an ACK's delay (RFC 9147 section 7.1).
fn quarter(wait: std.Io.Duration) std.Io.Duration {
    return (Span.fromIoDuration(wait, .exact).divTrunc(4) catch aegis.assert.never("4 is neither zero nor -1")).toIoDuration();
}

/// `wait`, or `cap` where `wait` is longer.
fn shorter(wait: Span, cap: std.Io.Duration) std.Io.Duration {
    const limit = Span.fromIoDuration(cap, .exact);
    return (if (wait.compare(limit) == .gt) limit else wait).toIoDuration();
}

fn checkCommon(mtu: u16, timing: Timing) InitError!void {
    if (mtu < min_mtu or mtu > max_mtu) return error.InvalidOptions;
    const initial = Span.fromIoDuration(timing.initial, .exact);
    if (initial.compare(.fromRaw(0)) != .gt or Span.fromIoDuration(timing.max, .exact).compare(initial) == .lt) return error.InvalidOptions;
}

/// `timing` with waits that added to the caller's clock never overflow it.
fn clamped(timing: Timing) Timing {
    return .{ .initial = aegis.units.clampSpan(timing.initial), .max = aegis.units.clampSpan(timing.max), .retransmissions = timing.retransmissions };
}

pub fn deinit(self: *Datagram) void {
    @setRuntimeSafety(true);
    for (&self.writers) |*slot| if (slot.*) |*e| e.deinit();
    for (&self.readers) |*slot| if (slot.*) |*e| e.deinit();
    self.dropPartials();
    self.partials.deinit(self.gpa);
    self.dropFlights();
    self.acks.deinit(self.gpa);
    self.hs.deinit();
    self.* = undefined;
}

pub fn phase(self: *const Datagram) Phase {
    return self.phase_now;
}

/// The first failure, if the association failed.
pub fn failure(self: *const Datagram) ?Error {
    return self.failure_now;
}

pub fn alerts(self: *const Datagram) struct { sent: ?Alert, received: ?Alert } {
    return .{ .sent = self.alert_sent, .received = self.alert_received };
}

/// The certificates the peer presented and the path its verification accepted, with
/// `keep_peer_chain`: as `Connection.peerChain`. Valid until `deinit`.
pub fn peerChain(self: *const Datagram) ?PeerChain.View {
    if (self.info() == null) return null;
    return self.hs.peerChain();
}

/// What the handshake negotiated; null before it completes, and so for good when it fails. A
/// failure after it leaves it, and `failure` tells of that. What it lends is valid until `deinit`.
pub fn info(self: *const Datagram) ?Info {
    return self.negotiated;
}

/// After a failure with `EchRejected`: the ECHConfigList the server offered for a retry on a new
/// association, authenticated by its public name, or empty when it offered none (ECH securely
/// disabled for it). Null for every other outcome. Valid until `deinit`.
pub fn echRetryConfigs(self: *const Datagram) ?[]const u8 {
    return self.hs.echRetryConfigs();
}

/// Keying material, as `Connection.exportKeyingMaterial`: `WrongPhase` before the handshake completes
/// and after a failure, which erases the secret it derives from.
pub fn exportKeyingMaterial(self: *const Datagram, out: []u8, label: []const u8, context: ?[]const u8) Client.ExportError!void {
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now == .failed) return error.WrongPhase;
    return self.hs.exportKeyingMaterial(out, label, context);
}

pub const ConnectionIds = struct {
    /// The one this end's records arrive with, by which the caller finds the association.
    receive: []const u8,
    /// The peer's, which this end's records carry.
    send: []const u8,
};

/// The connection IDs the hellos agreed on (RFC 9146), either of them possibly empty; null when
/// they agreed on none, or before the hellos. Records under keys carry them. They lie in the
/// association: `receive` stays as it is, `send` until the peer's next one takes its place, in this
/// end's `receive` or `useSpareConnectionId`.
pub fn connectionIds(self: *const Datagram) ?ConnectionIds {
    if (!self.cids_agreed) return null;
    return .{ .receive = self.own_cid[0..self.own_cid_len], .send = self.peer_cid[0..self.peer_cid_len] };
}

/// The connection ID on the first record of a received datagram, for finding its association
/// before any `receive`: `length` is the length of the connection IDs this end hands out (each
/// association's own, which a deployment keeps fixed, since a record does not say it). Null for
/// a datagram whose first record carries none (a hello, a record of a connection without
/// connection IDs) or that is too short.
pub fn connectionIdOf(datagram: []const u8, length: usize) ?[]const u8 {
    @setRuntimeSafety(true);
    if (datagram.len == 0 or length == 0 or length > Record.max_cid) return null;
    const first = datagram[0];
    if (first == Record.tls12_cid) {
        if (datagram.len < Record.header12 + length) return null;
        return datagram[11..][0..length];
    }
    // DTLS 1.3's unified header with its C bit (RFC 9147 section 4).
    if (first & 0xe0 == 0x20 and first & 0x10 != 0) {
        if (datagram.len < 1 + length) return null;
        return datagram[1..][0..length];
    }
    return null;
}

/// Whether the last `receive` authenticated a record newer, by epoch and sequence, than every
/// record before it: with connection IDs, the condition on which a caller may follow the peer to
/// the address that datagram came from, once its own check shows the address can answer (RFC
/// 9146 section 6). A replayed or reordered datagram never qualifies.
pub fn receivedNewest(self: *const Datagram) bool {
    return self.received_newest;
}

/// Keys for SRTP (RFC 5764 section 4.2): the master keys and salts of the profile use_srtp
/// agreed (`Info.srtp`), from the "EXTRACTOR-dtls_srtp" exporter. The caller erases them with
/// `deinit`.
pub fn srtpKeys(self: *const Datagram) SrtpError!SrtpKeys {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now != .connected) return error.NotConnected;
    const profile = (self.negotiated orelse return error.NotConnected).srtp orelse return error.NoSrtp;
    var keys: SrtpKeys = .{ .profile = profile, .material = .init(@splat(0)), .client = self.role == .client };
    const len = 2 * (keyLength(profile) + saltLength(profile));
    // No context: in DTLS 1.2 that differs from an empty one (RFC 5764 section 4.2, RFC 5705).
    self.hs.exportKeyingMaterial(keys.material.exposeMut()[0..len], "EXTRACTOR-dtls_srtp", null) catch {
        keys.deinit();
        return error.NotConnected;
    };
    return keys;
}

/// SRTP master keys and salts for both directions (RFC 5764 section 4.2). The slices borrow
/// this value until `deinit`.
pub const SrtpKeys = struct {
    profile: Srtp,
    /// The exporter's output: the client's key, the server's key, the client's salt, the
    /// server's salt.
    material: aegis.Secret([2 * (32 + 14)]u8),
    /// This end is the client.
    client: bool,

    /// The key and salt this end protects its SRTP and SRTCP with.
    pub fn localKey(self: *const SrtpKeys) []const u8 {
        return self.part(.key, self.client);
    }
    pub fn localSalt(self: *const SrtpKeys) []const u8 {
        return self.part(.salt, self.client);
    }
    /// The key and salt the peer's packets are checked and opened with.
    pub fn remoteKey(self: *const SrtpKeys) []const u8 {
        return self.part(.key, !self.client);
    }
    pub fn remoteSalt(self: *const SrtpKeys) []const u8 {
        return self.part(.salt, !self.client);
    }

    fn part(self: *const SrtpKeys, which: enum { key, salt }, client_side: bool) []const u8 {
        const key = keyLength(self.profile);
        const salt = saltLength(self.profile);
        const bytes = self.material.expose();
        return switch (which) {
            .key => bytes[if (client_side) 0 else key..][0..key],
            .salt => bytes[2 * key + if (client_side) 0 else salt ..][0..salt],
        };
    }

    pub fn deinit(self: *SrtpKeys) void {
        self.material.deinit();
    }
};

// A negotiated profile is one this end listed, and options list only profiles cloak keys for.
fn keyLength(profile: Srtp) usize {
    return profile.keyLength() orelse aegis.assert.never("a negotiated SRTP profile is one cloak keys for");
}
fn saltLength(profile: Srtp) usize {
    return profile.saltLength() orelse aegis.assert.never("a negotiated SRTP profile is one cloak keys for");
}
/// The DTLS version, once the hellos chose it.
fn dtls13(self: *const Datagram) bool {
    return self.hs.version() == .tls13;
}

// ---------------------------------------------------------------- services

/// The service the handshake is waiting for, if any. Answer it with `provide`. A failure of the
/// association ends a request still open, and what it lent: null from then on.
pub fn request(self: *Datagram) ?Request {
    if (self.phase_now == .failed or self.phase_now == .closed) return null;
    return self.services.request(self.hs);
}

pub fn provide(self: *Datagram, token: types.Token, answer: Answer) ProvideError!void {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now == .failed or self.phase_now == .closed) return error.Closed;
    self.services.answer(self.hs, token, answer) catch |err| switch (err) {
        error.InvalidEntropy, error.StaleToken, error.NoRequest => |open| return open,
        else => |fatal| return self.fail(fatal),
    };
    self.pump() catch |err| return self.fail(err);
}

fn fail(self: *Datagram, err: Error) Error {
    @setRuntimeSafety(true);
    if (self.phase_now == .failed) return err;
    self.failure_now = err;
    if (err != error.PeerAlert and err != error.HandshakeTimeout and err != error.Closed) {
        const handshake_epoch = !self.finished_sent and self.dtls13() and find(&self.writers, 2) != null;
        self.fatal_epoch = if (handshake_epoch) 2 else self.write_current;
        self.fatal_due = switch (err) {
            error.FlightLimit => .internal_error,
            error.TooManyConnectionIdsRequested => .too_many_cids_requested,
            error.UnexpectedRecord => .unexpected_message,
            else => self.services.alertFor(err),
        };
    }
    // A client whose ECH the server refused completes its last flight to that server before
    // ech_required, as a stream does (RFC 9849 section 6.1.6): the flight goes once, then the
    // alert, under the keys that flight ends with.
    const parting = err == error.EchRejected and self.flightOf(.handshake) != null;
    if (parting) self.fatal_epoch = self.write_current;
    self.phase_now = .failed;
    self.hs.wipe();
    // The read keys go now; the write keys once the fatal alert went out under them.
    eraseAll(&self.readers);
    if (self.fatal_due == null) eraseAll(&self.writers);
    self.dropPartials();
    for (&self.flights) |*slot| if (slot.*) |*flight| if (!parting or flight.category != .handshake) self.dropFlight(flight);
    return err;
}

/// The association closed: nothing is read or written after it, so the keys go, and with them
/// whatever was still to be sent and the timers it had.
fn end(self: *Datagram) void {
    self.phase_now = .closed;
    eraseAll(&self.readers);
    eraseAll(&self.writers);
    self.dropPartials();
    self.dropFlights();
    self.acks.clearRetainingCapacity();
    self.ack_at = null;
    self.ack_due = false;
    self.empty_ack_due = false;
    self.waiting_since = null;
    self.close_due = false;
}

// ---------------------------------------------------------------- the engine

/// Delivers buffered complete messages in order, then moves the engine's outputs into the flight
/// and the key slots, until the engine waits on a service or on the peer.
fn pump(self: *Datagram) Error!void {
    @setRuntimeSafety(true);
    while (true) {
        try self.drainEngine();
        if (self.phase_now == .failed) return;
        if (self.hs.need() != .none or self.hs.pending()) return;
        if (self.ccs_waiting and self.hs.awaitingCcs()) {
            self.ccs_waiting = false;
            try self.hs.receiveCcs();
            continue;
        }
        if (!try self.deliverNext()) return;
    }
}

/// Hands the engine the next message if it is complete.
fn deliverNext(self: *Datagram) Error!bool {
    @setRuntimeSafety(true);
    const index = for (self.partials.items, 0..) |p, i| {
        if (p.sequence == self.receive_sequence) break i;
    } else return false;
    const partial = &self.partials.items[index];
    // Plaintext held from before the peer's keys whose turn comes once they are in, or with the
    // peer's ChangeCipherSpec due first: the genuine message comes under the keys, so this one can
    // only be forged. It goes, and its place waits for the genuine one; handed to the engine it
    // would end the association (F148, as F82 for plaintext arriving after the keys).
    if (partial.epoch == 0 and (self.plaintextClosed() or self.hs.awaitingCcs())) {
        self.freePartial(self.partials.orderedRemove(index));
        return false;
    }
    if (partial.received != partial.total()) return false;
    // A message after the peer's KeyUpdate under the epoch it retired (F150).
    if (partial.epoch != 0 and partial.epoch < self.message_floor) return error.RecordAlignment;
    const taken = self.partials.orderedRemove(index);
    defer self.freePartial(taken);
    self.receive_sequence = @as(u32, taken.sequence) + 1;
    // The connection-ID messages are the carrier's: the engine never sees them.
    if (taken.kind == request_connection_id or taken.kind == new_connection_id) {
        try self.onCidMessage(taken.kind, taken.buf.view()[4..], taken.epoch);
        return true;
    }
    // A DTLS 1.3 server ACKs the client's final flight, and either side a post-handshake message.
    try self.hs.receive(taken.buf.view(), self.engineEpoch(taken.epoch), true);
    return true;
}

/// The engine's epoch of a record epoch: plaintext, handshake keys, application keys.
fn engineEpoch(self: *const Datagram, epoch: u64) Flight.Epoch {
    if (epoch == 0) return .initial;
    if (!self.dtls13()) return .application;
    return if (epoch == 2) .handshake else .application;
}

fn drainEngine(self: *Datagram) Error!void {
    @setRuntimeSafety(true);
    var emit: Flight.Emit = undefined;
    while (self.hs.pop(&emit)) {
        defer Flight.eraseEmit(&emit);
        switch (emit) {
            .message => |m| try self.queueMessage(m.epoch, self.hs.flightBytes(m.start, m.len)),
            .secret => |*s| try self.installSecret(s.direction, s.epoch, &s.traffic),
            .keys12 => |*k| try self.install12(k.direction, &k.keys),
            .change_cipher_spec => try self.queue(.{ .kind = .ccs, .epoch = 0 }, .handshake),
            .compat_ccs => return error.UnexpectedMessage,
            .key_update => |u| try self.onPeerKeyUpdate(u.request_peer),
            .ticket => {},
            .record_limits => |limits| self.record_limits = limits,
            .refuse_renegotiation => {},
            // Post-handshake authentication is a stream's: a datagram never offers or keeps it.
            .auth_response, .auth_finished => return error.UnexpectedMessage,
            .complete => {
                self.hs.settle();
                self.negotiated = self.hs.info();
                self.phase_now = .connected;
            },
            .rejected => return error.EchRejected,
            // Early data is QUIC's: a datagram never offers or takes any.
            .early_offer, .early_secret, .early_data => return error.UnexpectedMessage,
        }
    }
    self.hs.recycle();
}

/// The hellos' agreement on connection IDs, read from the engine when the first keys arrive: the
/// hellos are processed by then, and no record before them carries a connection ID.
fn learnCids(self: *Datagram) Error!void {
    @setRuntimeSafety(true);
    if (self.cids_known) return;
    self.cids_known = true;
    const peer = self.hs.peerConnectionId() orelse return;
    if (!self.fits(peer.len, self.mtu)) return error.MtuTooSmall;
    @memcpy(self.peer_cid[0..peer.len], peer);
    self.peer_cid_len = @intCast(peer.len); // a vector<0..255>
    self.cids_agreed = true;
}

/// Whether a datagram of `mtu` bytes holds a record with a connection ID of `cid` bytes and at
/// least a byte of a handshake message in it.
fn fits(self: *const Datagram, cid: usize, mtu: u16) bool {
    // DTLS 1.2's longest: the explicit nonce of GCM and CCM and a whole tag.
    const overhead = if (self.dtls13()) Record.overhead13(cid) else Record.overhead12(.aes_128_gcm, cid);
    return overhead + 12 + 1 <= mtu;
}

/// The connection ID this end's protected records carry: the peer's, when agreed.
fn sendCid(self: *const Datagram) []const u8 {
    return if (self.cids_agreed) self.peer_cid[0..self.peer_cid_len] else "";
}

/// The length of the connection ID the peer's protected records carry: this end's own.
fn receiveCidLen(self: *const Datagram) usize {
    return if (self.cids_agreed) self.own_cid_len else 0;
}

fn installSecret(self: *Datagram, direction: Flight.Direction, epoch: Flight.Epoch, traffic: *const Flight.Traffic) Error!void {
    @setRuntimeSafety(true);
    try self.learnCids();
    const number: u64 = switch (epoch) {
        .initial => unreachable, // the engine installs no plaintext keys
        .handshake => 2,
        .application => 3,
    };
    switch (direction) {
        .read => claim(&self.readers, number).init13(traffic.suite, number, traffic.secret.expose()[0..traffic.len]),
        .write => {
            claim(&self.writers, number).init13(traffic.suite, number, traffic.secret.expose()[0..traffic.len]);
            // Application data waits for the application epoch; the handshake epoch carries the
            // rest of the flight until then.
            if (number > self.write_current) self.write_current = number;
        },
    }
}

fn install12(self: *Datagram, direction: Flight.Direction, keys: *const Flight.Keys12) Error!void {
    @setRuntimeSafety(true);
    try self.learnCids();
    switch (direction) {
        .read => claim(&self.readers, 1).init12(keys.cipher, keys.keyBytes(), keys.ivBytes()),
        .write => {
            claim(&self.writers, 1).init12(keys.cipher, keys.keyBytes(), keys.ivBytes());
            self.write_current = 1;
        },
    }
}

/// The slot epoch `number` is made in: a free one, the one holding that number, or the oldest
/// epoch's; an epoch held there is erased first. Epochs are never copied out of their slots.
fn claim(slots: *[3]?Record.Epoch, number: u64) *Record.Epoch {
    const index = for (slots, 0..) |*slot, i| {
        const held = if (slot.*) |*held| held else break i;
        if (held.number == number) break i;
    } else oldest: {
        var oldest: usize = 0;
        for (slots, 0..) |*slot, i| if (slot.*.?.number < slots[oldest].?.number) {
            oldest = i;
        };
        break :oldest oldest;
    };
    if (slots[index]) |*held| held.deinit();
    slots[index] = @as(Record.Epoch, undefined);
    return &slots[index].?;
}

fn eraseAll(slots: *[3]?Record.Epoch) void {
    for (slots) |*slot| if (slot.*) |*e| {
        e.deinit();
        slot.* = null;
    };
}

/// The write keys of epoch `number`, to read.
fn writer(self: *const Datagram, number: u64) ?*const Record.Epoch {
    for (&self.writers) |*slot| if (slot.*) |*e| if (e.number == number) return e;
    return null;
}

fn find(slots: *[3]?Record.Epoch, number: u64) ?*Record.Epoch {
    for (slots) |*slot| if (slot.*) |*e| if (e.number == number) return e;
    return null;
}

fn onPeerKeyUpdate(self: *Datagram, request_peer: bool) Error!void {
    @setRuntimeSafety(true);
    // The next read epoch joins the current one, which stays until a record opens under the new.
    const current = self.highestRead() orelse return error.UnexpectedMessage;
    current.next(claim(&self.readers, current.number + 1));
    self.message_floor = current.number + 1;
    // A request while our own update is still unacknowledged is answered by that one.
    if (request_peer) self.keyUpdate(false) catch |err| switch (err) {
        error.UpdatePending => {},
        else => |e| return e,
    };
}

fn highestRead(self: *Datagram) ?*Record.Epoch {
    var best: ?*Record.Epoch = null;
    for (&self.readers) |*slot| if (slot.*) |*e| {
        if (best == null or e.number > best.?.number) best = e;
    };
    return best;
}

/// The engine's message joins a flight under the epoch it names: the handshake's, or in DTLS 1.3
/// a NewSessionTicket's own.
fn queueMessage(self: *Datagram, epoch: Flight.Epoch, message: []const u8) Error!void {
    @setRuntimeSafety(true);
    const number: u64 = switch (epoch) {
        .initial => 0,
        .handshake => 2,
        .application => if (self.dtls13()) self.messageEpoch() else 1,
    };
    // DTLS 1.2's NewSessionTicket is part of the server's handshake flight (RFC 5077).
    const category: Category = if (self.dtls13() and message[0] == 4) .ticket else .handshake;
    try self.queueOwn(category, number, message);
}

/// The epoch this end's next message after the handshake goes under: the current one, or while a
/// KeyUpdate waits for its ACK, the one it brings. No handshake message follows a KeyUpdate under
/// the keys it ends (RFC 8446 section 5.1, F150).
fn messageEpoch(self: *Datagram) u64 {
    return self.write_current + @intFromBool(self.flightOf(.key_update) != null);
}

/// Copies `message` into a new entry of a flight of `category` under record epoch `epoch`.
fn queueOwn(self: *Datagram, category: Category, epoch: u64, message: []const u8) Error!void {
    @setRuntimeSafety(true);
    var bytes: Buffer = .{};
    errdefer bytes.free(self.gpa);
    @memcpy(try bytes.ensure(self.gpa, message.len), message);
    const sequence = std.math.cast(u16, self.send_sequence) orelse return error.MessageSequenceExhausted;
    try self.queue(.{ .kind = .message, .epoch = epoch, .bytes = bytes, .sequence = sequence }, category);
    self.send_sequence = @as(u32, sequence) + 1;
}

fn queue(self: *Datagram, entry: Sent, category: Category) Error!void {
    @setRuntimeSafety(true);
    const flight = switch (category) {
        .handshake => blk: {
            if (self.flightOf(.handshake)) |held| {
                // Output after the peer spoke, or after our last flight was done with, starts a
                // new flight: the old one is acknowledged by it.
                if (!self.answered and self.receive_sequence == self.answer_from and !held.done()) break :blk held;
                self.dropFlight(held);
            }
            self.answered = false;
            // A handshake flight acknowledges the peer's before it implicitly (RFC 9147 section 7.1).
            if (self.phase_now == .handshaking) {
                self.acks.clearRetainingCapacity();
                self.ack_at = null;
            }
            break :blk try self.openFlight(.handshake);
        },
        // Each post-handshake message is a flight of its own (RFC 9147 section 5.8.4).
        else => try self.openFlight(category),
    };
    // A flight holds a message at least.
    errdefer if (flight.entries.items.len == 0) self.dropFlight(flight);
    if (self.flight_bytes + entry.bytes.view().len > self.limits.flight) return error.FlightLimit;
    try flight.entries.append(self.gpa, entry);
    flight.bytes += entry.bytes.view().len;
    self.flight_bytes += entry.bytes.view().len;
    // A message behind a KeyUpdate waits for the keys it goes under (`flightAcknowledged`).
    flight.transmitting = category == .handshake or entry.epoch <= self.write_current;
    flight.deadline = null;
    // The peer's answer to this flight starts at the message it sends next.
    if (category == .handshake) self.answer_from = self.receive_sequence;
}

fn flightOf(self: *Datagram, category: Category) ?*Outgoing {
    for (&self.flights) |*slot| if (slot.*) |*flight| if (flight.category == category) return flight;
    return null;
}

fn openFlight(self: *Datagram, category: Category) Error!*Outgoing {
    for (&self.flights) |*slot| if (slot.* == null) {
        self.generations +%= 1;
        slot.* = .{ .category = category, .backoff = self.timing.initial, .generation = self.generations };
        return &slot.*.?;
    };
    return error.FlightLimit;
}

fn slotOf(self: *const Datagram, flight: *const Outgoing) u8 {
    for (&self.flights, 0..) |*slot, i| if (slot.*) |*held| if (held == flight) return @intCast(i);
    unreachable; // every flight lives in a slot
}

fn dropFlight(self: *Datagram, flight: *Outgoing) void {
    for (flight.entries.items) |*entry| {
        entry.bytes.free(self.gpa);
        if (entry.covered.len != 0) self.gpa.free(entry.covered);
    }
    flight.entries.deinit(self.gpa);
    self.flight_bytes -= flight.bytes;
    self.flights[self.slotOf(flight)] = null;
}

fn dropFlights(self: *Datagram) void {
    for (&self.flights) |*slot| if (slot.*) |*flight| self.dropFlight(flight);
}

/// A flight is being written by `send`.
fn transmitting(self: *const Datagram) bool {
    for (self.flights) |slot| if (slot) |flight| if (flight.transmitting) return true;
    return false;
}

fn dropPartials(self: *Datagram) void {
    for (self.partials.items) |p| self.freePartial(p);
    self.partials.clearRetainingCapacity();
}

fn freePartial(self: *Datagram, held: Partial) void {
    var p = held;
    self.partial_bytes -= p.buf.view().len + p.have.len;
    p.buf.free(self.gpa);
    self.gpa.free(p.have);
}

// ---------------------------------------------------------------- receiving

/// Processes one datagram from the peer, in place: its records are opened in `datagram`, and the
/// application data `read` returns points into it until the next `receive`.
pub fn receive(self: *Datagram, datagram: []u8, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now == .failed or self.phase_now == .closed) return error.Closed;
    self.retireExpired(now);
    self.readable_len = 0;
    self.readable_at = 0;
    self.received_bytes +|= datagram.len;
    self.acked_now = false;
    self.heard = false;
    self.received_newest = false;
    const connected_before = self.phase_now == .connected;
    var rest = datagram;
    while (Record.split(rest, self.receiveCidLen())) |next| {
        rest = next.rest;
        self.onRecord(next, now) catch |err| return self.fail(err);
        if (self.phase_now == .failed or self.phase_now == .closed) return;
        if (self.ack_noted) {
            self.ack_noted = false;
            if (self.ack_at == null) self.ack_at = now.addDuration(quarter(self.ackWait()));
        }
        // Each record's messages reach the engine before the next record is opened: the keys a
        // ServerHello or ChangeCipherSpec brings open the records after it in the same datagram.
        self.pump() catch |err| return self.fail(err);
    }
    self.mindWait(now);
    if (self.phase_now == .connected) {
        // The handshake is over and the peer answered our last flight: it needs no more.
        if (self.answered) {
            if (self.flightOf(.handshake)) |flight| self.dropFlight(flight);
            self.answered = false;
        }
        // What no flight of ours answers is ACKed when `ack_at` comes (RFC 9147 section 7.1),
        // but the client's final flight at a server at once: it ends the client's handshake. The
        // server's last handshake flight is answered by the client's final one, never ACKed.
        if (self.dtls13() and self.acked_now and !connected_before and self.role == .server) self.ack_due = true;
        // The peer is there: a message that rested goes again.
        if (self.received_newest) for (&self.flights) |*slot| if (slot.*) |*flight| if (flight.resting and !flight.done()) restartTransmission(flight);
    }
}

/// RFC 8449: a protected record whose plaintext would pass the record_size_limit this end named,
/// told by its length; DTLS may drop it (section 4), as it drops any record it cannot take.
fn overLimit(self: *const Datagram, keys: *const Record.Epoch, body_len: usize) bool {
    const explicit = if (keys.version == .dtls12) keys.cipher.explicitNonceLength12() else 0;
    return body_len > explicit + keys.cipher.tagLength() + self.record_limits.receive;
}

/// The most content a record of write epoch `epoch` carries: 2^14 bytes, or what the peer's
/// record_size_limit leaves (RFC 8449), which binds protected records only. DTLS 1.3 records, and
/// DTLS 1.2 records with a connection ID (RFC 9146), carry their content type inside.
fn sealLimit(self: *const Datagram, epoch: u64) usize {
    // Plaintext records are cut to the peer's limit too, once it is known (`Connection.sealLimit`).
    if (epoch == 0) return RecordLimits.content(self.record_limits.send, false);
    const keys = self.writer(epoch) orelse return Record.max_content;
    return RecordLimits.content(self.record_limits.send, keys.version == .dtls13 or self.sendCid().len != 0);
}

/// The most plaintext one `write` takes: what a datagram of the MTU holds beside the record's
/// header, connection ID and tag, or fewer under the peer's record_size_limit (RFC 8449).
pub fn writeLimit(self: *const Datagram) usize {
    return @min(self.sealLimit(self.write_current), self.mtu -| self.recordOverhead(self.write_current));
}

fn onRecord(self: *Datagram, next: Record.Split, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    switch (next.kind) {
        .classic => |header| {
            if (header.epoch == 0) return self.onPlaintext(next.record, header, now);
            // With a connection ID of its own agreed, this end takes protected records only with
            // it, and never one without (RFC 9146 section 3).
            if (header.cid_len != self.receiveCidLen()) return;
            const keys = find(&self.readers, header.epoch) orelse return;
            if (keys.version != .dtls12 or self.overLimit(keys, next.record.len - header.length)) return;
            const opened = keys.open12(next.record, header) catch |err| {
                if (err == error.NoContentType) return error.UnexpectedRecord;
                if (keys.exhausted()) return error.ForgeryLimit;
                return;
            };
            self.validated = true;
            self.noteNewest(header.epoch, opened.sequence);
            try self.onOpened(opened, header.epoch, now);
        },
        .unified => |header| {
            // A connection ID only when one of this end's was agreed (RFC 9147 section 9).
            if (header.cid.len != self.receiveCidLen()) return;
            const keys = self.readEpoch(header.epoch_bits) orelse {
                // A client without the keys yet, as when the datagram with the ServerHello was
                // lost: an ACK of what it has, or of nothing, asks for the flight again (RFC 9147
                // section 7.1). A server has its client's handshake keys from its own hello on.
                if (self.phase_now == .handshaking and self.role == .client) {
                    if (self.acks.items.len != 0 and self.write_current >= 2) self.ack_due = true else self.empty_ack_due = true;
                }
                return;
            };
            if (self.overLimit(keys, next.record.len - header.length)) return;
            const opened = keys.open13(next.record, header) catch |err| {
                if (err == error.NoContentType) return error.UnexpectedRecord;
                if (keys.exhausted()) return error.ForgeryLimit;
                return;
            };
            const number = keys.number;
            // Only the client's handshake keys open this: its address is proven.
            self.validated = true;
            self.noteNewest(number, opened.sequence);
            // A record under a newer read epoch retires the ones before it, after a while (RFC
            // 9147 section 8: records of an older epoch SHOULD still be processed).
            if (number >= 3 and number > self.retire_below) {
                self.retire_below = number;
                self.retire_at = now.addDuration(old_epoch_kept);
            }
            try self.onOpened(opened, number, now);
        },
    }
}

fn noteNewest(self: *Datagram, epoch: u64, sequence: u64) void {
    if (self.newest) |held| if (epoch < held[0] or (epoch == held[0] and sequence <= held[1])) return;
    self.newest = .{ epoch, sequence };
    self.received_newest = true;
}

/// The read epoch whose low two bits match: the newest, during and after the handshake.
fn readEpoch(self: *Datagram, bits: u2) ?*Record.Epoch {
    var best: ?*Record.Epoch = null;
    for (&self.readers) |*slot| if (slot.*) |*e| {
        if (e.version != .dtls13 or @as(u2, @truncate(e.number)) != bits) continue;
        if (best == null or e.number > best.?.number) best = e;
    };
    return best;
}

/// How long the read epochs before a newer one stay: two maximum segment lifetimes (RFC 9293's
/// two minutes each), after which no delayed copy of their records remains; BoringSSL keeps the
/// same.
const old_epoch_kept: std.Io.Duration = aegis.units.Duration(.second, i64).fromRaw(4 * 60).toIoDuration();

/// Erases the read epochs whose keeping time passed, at the association's next receive or send:
/// no timer of its own wakes the caller for it.
fn retireExpired(self: *Datagram, now: std.Io.Timestamp) void {
    const when = self.retire_at orelse return;
    if (now.compare(.lt, when)) return;
    self.retire_at = null;
    self.retireReadBefore(self.retire_below);
}

fn retireReadBefore(self: *Datagram, number: u64) void {
    for (&self.readers) |*slot| if (slot.*) |*e| {
        // The handshake epoch stays while the handshake may still retransmit into it.
        if (e.number >= 3 and e.number < number) {
            e.deinit();
            slot.* = null;
        }
    };
}

fn onPlaintext(self: *Datagram, record: []u8, header: Record.Header12, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    const body = record[header.length..];
    switch (record[0]) {
        22 => try self.onHandshake(body, 0, header.sequence, now),
        20 => {
            // DTLS 1.2's ChangeCipherSpec: one byte, 1. It takes effect in message order.
            if (body.len != 1 or body[0] != 1 or self.dtls13()) return;
            if (self.hs.awaitingCcs()) try self.hs.receiveCcs() else self.ccs_waiting = true;
        },
        21 => {
            // An alert before any key: believed only while the handshake has no keys to check it.
            if (body.len != 2 or self.readers[0] != null or self.readers[1] != null or self.readers[2] != null) return;
            try self.onAlert(body);
        },
        26 => {
            // An ACK in the clear, from a DTLS 1.3 peer with no keys to send it under (RFC 9147
            // section 7): it names plaintext records only, and an empty one makes the handshake
            // flight go again early, once a timer period (section 7.1). It counts once DTLS 1.3 is
            // settled: before, the peer may speak DTLS 1.2, which has no ACK.
            if (self.phase_now != .handshaking or !self.hs.settled13()) return;
            try self.onAck(body, true, now);
        },
        else => {},
    }
}

fn onOpened(self: *Datagram, opened: Record.Opened, epoch: u64, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    switch (opened.content) {
        .handshake => try self.onHandshake(opened.bytes, epoch, opened.sequence, now),
        .application => {
            // DTLS 1.3's handshake keys protect no application data (RFC 9147 section 6.1): the
            // peer that holds them sent it, so the association ends.
            if (epoch == 2 and self.dtls13()) return error.UnexpectedRecord;
            // Application data only once the peer's Finished has been verified. It does not stand
            // for an ACK of a client's final flight: a server may send it before that flight
            // arrives (RFC 9147 section 5.8.1).
            if (self.phase_now != .connected or self.readable_len == max_readable) return;
            self.readable[self.readable_len] = .{ .bytes = opened.bytes };
            self.readable_len += 1;
        },
        .alert => if (opened.bytes.len == 2) try self.onAlert(opened.bytes),
        .ack => if (self.dtls13()) try self.onAck(opened.bytes, false, now),
        else => {},
    }
}

fn onAlert(self: *Datagram, body: []const u8) Error!void {
    const alert: Alert = @fromBackingInt(@intCast(body[1]));
    self.alert_received = alert;
    if (alert == .close_notify) return self.end();
    // Passed over as on a stream: a warning where the version has them, which it may before the
    // ServerHello, and user_canceled in either, whose close_notify follows (RFC 8446 section 6.1).
    if (body[0] == 1 and (alert == .user_canceled or self.hs.warningsAllowed())) return;
    return error.PeerAlert;
}

/// Handshake fragments of one record (RFC 9147 section 5.5).
fn onHandshake(self: *Datagram, body: []const u8, epoch: u64, record_sequence: ?u64, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    var rest = body;
    var any_new = false;
    // A record is ACKed when each of its fragments was processed or held, a repeat's too; one
    // with a fragment dropped is not (RFC 9147 section 7: an ACK of it could deadlock).
    var any_fragment = false;
    var any_dropped = false;
    // A fragment that cannot be taken is dropped from a plaintext record, which anyone on the path
    // can forge (RFC 9147 section 4.5.2), and refused from one under keys, which only the peer
    // can have sent: it would never be taken however often it came (F160).
    const keyed = epoch != 0;
    while (rest.len != 0) {
        if (rest.len < 12) return if (keyed) error.DecodeError else {};
        const kind = rest[0];
        const length = std.mem.readInt(u24, rest[1..4], .big);
        const sequence = std.mem.readInt(u16, rest[4..6], .big);
        const offset = std.mem.readInt(u24, rest[6..9], .big);
        const fragment_len = std.mem.readInt(u24, rest[9..12], .big);
        if (rest.len - 12 < fragment_len) return if (keyed) error.DecodeError else {};
        const fragment = rest[12..][0..fragment_len];
        rest = rest[12 + fragment_len ..];
        // The fragment must lie inside its message.
        if (@as(u32, offset) + fragment_len > length) return if (keyed) error.DecodeError else {};
        // In usize: a 24-bit length plus its header can pass 2^24 (F77).
        if (@as(usize, length) + 4 > self.limits.handshake.message) return if (keyed) error.HandshakeLimit else {};
        // A server numbers the handshake from the client's first hello it takes: 0, or 1 and up
        // after a cookie exchange (RFC 6347 section 4.2.2).
        if (self.role == .server and !self.started) {
            if (kind != 1 or epoch != 0 or sequence > 3) continue;
            self.started = true;
            self.receive_sequence = sequence;
            self.send_sequence = sequence;
            self.answer_from = sequence;
            self.hs.firstSequence(sequence);
            // The server's first record carries the hello's record sequence (RFC 6347 section
            // 4.2.1), whatever a stateless exchange before it used.
            if (record_sequence) |number| self.plain_sequence = number;
        }
        any_fragment = true;
        if (sequence < self.receive_sequence) {
            // An older message: the peer retransmitted, so our answer to it was lost.
            self.onRetransmission(sequence, offset, now);
            continue;
        }
        const ahead = sequence - self.receive_sequence;
        // New plaintext messages end where keys begin: once the peer's keys are in, a plaintext
        // message can only be forged, and it is dropped rather than refused, which would end the
        // association (F82).
        if (epoch == 0 and self.plaintextClosed()) continue;
        if (ahead >= self.limits.incomplete) {
            any_dropped = true;
            continue;
        }
        switch (try self.absorb(kind, length, sequence, offset, fragment, epoch)) {
            .added => any_new = true,
            .held => {},
            .dropped => any_dropped = true,
        }
    }
    // Part of the peer's answer: our flight need not go again whole, but the timer runs on until
    // the answer is complete (DTLS 1.3 then ACKs what it has instead).
    // Part of the peer's handshake answers our handshake flight; a message after the handshake
    // answers no flight (RFC 9147 section 7.1).
    if (any_new and self.phase_now == .handshaking) {
        self.answered = true;
        self.heard = true;
        // In DTLS 1.3 a message of the peer's next flight acknowledges this end's flight whole
        // (RFC 9147 section 7.1): it goes no more, and the ACK of what came, on its timer, asks
        // for the rest. DTLS 1.2, and a handshake whose version is still open, keep the timer:
        // the flight goes again until the answer is whole.
        if (self.hs.settled13()) if (self.flightOf(.handshake)) |flight| self.dropFlight(flight);
    }
    if (any_fragment and !any_dropped) if (record_sequence) |number| try self.noteAck(epoch, number);
}

/// Whether the peer's plaintext messages are over: its handshake (DTLS 1.3) or ChangeCipherSpec
/// (DTLS 1.2) keys are in, or the handshake is done.
fn plaintextClosed(self: *const Datagram) bool {
    if (self.phase_now != .handshaking) return true;
    for (&self.readers) |*slot| if (slot.* != null) return true;
    return false;
}

/// Copies a fragment into its message: `added` when it brought bytes not held before, `held` when
/// all were, `dropped` when it could not be kept.
///
/// Every fragment of a message names the same type, length and epoch, and bytes that overlap
/// agree (F77). A fragment that disagrees with what is held is dropped when what is held came
/// under keys; plaintext held is no evidence against plaintext arriving, so there the newer wins
/// and a forged fragment that came first is undone by the genuine one after it; a fragment under
/// keys always wins over plaintext.
fn absorb(self: *Datagram, kind: u8, length: u24, sequence: u16, offset: u24, fragment: []const u8, epoch: u64) Error!enum { added, held, dropped } {
    @setRuntimeSafety(true);
    for (self.partials.items, 0..) |*p, i| {
        if (p.sequence != sequence) continue;
        const agrees = p.kind == kind and p.total() == length and p.epoch == epoch and overlapAgrees(p, offset, fragment);
        if (agrees) break;
        if (epoch < p.epoch or (epoch == p.epoch and epoch != 0)) return .dropped;
        self.freePartial(self.partials.orderedRemove(i));
        break;
    }
    const partial = for (self.partials.items) |*p| {
        if (p.sequence == sequence) break p;
    } else blk: {
        const need = 4 + @as(usize, length) + (@as(usize, length) + 7) / 8;
        if (self.partials.items.len == self.limits.incomplete or self.partial_bytes + need > self.limits.reassembly) return .dropped;
        var buf: Buffer = .{};
        errdefer buf.free(self.gpa);
        const message = try buf.ensure(self.gpa, 4 + @as(usize, length));
        const have = try self.gpa.alloc(u8, (@as(usize, length) + 7) / 8);
        errdefer self.gpa.free(have);
        @memset(have, 0);
        message[0] = kind;
        std.mem.writeInt(u24, message[1..4], length, .big);
        try self.partials.append(self.gpa, .{ .sequence = sequence, .kind = kind, .epoch = epoch, .buf = buf, .have = have });
        self.partial_bytes += message.len + have.len;
        break :blk &self.partials.items[self.partials.items.len - 1];
    };
    var added = false;
    for (fragment, 0..) |byte, i| {
        const at = @as(usize, offset) + i;
        const bit = @as(u8, 1) << @intCast(at % 8);
        if (partial.have[at / 8] & bit != 0) continue;
        partial.buf.bytes()[4 + at] = byte;
        partial.have[at / 8] |= bit;
        partial.received += 1;
        added = true;
    }
    return if (added) .added else .held;
}

/// Whether the bytes of a fragment that are already held are the same.
fn overlapAgrees(partial: *const Partial, offset: u24, fragment: []const u8) bool {
    for (fragment, 0..) |byte, i| {
        const at = @as(usize, offset) + i;
        if (partial.have[at / 8] & (@as(u8, 1) << @intCast(at % 8)) != 0 and partial.buf.view()[4 + at] != byte) return false;
    }
    return true;
}

/// The peer sent an old message again. One our handshake flight answers means our flight was
/// lost: it goes again once for the peer's repeated flight, at its last message's first
/// fragment (as BoringSSL answers a repeated Finished; RFC 6347 section 4.2.4), and at most once
/// a half timer period. One of the flight answering ours means our ACK of it was lost (DTLS
/// 1.3): its record joins the ACK list, and the ACK goes again on its timer.
fn onRetransmission(self: *Datagram, sequence: u16, offset: u24, now: std.Io.Timestamp) void {
    if (sequence >= self.answer_from) return;
    if (@as(u32, sequence) + 1 != self.answer_from or offset != 0) return;
    const flight = self.flightOf(.handshake) orelse return;
    if (flight.transmitting) return;
    // Twice the time left against the whole wait: half a period, with no division.
    if (flight.deadline) |when| if (Span.fromIoDuration(now.durationTo(when), .exact).saturatingMul(2).compare(Span.fromIoDuration(flight.backoff, .exact)) == .gt) {
        // Retransmitted within half a period of our own: the timer will do it.
        return;
    };
    restartTransmission(flight);
}

fn restartTransmission(flight: *Outgoing) void {
    for (flight.entries.items) |*entry| if (!entry.acked) {
        entry.cursor = 0;
        entry.pending = true;
    };
    flight.transmitting = true;
    flight.resting = false;
}

/// An ACK left part of a flight unacknowledged, or named nothing: the rest goes again now
/// rather than at the timer (RFC 9147 section 7.2), once a timer period, so that ACKs, forged
/// ones in the clear included, never make a flight go more than twice a period.
fn retransmitEarly(flight: *Outgoing) void {
    if (flight.transmitting or flight.early or flight.done()) return;
    flight.early = true;
    restartTransmission(flight);
}

fn noteAck(self: *Datagram, epoch: u64, sequence: u64) Error!void {
    if (epoch == 0) {
        // A plaintext record of the handshake (a ServerHello, a hello after a retry request) is
        // named too (RFC 9147 section 7's example): listed while the version is still open, it
        // starts the ACK's timer once DTLS 1.3 is settled.
        if (self.phase_now != .handshaking) return;
    } else if (!self.dtls13() or epoch < 2) return;
    for (self.acks.items) |held| if (held[0] == epoch and held[1] == sequence) {
        if (epoch != 0) self.acked_now = true;
        return;
    };
    // The newest 64 records: an older one dropped from the list is ACKed no more, and its sender
    // retransmits it.
    if (self.acks.items.len == 64) _ = self.acks.orderedRemove(0);
    try self.acks.append(self.gpa, .{ epoch, sequence });
    if (epoch == 0) {
        if (self.hs.settled13()) self.ack_noted = true;
        return;
    }
    self.acked_now = true;
    self.ack_noted = true;
}

/// The retransmission wait an ACK's delay is a quarter of: the handshake flight's, as it has
/// grown, or the first.
fn ackWait(self: *Datagram) std.Io.Duration {
    const flight = self.flightOf(.handshake) orelse return self.timing.initial;
    return flight.backoff;
}

/// `plaintext`: the ACK came in the clear, so it speaks for plaintext records alone: an ACK's
/// epoch is at least that of each record it names (RFC 9147 section 7), and one in the clear is
/// proof of nothing under keys. A forged one holds back at most a plaintext flight's next
/// retransmission; the peer's own timer brings it again.
fn onAck(self: *Datagram, body: []const u8, plaintext: bool, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    _ = now;
    if (body.len < 2) return;
    const len = std.mem.readInt(u16, body[0..2], .big);
    if (len % 16 != 0 or body.len != 2 + @as(usize, len)) return;
    if (len == 0) {
        // An ACK of nothing: the peer has none of the handshake flight it can read.
        if (self.phase_now == .handshaking) if (self.flightOf(.handshake)) |flight| retransmitEarly(flight);
        return;
    }
    var touched: [max_flights]bool = @splat(false);
    var at: usize = 2;
    while (at < body.len) : (at += 16) {
        const epoch = std.mem.readInt(u64, body[at..][0..8], .big);
        const sequence = std.mem.readInt(u64, body[at + 8 ..][0..8], .big);
        if (plaintext and epoch != 0) continue;
        for (self.sent_records[0..self.sent_records_len]) |sent| {
            if (sent.epoch != epoch or sent.sequence != sequence) continue;
            const flight = if (self.flights[sent.slot]) |*held| held else continue;
            if (flight.generation != sent.generation) continue;
            try self.cover(flight, sent);
            touched[sent.slot] = true;
        }
    }
    for (&self.flights, touched) |*slot, hit| {
        if (!hit) continue;
        const flight = if (slot.*) |*held| held else continue;
        if (flight.done()) try self.flightAcknowledged(flight) else retransmitEarly(flight);
    }
}

/// Marks the bytes a record carried as received by the peer.
fn cover(self: *Datagram, flight: *Outgoing, sent: Sent_record) Error!void {
    @setRuntimeSafety(true);
    if (sent.entry >= flight.entries.items.len) return;
    const entry = &flight.entries.items[sent.entry];
    if (entry.acked) return;
    const body = bodyLength(entry.*);
    if (sent.offset == 0 and sent.len == body) {
        entry.acked = true;
        return;
    }
    if (entry.covered.len == 0) {
        entry.covered = try self.gpa.alloc(u8, (body + 7) / 8);
        @memset(entry.covered, 0);
    }
    for (sent.offset..sent.offset + sent.len) |i| entry.covered[i / 8] |= @as(u8, 1) << @intCast(i % 8);
    for (0..body) |i| if (!covers(entry.covered, i)) return;
    entry.acked = true;
}

/// A whole flight is acknowledged: it is done with, and a KeyUpdate moves the write keys on and
/// sends the messages made behind it. The peer ACKs a message it holds for its turn too, and reads
/// them in order: a KeyUpdate counts once every message before it is acknowledged, so the peer has
/// its keys before a record goes under them, and no message is left under an epoch long retired.
fn flightAcknowledged(self: *Datagram, flight: *Outgoing) Error!void {
    @setRuntimeSafety(true);
    if (flight.category != .key_update) self.dropFlight(flight);
    const update = self.flightOf(.key_update) orelse return;
    if (!update.done()) return;
    update.transmitting = false;
    update.deadline = null;
    const sequence = update.entries.items[0].sequence;
    for (&self.flights) |*slot| if (slot.*) |*held| if (held.entries.items[0].sequence < sequence) return;
    self.dropFlight(update);
    const current = find(&self.writers, self.write_current) orelse return error.UnexpectedMessage;
    // Epochs never wrap; a sender stops at 2^48 (RFC 9147 section 8).
    if (current.number + 1 >= 1 << 48) return error.RecordLimit;
    const number = current.number + 1;
    current.next(claim(&self.writers, number));
    self.write_current = number;
    for (&self.flights) |*slot| if (slot.*) |*held| for (held.entries.items) |entry| if (entry.epoch == number) restartTransmission(held);
}

// ---------------------------------------------------------------- connection IDs

const request_connection_id = 9;
const new_connection_id = 10;

/// How a NewConnectionId's connection IDs are to be used (RFC 9147 section 9).
pub const Usage = enum(u8) {
    /// One of them from the next record on.
    immediate = 0,
    /// Kept for a later path.
    spare = 1,
};

/// DTLS 1.3: a NewConnectionId or RequestConnectionId from the peer (RFC 9147 section 9).
fn onCidMessage(self: *Datagram, kind: u8, body: []const u8, epoch: u64) Error!void {
    @setRuntimeSafety(true);
    // After the handshake and under its application keys only.
    if (!self.dtls13() or self.phase_now != .connected or epoch < 3) return error.UnexpectedMessage;
    if (kind == request_connection_id) {
        // The peer sends with this end's connection ID, so this end must have one.
        if (!self.cids_agreed or self.own_cid_len == 0) return error.UnexpectedMessage;
        if (body.len != 1) return error.InvalidLength;
        // One that comes while another waits takes its place: it is what the peer asks for now.
        if (self.cid_requests_waiting == max_waiting_requests) return error.TooManyConnectionIdsRequested;
        self.cid_requests_waiting += 1;
        self.cids_requested = body[0];
        return;
    }
    // The peer receives with connection IDs of its own: those it hands out replace them.
    if (!self.cids_agreed or self.peer_cid_len == 0) return error.UnexpectedMessage;
    if (body.len < 3) return error.InvalidLength;
    const list_len = std.mem.readInt(u16, body[0..2], .big);
    if (body.len != 2 + @as(usize, list_len) + 1) return error.InvalidLength;
    const usage = std.enums.fromInt(Usage, body[body.len - 1]) orelse return error.IllegalParameter;
    var list = body[2..][0..list_len];
    var first = true;
    var count: usize = 0;
    while (list.len != 0) {
        const len = list[0];
        if (len == 0) return error.IllegalParameter;
        if (list.len < 1 + @as(usize, len)) return error.InvalidLength;
        const cid = list[1..][0..len];
        list = list[1 + @as(usize, len) ..];
        count += 1;
        if (first and usage == .immediate) {
            if (!self.fits(len, self.mtu)) return error.MtuTooSmall;
            @memcpy(self.peer_cid[0..len], cid);
            self.peer_cid_len = len;
        } else if (self.spare_cid_count < max_spare_cids and self.fits(len, self.mtu)) {
            const i = self.spare_cid_count;
            @memcpy(self.spare_cids[i][0..len], cid);
            self.spare_cid_lens[i] = len;
            self.spare_cid_count += 1;
        }
        first = false;
    }
    if (usage == .immediate and count == 0) return error.IllegalParameter;
    self.cid_request_open = false;
}

/// DTLS 1.3: hands the peer connection IDs to send with, `usage` saying when (RFC 9147 section
/// 9). Each must have the length of this end's own, by which its records are parsed; the caller
/// routes datagrams carrying any of them to this association. One NewConnectionId at a time, of
/// at most `max_new_cids`; it also answers the peer's request (`connectionIdsRequested`), with
/// fewer than it asked for or, as spares, none. While a KeyUpdate of this end waits for its ACK,
/// the message waits behind it.
pub fn newConnectionIds(self: *Datagram, cids: []const []const u8, usage: Usage) Error!void {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now != .connected) return error.NotConnected;
    if (!self.dtls13()) return error.UnexpectedMessage;
    if (!self.cids_agreed or self.own_cid_len == 0) return error.NoConnectionIds;
    if (cids.len > max_new_cids or (usage == .immediate and cids.len == 0)) return error.NoConnectionIds;
    for (cids) |cid| if (cid.len != self.own_cid_len) return error.NoConnectionIds;
    if (self.flightOf(.new_cid) != null) return error.ConnectionIdPending;
    var buffer: [4 + 2 + max_new_cids * (1 + Record.max_cid) + 1]u8 = undefined;
    const body_len = 2 + cids.len * (1 + @as(usize, self.own_cid_len)) + 1;
    buffer[0] = new_connection_id;
    std.mem.writeInt(u24, buffer[1..4], @intCast(body_len), .big); // at most 2,051 bytes
    std.mem.writeInt(u16, buffer[4..6], @intCast(body_len - 3), .big); // as above
    var at: usize = 6;
    for (cids) |cid| {
        buffer[at] = self.own_cid_len;
        @memcpy(buffer[at + 1 ..][0..cid.len], cid);
        at += 1 + cid.len;
    }
    buffer[at] = @backingInt(usage);
    try self.queueOwn(.new_cid, self.messageEpoch(), buffer[0 .. at + 1]);
    // The peer's request is answered, whole or not: it may ask again (RFC 9147 section 9).
    self.cids_requested = 0;
    self.cid_requests_waiting = 0;
}

/// DTLS 1.3: asks the peer for `count` connection IDs to send with (RFC 9147 section 9); they
/// arrive as spares (`useSpareConnectionId`). One request at a time, until the peer answers. While
/// a KeyUpdate of this end waits for its ACK, the request waits behind it.
pub fn requestConnectionIds(self: *Datagram, count: u8) Error!void {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now != .connected) return error.NotConnected;
    if (!self.dtls13()) return error.UnexpectedMessage;
    // Never while sending with an empty connection ID.
    if (!self.cids_agreed or self.peer_cid_len == 0 or count == 0) return error.NoConnectionIds;
    if (self.cid_request_open or self.flightOf(.request_cid) != null) return error.ConnectionIdPending;
    try self.queueOwn(.request_cid, self.messageEpoch(), &.{ request_connection_id, 0, 0, 1, count });
    self.cid_request_open = true;
}

/// How many connection IDs the peer's unanswered request asks for, the newest where a request
/// crossed a `newConnectionIds` and another followed; 0 once `newConnectionIds` answered, with
/// however many.
pub fn connectionIdsRequested(self: *const Datagram) u8 {
    return self.cids_requested;
}

/// How many connection IDs the peer handed out for later are held.
pub fn spareConnectionIds(self: *const Datagram) usize {
    return self.spare_cid_count;
}

/// Sends with the oldest spare connection ID from now on, as on a new path, where a fresh one
/// keeps the paths unlinkable (RFC 9147 section 9). False when none is held.
pub fn useSpareConnectionId(self: *Datagram) bool {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.spare_cid_count == 0) return false;
    const len = self.spare_cid_lens[0];
    @memcpy(self.peer_cid[0..len], self.spare_cids[0][0..len]);
    self.peer_cid_len = len;
    for (1..self.spare_cid_count) |i| {
        self.spare_cids[i - 1] = self.spare_cids[i];
        self.spare_cid_lens[i - 1] = self.spare_cid_lens[i];
    }
    self.spare_cid_count -= 1;
    return true;
}

/// The next application datagram the last `receive` opened, or null: a part of the datagram that
/// call was given, valid until the next `receive`.
pub fn read(self: *Datagram) ?[]const u8 {
    if (self.readable_at == self.readable_len) return null;
    defer self.readable_at += 1;
    return self.readable[self.readable_at].bytes;
}

// ---------------------------------------------------------------- sending

/// The most bytes `send` may write now: an unproven address gets three times what it sent, and no
/// more (RFC 9147 section 5.1).
fn allowance(self: *const Datagram) usize {
    if (self.validated) return std.math.maxInt(usize);
    return (3 *| self.received_bytes) -| self.sent_bytes;
}

/// The least `allowance` anything is sent under: a datagram of it holds a record of any flight,
/// its connection ID with it.
fn leastAllowance(self: *const Datagram) usize {
    return @min(self.mtu, min_mtu + self.sendCid().len);
}

/// A flight has more to go, and the unproven address it goes to has had all it may get.
fn heldBack(self: *const Datagram) bool {
    return self.transmitting() and self.allowance() < self.leastAllowance();
}

/// When `send` must be called again: to retransmit, if a flight waits on the peer, to ACK, or to
/// give up a handshake whose peer went silent. While an unproven address has had all it may get,
/// only its next datagram lets anything go.
pub fn timeout(self: *const Datagram) ?std.Io.Timestamp {
    if (self.phase_now == .failed) return null;
    const allowed = self.allowance() >= self.leastAllowance();
    // More of a flight goes now, at no time of its own.
    if (allowed and self.transmitting()) return null;
    var earliest: ?std.Io.Timestamp = if (allowed) self.ack_at else null;
    if (self.waitEnd()) |when| if (earliest == null or when.compare(.lt, earliest.?)) {
        earliest = when;
    };
    for (self.flights) |slot| if (slot) |flight| if (!flight.transmitting) if (flight.deadline) |when| {
        if (earliest == null or when.compare(.lt, earliest.?)) earliest = when;
    };
    return earliest;
}

/// Writes the next datagram to send into `out` (at least the MTU), or returns null when nothing
/// is due. A passed `timeout` makes its flight due again, with the wait doubled.
pub fn send(self: *Datagram, out: []u8, now: std.Io.Timestamp) Error!?[]u8 {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (out.len < self.mtu) return error.BufferTooSmall;
    if (self.fatal_due) |alert| {
        // The parting flight a refused ECH client still sends (`fail`), once.
        if (self.flightOf(.handshake)) |flight| {
            const datagram = out[0..self.mtu];
            var used: usize = 0;
            var filling: ?Filling = null;
            try self.transmit(flight, datagram, &used, &filling, now);
            used = try self.closeRecord(&filling, datagram, used);
            if (!flight.transmitting) self.dropFlight(flight);
            if (used != 0) return datagram[0..used];
        }
        self.fatal_due = null;
        // The alert goes under the write keys, which then go too.
        defer eraseAll(&self.writers);
        return self.alertDatagram(2, alert, self.fatal_epoch, out);
    }
    if (self.phase_now == .failed) return null;
    self.retireExpired(now);
    for (&self.flights) |*slot| if (slot.*) |*flight| try self.expire(flight, now);
    self.heard = false;
    self.mindWait(now);
    if (self.waitEnd()) |when| if (now.compare(.gte, when)) return self.fail(error.HandshakeTimeout);
    if (self.phase_now == .failed) return null;
    const allowed = self.allowance();
    if (allowed < self.leastAllowance()) return null;
    const datagram = out[0..@min(self.mtu, allowed)];
    var used: usize = 0;
    // The handshake's flight first, then the ACK (it answers the peer's flight, and a peer
    // waiting on it reads it before anything newer), then the post-handshake messages in the
    // order they were made, so their message_seq goes out in order; one record carries the
    // fragments of several flights of an epoch.
    var filling: ?Filling = null;
    if (self.flightOf(.handshake)) |flight| try self.transmit(flight, datagram, &used, &filling, now);
    used = try self.closeRecord(&filling, datagram, used);
    if (self.ack_at) |when| if (now.compare(.gte, when)) {
        self.ack_due = true;
    };
    if (self.ack_due and self.dtls13()) {
        const written = self.writeAck(datagram[used..]) catch 0;
        if (written != 0) {
            used += written;
            self.ack_due = false;
            self.ack_at = null;
            self.empty_ack_due = false;
            // The records stay listed, up to the newest 64: each ACK names as many as fit (RFC
            // 9147 section 7.1), so a lost one costs nothing. This end's next handshake flight
            // acknowledges them in its place.
        }
    }
    if (self.empty_ack_due) {
        const written = self.writeEmptyAck(datagram[used..]) catch 0;
        if (written != 0) {
            used += written;
            self.empty_ack_due = false;
        }
    }
    var later: [max_flights]u8 = undefined;
    var count: usize = 0;
    for (self.flights, 0..) |slot, i| if (slot) |flight| if (flight.category != .handshake) {
        later[count] = @intCast(i); // max_flights slots
        count += 1;
    };
    std.mem.sort(u8, later[0..count], &self.flights, madeEarlier);
    for (later[0..count]) |i| try self.transmit(&self.flights[i].?, datagram, &used, &filling, now);
    used = try self.closeRecord(&filling, datagram, used);
    if (self.close_due and !self.transmitting() and used == 0) {
        // It ends here whether the alert could be sealed or not.
        defer self.end();
        return self.alertDatagram(1, .close_notify, self.write_current, out);
    }
    if (used == 0) return null;
    self.sent_bytes +|= used;
    return datagram[0..used];
}

/// A flight whose timer passed goes again with its wait doubled, as often as the timing allows:
/// then a handshake fails, and a message after it rests until the peer is heard from.
fn expire(self: *Datagram, flight: *Outgoing, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    if (flight.transmitting) return;
    const when = flight.deadline orelse return;
    if (now.compare(.lt, when)) return;
    if (flight.retransmissions >= self.timing.retransmissions) {
        if (self.phase_now == .handshaking) return self.fail(error.HandshakeTimeout);
        // The association is established and goes on, and so must the message (the final flight, a
        // ticket, a key update, a connection ID message): the peer reads messages in order of
        // their message_seq, so none after one it never got would count.
        flight.resting = true;
        flight.deadline = null;
        flight.early = false;
        return;
    }
    flight.retransmissions += 1; // below the limit, so below 255
    flight.backoff = shorter(Span.fromIoDuration(flight.backoff, .exact).saturatingMul(2), self.timing.max);
    flight.deadline = null;
    flight.early = false;
    restartTransmission(flight);
}

/// The wait for a peer that no flight's timer bounds. A server has no flight while the client's
/// hello comes in parts; in DTLS 1.3 the peer's next flight, or its ACK, takes this end's flight
/// and the flight's timer with it (RFC 9147 section 7.1); and a flight held back has no timer till
/// it has gone whole. The peer's own timer brings again what is lost. The wait begins once anything
/// has come, starts over with each new part of a message, and stands still while this end has a
/// request to answer or a flight whose timer runs.
fn mindWait(self: *Datagram, now: std.Io.Timestamp) void {
    const waits = self.phase_now == .handshaking and self.received_bytes != 0 and self.hs.need() == .none and !self.hs.pending() and (self.flightOf(.handshake) == null or self.heldBack());
    if (!waits) {
        self.waiting_since = null;
    } else if (self.heard or self.waiting_since == null) self.waiting_since = now;
}

/// When the wait for the peer is given up: after as long as a flight and all its retransmissions
/// take.
fn waitEnd(self: *const Datagram) ?std.Io.Timestamp {
    const since = self.waiting_since orelse return null;
    var total: Span = .fromRaw(0);
    var wait = self.timing.initial;
    for (0..@as(usize, self.timing.retransmissions) + 1) |_| {
        total = total.saturatingAdd(.fromIoDuration(wait, .exact));
        wait = shorter(Span.fromIoDuration(wait, .exact).saturatingMul(2), self.timing.max);
    }
    return since.addDuration(aegis.units.clampSpan(total.toIoDuration()));
}

/// Whether slot `a`'s flight was made before slot `b`'s (generations count up).
fn madeEarlier(flights: *const [max_flights]?Outgoing, a: u8, b: u8) bool {
    return flights[a].?.generation -% flights[b].?.generation > std.math.maxInt(u32) / 2;
}

/// Writes what is due of `flight` into `out` after its first `used.*` bytes, and arms its timer
/// once all of it went.
fn transmit(self: *Datagram, flight: *Outgoing, out: []u8, used: *usize, filling: *?Filling, now: std.Io.Timestamp) Error!void {
    @setRuntimeSafety(true);
    if (!flight.transmitting) return;
    try self.packFlight(flight, out, used, filling);
    if (flight.sent()) {
        flight.transmitting = false;
        // The flight that made the application keys carries this end's Finished.
        if (flight.category == .handshake and self.write_current >= 3) self.finished_sent = true;
        if (self.expectsAnswer(flight)) flight.deadline = now.addDuration(flight.backoff);
    }
}

fn bodyLength(entry: Sent) usize {
    return switch (entry.kind) {
        .message => entry.bytes.view().len - 4,
        .ccs => 1,
    };
}

/// Whether a flight just sent waits for an answer or an ACK: every flight but DTLS 1.2's last
/// (RFC 6347 section 4.2.4), which is resent only when the peer repeats its own.
fn expectsAnswer(self: *const Datagram, flight: *const Outgoing) bool {
    if (flight.category != .handshake or self.phase_now != .connected) return true;
    return self.dtls13();
}

/// Fragments of a flight into `out`, record by record, until it is full.
/// Writes what is due of `flight` into `out` after its first `used.*` bytes: into the record
/// being filled while it is of the same epoch, then into new ones. The caller seals the last
/// (`closeRecord`).
fn packFlight(self: *Datagram, flight: *Outgoing, out: []u8, used: *usize, filling: *?Filling) Error!void {
    @setRuntimeSafety(true);
    const slot = self.slotOf(flight);
    for (flight.entries.items, 0..) |*entry, index| {
        if (entry.acked) continue;
        // The keys are gone with the association's end: nothing more goes under them.
        if (entry.epoch != 0 and find(&self.writers, entry.epoch) == null) {
            entry.acked = true;
            entry.pending = false;
            continue;
        }
        while (entry.pending) {
            switch (entry.kind) {
                .ccs => {
                    used.* = try self.closeRecord(filling, out, used.*);
                    if (out.len - used.* < Record.header12 + 1) return;
                    const record = try Record.plaintext(.change_cipher_spec, try self.nextPlainSequence(), &.{1}, out[used.*..]);
                    used.* += record.len;
                    entry.cursor = 1;
                    entry.pending = false;
                },
                .message => {
                    if (filling.*) |f| if (f.epoch != entry.epoch or f.count == Filling.max_fragments or !self.packs(entry.epoch)) {
                        used.* = try self.closeRecord(filling, out, used.*);
                    };
                    const body = entry.bytes.view()[4..];
                    // Bytes an ACK covered do not go again (RFC 9147 section 7.2): the fragment
                    // starts past them and stops at the next.
                    if (entry.covered.len != 0) {
                        while (entry.cursor < body.len and covers(entry.covered, entry.cursor)) entry.cursor += 1;
                        if (entry.cursor == body.len) {
                            entry.pending = false;
                            continue;
                        }
                    }
                    var left = body.len - entry.cursor;
                    if (entry.covered.len != 0) {
                        var run: usize = 0;
                        while (run < left and !covers(entry.covered, entry.cursor + run)) run += 1;
                        left = run;
                    }
                    const offset = self.contentOffset(entry.epoch);
                    const trailer = self.recordOverhead(entry.epoch) - offset;
                    const start = if (filling.*) |f| f.content + f.len else used.* + offset;
                    const space = out.len -| (start + trailer);
                    const content_room = self.sealLimit(entry.epoch) - (if (filling.*) |f| f.len else 0);
                    // A fragment carries a byte at least, or the empty rest of an empty message.
                    const needed = @as(usize, 12) + @min(left, 1);
                    // The datagram is full.
                    if (space < needed) return;
                    if (content_room < needed) {
                        // The record is full: the next fragment starts another.
                        used.* = try self.closeRecord(filling, out, used.*);
                        continue;
                    }
                    const n = @min(left, space - 12, content_room - 12);
                    if (filling.* == null) filling.* = .{ .epoch = entry.epoch, .at = used.*, .content = used.* + offset, .number = self.nextRecordNumber(entry.epoch) };
                    const f = &filling.*.?;
                    const fragment = out[start..][0..12];
                    fragment[0] = entry.bytes.view()[0];
                    fragment[1..4].* = entry.bytes.view()[1..4].*;
                    std.mem.writeInt(u16, fragment[4..6], entry.sequence, .big);
                    // Offsets and lengths are below the 24-bit message length.
                    std.mem.writeInt(u24, fragment[6..9], @intCast(entry.cursor), .big);
                    std.mem.writeInt(u24, fragment[9..12], @intCast(n), .big);
                    @memcpy(out[start + 12 ..][0..n], body[entry.cursor..][0..n]);
                    f.len += 12 + n;
                    // A flight holds at most a few dozen entries and 256 KiB.
                    f.logs[f.count] = .{ .epoch = entry.epoch, .sequence = f.number, .slot = slot, .generation = flight.generation, .entry = @intCast(index), .offset = @intCast(entry.cursor), .len = @intCast(n) };
                    f.count += 1;
                    entry.cursor += n;
                    if (entry.cursor == body.len) entry.pending = false;
                },
            }
        }
    }
}

/// Whether byte `at` of a message body is one an ACK covered.
fn covers(covered: []const u8, at: usize) bool {
    return covered[at / 8] & (@as(u8, 1) << @intCast(at % 8)) != 0;
}

/// A handshake record being filled at `out[at..]`: fragments of one epoch's messages, as many as
/// the datagram and the record's limit take (RFC 9147 section 5.5: a record may carry several),
/// so a flight costs one record header and tag per epoch and datagram.
const Filling = struct {
    epoch: u64,
    /// Where the record starts, and where its content does.
    at: usize,
    content: usize,
    len: usize = 0,
    /// The record number it is sealed with.
    number: u64,
    logs: [max_fragments]Sent_record = undefined,
    count: usize = 0,

    const max_fragments = 16;
};

/// Seals the record being filled, if any, and logs each fragment it carries under its number
/// for the ACKs (RFC 9147 section 7). Returns the bytes of the datagram used after it.
fn closeRecord(self: *Datagram, filling: *?Filling, out: []u8, used: usize) Error!usize {
    @setRuntimeSafety(true);
    const f = filling.* orelse return used;
    filling.* = null;
    const content = out[f.content..][0..f.len];
    const record = if (f.epoch == 0) try Record.plaintext(.handshake, try self.nextPlainSequence(), content, out[f.at..]) else blk: {
        const keys = find(&self.writers, f.epoch) orelse return error.UnexpectedMessage;
        break :blk switch (keys.version) {
            .dtls13 => try keys.seal13(.handshake, content, self.sendCid(), out[f.at..]),
            .dtls12 => try keys.seal12(.handshake, content, self.sendCid(), out[f.at..]),
        };
    };
    for (f.logs[0..f.count]) |sent| self.logRecord(sent);
    return f.at + record.len;
}

/// Whether records of `epoch` carry several messages: DTLS 1.3's protected ones. Plaintext and
/// DTLS 1.2 records carry one each, as peers such as tinydtls read no more from a record.
fn packs(self: *Datagram, epoch: u64) bool {
    if (epoch == 0) return false;
    const keys = find(&self.writers, epoch) orelse return false;
    return keys.version == .dtls13;
}

/// Where a record of `epoch` starts its content: after the header, and for DTLS 1.2 the
/// explicit nonce.
fn contentOffset(self: *Datagram, epoch: u64) usize {
    if (epoch == 0) return Record.header12;
    const keys = find(&self.writers, epoch) orelse return Record.header12;
    const cid = self.sendCid().len;
    return switch (keys.version) {
        .dtls13 => 5 + cid,
        .dtls12 => Record.header12 + cid + keys.cipher.explicitNonceLength12(),
    };
}

/// The record number the next record of `epoch` gets.
fn nextRecordNumber(self: *Datagram, epoch: u64) u64 {
    if (epoch == 0) return self.plain_sequence;
    const keys = find(&self.writers, epoch) orelse return 0;
    return keys.sequence;
}

fn logRecord(self: *Datagram, record: Sent_record) void {
    self.sent_records[self.sent_records_at] = record;
    self.sent_records_at = (self.sent_records_at + 1) % self.sent_records.len;
    self.sent_records_len = @min(self.sent_records_len + 1, self.sent_records.len);
}

fn nextPlainSequence(self: *Datagram) error{RecordLimit}!u64 {
    const sequence = self.plain_sequence;
    self.plain_sequence = std.math.add(u64, sequence, 1) catch return error.RecordLimit;
    return sequence;
}

/// What a record of `epoch` adds around its content.
fn recordOverhead(self: *const Datagram, epoch: u64) usize {
    if (epoch == 0) return Record.header12;
    const keys = self.writer(epoch) orelse return Record.header12 + 64;
    return switch (keys.version) {
        .dtls13 => Record.overhead13(self.sendCid().len),
        .dtls12 => Record.overhead12(keys.cipher, self.sendCid().len),
    };
}

/// An ACK of the records listed, the newest of them when not all fit `out` (RFC 9147 section
/// 7.1).
fn writeAck(self: *Datagram, out: []u8) Error!usize {
    @setRuntimeSafety(true);
    // Before any keys the ACK goes in the clear, naming plaintext records only: an ACK's epoch is
    // at least its records' (RFC 9147 section 7).
    const keys: ?*Record.Epoch = if (self.write_current == 0) null else find(&self.writers, self.write_current) orelse return 0;
    const overhead = if (keys == null) Record.header12 else Record.overhead13(self.sendCid().len);
    if (out.len < overhead + 2 + 16) return 0;
    const count = @min(self.acks.items.len, (out.len - overhead - 2) / 16, (self.sealLimit(self.write_current) - 2) / 16);
    const listed = self.acks.items[self.acks.items.len - count ..];
    var body: [2 + 16 * 64]u8 = undefined;
    // At most 64 records.
    std.mem.writeInt(u16, body[0..2], @intCast(count * 16), .big);
    // In numerically increasing order (RFC 9147 section 7).
    var sorted: [64][2]u64 = undefined;
    @memcpy(sorted[0..count], listed);
    std.mem.sort([2]u64, sorted[0..count], {}, lessRecord);
    for (sorted[0..count], 0..) |number, i| {
        std.mem.writeInt(u64, body[2 + 16 * i ..][0..8], number[0], .big);
        std.mem.writeInt(u64, body[2 + 16 * i + 8 ..][0..8], number[1], .big);
    }
    const record = if (keys) |k| try k.seal13(.ack, body[0 .. 2 + 16 * count], self.sendCid(), out) else try Record.plaintext(.ack, try self.nextPlainSequence(), body[0 .. 2 + 16 * count], out);
    return record.len;
}

fn lessRecord(_: void, a: [2]u64, b: [2]u64) bool {
    return a[0] < b[0] or (a[0] == b[0] and a[1] < b[1]);
}

/// An ACK of no record: under the newest write keys, or in the clear before any (RFC 9147
/// section 7.1).
fn writeEmptyAck(self: *Datagram, out: []u8) Error!usize {
    @setRuntimeSafety(true);
    if (self.write_current >= 2) {
        const keys = find(&self.writers, self.write_current) orelse return 0;
        if (out.len < Record.overhead13(self.sendCid().len) + 2) return 0;
        return (try keys.seal13(.ack, &.{ 0, 0 }, self.sendCid(), out)).len;
    }
    if (out.len < Record.header12 + 2) return 0;
    return (try Record.plaintext(.ack, try self.nextPlainSequence(), &.{ 0, 0 }, out)).len;
}

fn alertDatagram(self: *Datagram, level: u8, alert: Alert, epoch: u64, out: []u8) Error!?[]u8 {
    @setRuntimeSafety(true);
    const body = [2]u8{ level, @backingInt(alert) };
    self.alert_sent = alert;
    if (epoch == 0) return try Record.plaintext(.alert, try self.nextPlainSequence(), &body, out);
    const keys = find(&self.writers, epoch) orelse return null;
    return switch (keys.version) {
        .dtls13 => try keys.seal13(.alert, &body, self.sendCid(), out),
        .dtls12 => try keys.seal12(.alert, &body, self.sendCid(), out),
    };
}

/// Seals `plaintext`, at most `writeLimit` bytes, as one application record, the whole of a
/// datagram, into `out`. At the end of its records a DTLS 1.2 association fails with `RecordLimit`;
/// a DTLS 1.3 one, whose key update comes long before, returns it until the peer has acknowledged
/// that update.
pub fn write(self: *Datagram, plaintext: []const u8, out: []u8) Error![]u8 {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now != .connected) return if (self.phase_now == .handshaking) error.NotConnected else error.Closed;
    // DTLS 1.3 updates its keys while an eighth of their records is left; DTLS 1.2 has no update
    // and its association ends at the limit.
    if (find(&self.writers, self.write_current)) |current| if (current.version == .dtls13 and current.remaining() < current.record_limit / 8) self.keyUpdate(false) catch |err| switch (err) {
        error.UpdatePending => {},
        else => |e| return e,
    };
    const keys = find(&self.writers, self.write_current) orelse return error.NotConnected;
    if (plaintext.len > self.writeLimit()) return error.InvalidLength;
    if (keys.remaining() <= held_back) return if (keys.version == .dtls12) self.fail(error.RecordLimit) else error.RecordLimit;
    return switch (keys.version) {
        .dtls13 => keys.seal13(.application, plaintext, self.sendCid(), out),
        .dtls12 => keys.seal12(.application, plaintext, self.sendCid(), out),
    };
}

/// Sets the largest datagram from now on, as the path's MTU changes (RFC 9147 section 4.4): a
/// flight being sent or resent is cut anew from its cached messages, never from what went before,
/// and `writeLimit` follows it. `InvalidOptions`: below 256, past 16 KiB, or too small for a record
/// with a connection ID of the peer's this end sends with or holds.
pub fn setMtu(self: *Datagram, mtu: u16) InitError!void {
    if (mtu < min_mtu or mtu > max_mtu) return error.InvalidOptions;
    if (self.cids_agreed and !self.fits(self.peer_cid_len, mtu)) return error.InvalidOptions;
    for (self.spare_cid_lens[0..self.spare_cid_count]) |len| if (!self.fits(len, mtu)) return error.InvalidOptions;
    self.mtu = mtu;
}

/// Sets the retransmission timer from now on, as the caller learns its path's round trip (RFC
/// 9147 section 5.8.2 leaves the values to the implementation). A flight's running wait becomes
/// the new first wait doubled once per retransmission so far, capped at the new maximum, counted
/// from when it started: a wait already past makes the flight due at once, and `timeout` says so.
/// A waiting ACK moves with it, a quarter of the new wait after the record that started it.
pub fn setTiming(self: *Datagram, timing: Timing) InitError!void {
    try checkCommon(self.mtu, timing);
    const ack_wait = self.ackWait();
    self.timing = clamped(timing);
    for (&self.flights) |*slot| if (slot.*) |*flight| {
        const doublings = @min(flight.retransmissions, 63);
        const backoff = shorter(Span.fromIoDuration(self.timing.initial, .exact).saturatingMul(@as(i96, 1) << doublings), self.timing.max);
        if (flight.deadline) |when| flight.deadline = when.subDuration(flight.backoff).addDuration(backoff);
        flight.backoff = backoff;
    };
    // A waiting ACK goes a quarter of the wait after the record that started it, the new wait's.
    if (self.ack_at) |when| self.ack_at = when.subDuration(quarter(ack_wait)).addDuration(quarter(self.ackWait()));
}

/// Ends the association with close_notify, which the next `send` writes.
pub fn close(self: *Datagram) void {
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now == .connected) self.close_due = true;
}

/// DTLS 1.3: updates this end's write keys, asking the peer to update its own when
/// `request_peer`. The KeyUpdate goes out under the current keys; the new ones take over when the
/// peer has acknowledged it and every message before it.
pub fn keyUpdate(self: *Datagram, request_peer: bool) Error!void {
    @setRuntimeSafety(true);
    const timing = aegis.secret.Timing.begin();
    defer timing.end();
    if (self.phase_now != .connected) return error.NotConnected;
    if (!self.dtls13()) return error.UnexpectedMessage;
    // One at a time: the next waits for the last one's ACK (RFC 9147 section 8).
    if (self.flightOf(.key_update) != null) return error.UpdatePending;
    var buffer: [5]u8 = undefined;
    const message = try Messages.buildKeyUpdate(&buffer, request_peer);
    try self.queueOwn(.key_update, self.write_current, message);
}

test {
    _ = @import("Datagram_test.zig");
}
