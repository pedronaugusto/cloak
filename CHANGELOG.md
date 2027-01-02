# Changelog

All notable changes are documented here, following [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Breaking

- `tls.offload.linux.Capabilities` and `tls.offload.freebsd.Capabilities` are one type, where they were two with the same
  fields and functions. So `tls.offload.freebsd.probe`, `tls.offload.freebsd.Capabilities.supports` and
  `tls.offload.freebsd.Capabilities.rekeys`, and those of `tls.offload.linux`, return and take that one. Migration: code
  that names either type compiles as it is; code that tells the two types apart, as a `switch` over types does, has one
  case fewer.

## [0.28.0] - 2026-12-30

### Breaking

- What a handshake proved of the peer is answered until `deinit`, a later failure or not, by one rule on every carrier:
  `tls.Connection.info`, `tls.Connection.peerLeaf`, `tls.Connection.peerChain`, `tls.Session.info`,
  `tls.Session.peerLeaf`, `tls.Session.peerChain`, `tls.dtls.Datagram.info`, `tls.dtls.Datagram.peerChain`,
  `tls.quic.Handshake.info` and `tls.quic.Handshake.peerChain`. They are null after a failure only where the handshake
  never completed. Code that takes a null `info()` for a failure asks for the failure itself: `conn.phase() == .failed`
  of a `tls.Connection` (its cause in `conn.diagnostics().reason`), `failure() != null` of a `tls.Session`, a
  `tls.dtls.Datagram` or a `tls.quic.Handshake`.
- `tls.Session.VerifyError` has `WrongVerificationRequest`, for a request made for another trust: a `switch` that names
  each error needs one more case. It is also in `tls.Session.Diagnostics.verification` and in what
  `tls.Session.Custom.verify` may return.
- `Trust.Snapshot.judge` (`certificates.Trust.Snapshot.judge`), until now marked private, returns `Trust.Snapshot.JudgeError`,
  which is `VerifyError` and `WrongVerificationRequest`. Migration: a `switch` that names each error needs one more case.
- `tls.quic.Level` (`tls.quic.Handshake.Level`) has `early`, between `initial` and `handshake`: a `switch` over it needs
  one more case, and an array indexed by it one more place. A handshake without early data has no event of that level,
  and `tls.quic.Handshake.receive` at it is `UnexpectedMessage`. The handshake's private state has a place for it, in
  `tls.quic.Handshake.partial` and `tls.quic.Handshake.Current`.
- The TLS error sets have `TicketEarlyDataLimit`, which `tls.quic.Handshake.receive` alone gives: a server's ticket with an
  early data limit other than the one QUIC has, until now `IllegalParameter`. A QUIC implementation closes the
  connection for it with PROTOCOL_VIOLATION (RFC 9001 section 4.6.1). A `switch` that names each error needs one more
  case. It is in `tls.Connection.Error`, `tls.Connection.ProvideError`, `tls.Connection.ReceiveError`,
  `tls.Connection.SendError`, `tls.Connection.FinishError`, `tls.Connection.RequestError`, `tls.quic.Handshake.Error`,
  `tls.dtls.Datagram.Error`, `tls.dtls.Datagram.ProvideError`, `tls.Session.OpenError`, `tls.Session.RequestError`,
  `tls.Session.FinishError` and `tls.Session.KeyUpdateError`, in `reason` and `alert_unsent` of the diagnostics
  (`tls.Connection.Diagnostics.reason`, `tls.Connection.Diagnostics.alert_unsent`, `tls.Session.Diagnostics.reason`,
  `tls.Session.Diagnostics.alert_unsent`), and in the error sets of `tls.Connection.provide`, `tls.Connection.receive`,
  `tls.Connection.receiveControl`, `tls.Connection.receiveEof`, `tls.Connection.send`, `tls.Connection.keyUpdate`,
  `tls.Connection.finish`, `tls.Connection.requestCertificate`, `tls.Connection.offloadRecords`,
  `tls.quic.Handshake.provide`, `tls.quic.Handshake.acceptParameters`, `tls.quic.Handshake.receive`,
  `tls.dtls.Datagram.provide`, `tls.dtls.Datagram.receive`, `tls.dtls.Datagram.send`, `tls.dtls.Datagram.write`,
  `tls.dtls.Datagram.keyUpdate`, `tls.dtls.Datagram.newConnectionIds`, `tls.dtls.Datagram.requestConnectionIds`,
  `tls.dtls.Datagram.failure`, `tls.Session.open`, `tls.Session.accept`, `tls.Session.requestCertificate`,
  `tls.Session.keyUpdate` and `tls.Session.finish`, and what the private field `tls.dtls.Datagram.failure_now` holds.
- `tls.quic.Handshake.client` and `tls.quic.Handshake.server` refuse empty transport parameters with `InvalidOptions`: a QUIC
  endpoint always sends at least one, its initial_source_connection_id (RFC 9000 section 7.3). Nothing to change where
  they are set.
- `tls.quic.Handshake.Event` has `early_offer` and `early_data`: a `switch` over it needs two more cases, which only a
  handshake made with `early_data` reaches.
- `tls.SessionCache.save` writes version 2 of its form, and `tls.SessionCache.load` reads that one alone: sessions saved by
  an earlier release are `UnsupportedVersion`, and the first connection makes new ones. Its private `tls.SessionCache.table` counts connections. (Also as
  `tls.Connection.SessionCache` and `tls.Session.SessionCache`.)

### Added

- Early data (0-RTT) in QUIC, off unless each end asks for it. `early_data` in the options of
  `tls.quic.Handshake.client` offers it with a resumed session whose server permits it; `early_data` in those of
  `tls.quic.Handshake.server`, a `tls.quic.Handshake.EarlyData`, has its tickets permit it. The event `early_offer`
  gives the protocol, the suite and the bytes kept with the session (`tls.quic.Handshake.EarlyOffer`), a `secret` event
  of the level `early` the secret for `tls.quic.Keys`, and the event `early_data` whether the server took it
  (`tls.quic.Handshake.EarlyVerdict`). A server answers its `early_offer` with `tls.quic.Handshake.allowEarlyData` or
  `tls.quic.Handshake.refuseEarlyData`. A retry request, a session not resumed, another suite and another protocol
  refuse early data, and the handshake goes on. TLS over streams and DTLS neither offer nor accept any.
- `tls.quic.ReplayGuard` admits a client's first message with early data once: by its ticket's age within a window of ten
  seconds, then by its binder, and none in the first window after the guard is made. One guard serves every handshake of
  a server, from any thread, in memory of a fixed size, and refuses when it is full or the clock went back. Servers that
  share ticket keys and not a guard refuse the early data of each other's tickets.
- `tls.quic.Handshake.remember` keeps up to `tls.quic.Handshake.max_remembered` bytes with a client's sessions, in
  `tls.SessionCache` and in what it saves; `EarlyData.remembered` is a server's, sealed in its tickets.
- `tls.quic.Keys`, the keys of QUIC's packets, in version 1 (RFC 9001) and version 2 (RFC 9369): made for a
  `tls.quic.Version` from a traffic secret and its suite, or from the client's first connection id for Initial packets.
  `seal`, `open`, `mask` for the header, and `next` for the keys of the following key phase. The key is expanded once and
  erased with the keys, and `sealRun`, `openRun` and `maskRun` take several packets for one erasing of the stack. Packet
  numbers, key phases and the limits of use are the caller's: the same number is never sealed twice under a key.
- `tls.quic.retry`: a Retry packet's integrity tag in either version, made with `tag` and checked in constant time with
  `check`.
- `PrivateKey.pin` gives the pin of a key, the SHA-256 of its SubjectPublicKeyInfo, as a peer lists it in `pins` to trust
  the key raw (RFC 7250) or in a certificate; `certificates.certificate.PublicKey.pin` gives it from a public key, with the
  errors of `certificates.certificate.Algorithm.encodePublicKey` (now named, `Algorithm.EncodeError`), and
  `certificates.certificate.Algorithm.pinOf` from the DER bytes, a certificate's `spki` among them. (Also as
  `certificates.PrivateKey.pin` and `certificates.certificate.Algorithm.PublicKey.pin`.)
- `keep_peer_leaf` in the options of `tls.quic.Handshake.client` and `tls.quic.Handshake.server`, and
  `tls.quic.Handshake.peerLeaf`: the peer's leaf certificate once its key signed the handshake, as `tls.Connection` has
  it.
- `tls.quic.Handshake.certificateRequested`: whether the server asked for a client certificate, at either end.
- `Trust.Snapshot.judge` answers a handshake's `Service.verify`, for a caller that drives `tls.Connection`,
  `tls.quic.Handshake` or `tls.dtls.Datagram` itself: it takes the request as it comes, by the portable verifier or the
  system's as the snapshot's policy says, and its receipt is the one the handshake takes. `Trust.Snapshot.Clock` says by
  which time a system's verdict must still hold. A request made for another generation of the trust is
  `WrongVerificationRequest`, in `Trust.Snapshot.JudgeError`. (Also as `certificates.Trust.Snapshot.judge`,
  `certificates.Trust.Snapshot.Clock` and `certificates.Trust.Snapshot.JudgeError`.)
- `tls.Connection.VerifyFailure.of` gives the answer to that request for a verifier's error, by the same table as
  `tls.Session`; `tls.Connection.VerifyFailure.Error` is what it takes. (Also of `tls.quic.Handshake.VerifyFailure` and
  `tls.dtls.Datagram.VerifyFailure`.)

### Changed

- `parameters` in the options of `tls.quic.Handshake.client` and `tls.quic.Handshake.server` has a default, empty, for a program
  that hands its TLS options to a QUIC implementation, which sets them.
- What a connection lends of its peer is valid until its `deinit`, after a failure too, on every carrier: the texts of
  `info`, the certificates of `peerLeaf` and `peerChain`, and the transport parameters of a QUIC `peer_parameters` event.
  Secrets are erased at the failure.
- The secret that `tls.Connection.exportKeyingMaterial` and `tls.Session.exportKeyingMaterial` derive from is erased as
  the connection fails, in whichever half and with the halves on two tasks: an export at that moment is whole or
  `WrongPhase`, and every later one is `WrongPhase`.
- A client answers an early_data extension in EncryptedExtensions that its hello did not ask for with
  unsupported_extension (`UnsolicitedExtension`, RFC 8446 section 4.2), where it was illegal_parameter (`InvalidHello`).
- Pins preflight 0.27.3.

## [0.27.0] - 2026-12-29

### Breaking

- `tls.Connection.Service` has `choose`, and its answer, `tls.Connection.Answer`, has `chosen`: a `switch` over the first
  needs one more case, which only a server made with `choose` reaches. (Also as `tls.quic.Handshake.Service` and
  `tls.quic.Handshake.Answer`, and `tls.dtls.Datagram.Service` and `tls.dtls.Datagram.Answer`.)
- A server's caller can refuse a client or answer with settings no server could have, so the TLS error sets have
  `ChoiceRefused` and `InvalidChoice`: a `switch` that names each error needs two more cases. They are in
  `tls.Connection.Error`, `tls.Connection.ProvideError`, `tls.Connection.ReceiveError`, `tls.Connection.SendError`,
  `tls.Connection.FinishError`, `tls.Connection.RequestError`, `tls.quic.Handshake.Error`, `tls.dtls.Datagram.Error`,
  `tls.dtls.Datagram.ProvideError`, `tls.Session.OpenError`, `tls.Session.RequestError`, `tls.Session.FinishError` and
  `tls.Session.KeyUpdateError`, in `reason` and `alert_unsent` of the diagnostics
  (`tls.Connection.Diagnostics.reason`, `tls.Connection.Diagnostics.alert_unsent`, `tls.Session.Diagnostics.reason`,
  `tls.Session.Diagnostics.alert_unsent`), and
  returned by `tls.Connection.provide`, `tls.Connection.receive`, `tls.Connection.receiveControl`,
  `tls.Connection.receiveEof`, `tls.Connection.send`, `tls.Connection.keyUpdate`, `tls.Connection.finish`,
  `tls.Connection.requestCertificate`, `tls.Connection.offloadRecords`, `tls.quic.Handshake.provide`,
  `tls.quic.Handshake.acceptParameters`, `tls.quic.Handshake.receive`, `tls.dtls.Datagram.provide`,
  `tls.dtls.Datagram.receive`, `tls.dtls.Datagram.send`, `tls.dtls.Datagram.write`, `tls.dtls.Datagram.keyUpdate`,
  `tls.dtls.Datagram.newConnectionIds`, `tls.dtls.Datagram.requestConnectionIds`, `tls.dtls.Datagram.failure`,
  `tls.Session.open`, `tls.Session.accept`, `tls.Session.requestCertificate`, `tls.Session.keyUpdate` and
  `tls.Session.finish`, and what the private field `tls.dtls.Datagram.failure_now` holds.
- `types.Purpose` has `email_protection`: a `switch` over it needs one more case. (Also as `certificates.types.Purpose`.)
- Every PEM text cloak reads is held to RFC 7468's form, and a file outside it that was taken is `error.InvalidPem`: a
  BEGIN or END marker shares its line with other text, a label has a character that is not printable or two spaces or
  hyphens together, a line of base64 has blanks inside it, or an END line stands without its BEGIN. That is
  `PrivateKey.parse`, `Identity.initPem`, `Identity.initExternalPem`, `ClientAuth.initPem`,
  `ClientAuth.initExternalPem`, `Trust.addPem`, `Trust.addFile`, `Trust.addDir` and `Trust.addSystem` (each under
  `certificates` too: `certificates.PrivateKey.parse`, `certificates.Identity.initPem`,
  `certificates.Identity.initExternalPem`, `certificates.ClientAuth.initPem`,
  `certificates.ClientAuth.initExternalPem`, `certificates.Trust.addPem`, `certificates.Trust.addFile`,
  `certificates.Trust.addDir`, `certificates.Trust.addSystem`). Put each marker on a line of its own and take the
  blanks out of the base64, or write the file anew with `openssl x509` for a certificate and `openssl pkey` for a key.
- `tls.Session.chooser`, `tls.Session.read_failure_code`, `tls.Session.write_failure_code`, `tls.Session.paused`,
  `tls.dtls.Datagram.cid_requests_waiting`, `tls.SessionCache.Entry.lasting` and `tls.SessionCache.Fields.lasting` are
  new fields of cloak's own, each with a default: nothing to change.
- `accept_delegated` with a `peer_schemes` that names none of `tls.delegated_credentials.schemes` is `error.InvalidOptions`:
  see Fixed.

### Added

- `certificates.pem` reads PEM (RFC 7468) into DER: `pem.all` every block of a `pem.Kind` (a chain, a file of CRLs) as
  the slices `Identity.init`, `Trust` and `types.Evidence` take, `pem.one` the only block of a kind, and `pem.Reader`
  each block in turn with its kind and label. `pem.Limits` bounds the text, a block and the number of blocks. What is
  read is owned and erased when released.
- `certificate.Certificate.altNames`, `subjectName` and `issuerName`, and `Request.altNames` and `subjectName`, read what
  a certificate or a request names: `certificate.Names.AltName` for each DNS name, email address, URI and IP address,
  and `certificate.Names.Attribute` for each attribute, its text as UTF-8 whatever string type it has.
  `certificate.Names.write` writes a Name as RFC 4514 text, special and control characters escaped.
- A server answers a client by what its ClientHello offers. `tls.Session.ServerOptions.chooser` is a
  `tls.Session.Chooser`, given the server name, protocols, signature schemes, suites, groups and versions offered
  (`tls.ClientOffer`); it may wait for I/O, and gives credentials with their signer, protocols and a client-certificate
  policy in place of the options', leaves the options as they are, or refuses with an alert. Without I/O the same is
  `choose` in the options of `tls.Connection.server`, `tls.quic.Handshake.server` and `tls.dtls.Datagram.server`: the
  connection asks `Service.choose` once and takes `Answer.chosen` (`tls.Choice`). `credentials` may then be empty.
- `keep_peer_chain`, in the options of either role on `tls.Connection`, `tls.Session`, `tls.quic.Handshake` and
  `tls.dtls.Datagram`, keeps the certificates the peer presented and the path its verification accepted for
  `peerChain` (`tls.PeerChain`), once its key signed the handshake or a post-handshake answer.
- `tls.SessionCache.save` writes a client's live sessions to bytes the caller stores, and `tls.SessionCache.load` reads
  them back in a later run: versioned, whole or not at all, refused when altered, when written longer ago than `max_age`
  (a day by default) or after now. They hold the sessions' secrets, and `save` gives them in an `aegis.SecretBytes`. A
  session is found again by the same server name, settings and trust, which `Trust.Snapshot.digest` names in any process:
  `tls.Session` passes it for a snapshot, and `tls.Connection.Verify.Full.trust_digest` and `tls.Session.Custom.digest`
  take one from a caller. A session under a trust with only a generation is not written.
- `certificates.issueCrl` writes and signs a certificate revocation list from a `certificates.template.Crl`: its number,
  this and the next update, and the serials revoked, each with its date and, when given, a reason and the date it became
  invalid. It is a full version 2 list, checked under the issuer's key before it is returned. An issuer that is no CA or
  may not sign lists, a serial listed twice and dates out of order are refused.
- `PrivateKey.encryptedPkcs8` writes a key as an encrypted PKCS#8 structure, and `Pkcs12.write` a key with its
  certificates as a PKCS#12 file, under a passphrase: PBES2 with PBKDF2 over HMAC-SHA-256 (600,000 rounds unless
  `iterations` says otherwise) and AES-256-CBC. A file's MAC is HMAC-SHA-256, or PBMAC1 (RFC 9579) when asked for
  (`Pkcs12.WriteOptions.mac`), and it can carry a name for the identity. Each is opened again and compared before it is
  returned. An empty passphrase and fewer than 10,000 rounds are refused.
- `cms.verify` takes a detached signature's content in `cms.Options.content`, and `cms.verifyAll` verifies a signature of
  up to 16 signers: each certificate and time, when every signer holds. `types.Purpose.email_protection` is an S/MIME
  signer's.
- `cms.sign` signs content as one `Identity` or several, embedded or detached: SHA-2 by each key's strength, the
  certificate bound by `signingCertificateV2`, named by issuer and serial number or by key identifier, and the time the
  signer states when given. Each signature is verified before the result is returned.
- `PrivateKey.components` gives a key's numbers back, as a JWK writes them and `PrivateKey.fromComponents` takes them, in
  memory erased when it is released (`PrivateKey.OwnedComponents`). An ML-DSA key read without its seed has none.
- `PrivateKey.defaultAlgorithm` is the signature algorithm a key is used with when none is named.

### Changed

- A request of as many certificates as `types.Limits.certificates` allows, in any order, each with one issuer among them,
  is within the default `types.Limits.candidates`: repeated ones are taken out once, before the search.
- `verify.verify` takes any number of anchors: it finds them by subject in an index it makes for the call, as
  `verify.indexed` does in one the caller keeps. An anchor given twice is held to the first of its policies. (Also as
  `certificates.verify.verify`.)
- Text after a PEM file's last block is skipped, as text before a block is (RFC 7468 section 5.2), so a chain saved from
  `openssl s_client` is read as it is. A file that ends inside a BEGIN marker is still `error.InvalidPem`.
- Pins aegis 0.7.0, almanac 0.3.0 and ladar 0.2.0.

### Fixed

- `Trust.addDir` and `Trust.addSystem` answer `error.NameTooLong` on Linux too, whatever the build mode, for a link in a certificate directory to a name longer than the file system's names may be.
- `Trust.addDir` answers `error.BadPathName` on Windows, whatever the build mode, for a link in a certificate directory whose name Windows cannot have.
- A mail name constraint, permitted or excluded, holds for a subject's legacy `emailAddress` whatever the attribute holds:
  a value that a subjectAltName could not hold as an address, its host no DNS name for one, is
  `error.NameConstraintViolation` under it.
- `tls.Session.failure` answers `Canceled` for a call canceled with the session left whole only until something fails,
  and then what failed; a canceled transport write, which ends the writing, stays its cause. `tls.Session.readEnd` and
  `tls.Session.writeEnd` each state the cause of their own half.
- DTLS 1.3: connection-ID messages may cross. A peer that takes a `newConnectionIds` for the answer to a request it had
  on its way may ask again, and `connectionIdsRequested` is what it asked for last. `error.TooManyConnectionIdsRequested`
  is for more than eight requests with no `newConnectionIds` between them.
- A client that a retry request answered holds the ServerHello to that request's suite first of all (RFC 8446 section
  4.1.4), with Encrypted Client Hello as without it: another suite is `error.IllegalParameter`.
- `peer_schemes` holds for a delegated credential as for a certificate, in both roles: `accept_delegated` lists only the
  schemes it names, and the credential's own scheme and the delegation's signature are checked by it. With
  `accept_delegated`, a `peer_schemes` that names none of `tls.delegated_credentials.schemes` is `error.InvalidOptions`.
- A subjectAltName's SmtpUTF8Mailbox is held to a CA's rfc822Name constraints by its host, as RFC 9598 section 6 says;
  under one, a value that is no mailbox at a DNS name is `error.NameConstraintViolation`.
- A policy mapping applies to anyPolicy only where the policy tree has no node of the mapped policy (RFC 5280 section
  6.1.4), so a chain meets `required_policies` by the policies its anchor's domain gave it.
- A client with a provisioned TLS 1.3 key sends psk_key_exchange_modes in its second hello as in its first, also when the
  retry request's suite or a rejected Encrypted Client Hello leaves it no key to offer.
- A TLS 1.2 server that cannot allocate for the identity of a provisioned key it knows ends with `error.OutOfMemory`.
- A DTLS 1.2 client counts a HelloRequest that comes while it negotiates in the numbering its transcript is hashed under
  (RFC 6347 section 4.2.6), and goes on.
- A DTLS or QUIC client takes a fully qualified `identity` with its trailing dot as the host without it, as a stream's
  does: the server name sent and the name verified are the same.
- In TLS 1.3 a `user_canceled` warning between a handshake message's fragments, or between the messages of a client's
  post-handshake answer, is `error.UnexpectedRecord`, as any other record there is (RFC 8446 sections 5.1 and 4.6.2).
- `Limits.control` bounds the control messages and the empty application records that come in a row: only a record with
  data ends the run.
- `certificates.encryption.encrypt` erases the stack its computation used, where the seed and what it masks were spilled,
  as `PrivateKey.decrypt` does.
- A QUIC client takes a session ticket's early_data limit only as 0xffffffff (RFC 9001 section 4.6.1): another value is
  `error.IllegalParameter`.
- A certificate or a request with an extension cloak does not read, and that is not critical, is read whatever the
  extension's value is, and `extension` gives the value back as bytes (RFC 5280 section 4.2). A critical one is
  `error.UnknownCriticalExtension`.
- `verify.nativePath` and `verify.nativePathTo` hold each certificate of the system's path to the name of its issuer, as
  `verify.verify` does. (Also under `certificates`.)
- A trust anchor whose basicConstraints says it is no CA is good for itself and vouches for no other certificate (RFC 5280
  section 4.2.1.9). One without basicConstraints is an anchor like any other.
- `certificates.request` refuses a template that `Request.parse` would not read by the error that says why, as
  `certificates.issue` does: `error.InvalidName` for a wildcard before a single label, an A-label that does not decode, a
  mailbox at a wildcard and a URI that does not parse, `error.InvalidTemplate` for a key usage that states nothing or
  states encipherOnly or decipherOnly without keyAgreement. Both refuse these before anything is signed.
- An X25519 key's certificate states no key usage but keyAgreement, alone or with one of encipherOnly and decipherOnly
  (RFC 8410 section 5): `certificates.issue` answers `error.InvalidTemplate` for another, and a verification refuses a
  certificate that states one.
- `password_bytes` and `salt_bytes`, of `PrivateKey.parse` and of a PKCS#12 file's limits, are the only bounds on a
  passphrase and a salt: raised past their defaults, they hold for PBES2 and PBMAC1 too.
- `certificates.pem.write` writes a private key as PEM without a table looked up by its bytes, as `PrivateKey.parse`
  reads one.
- A certificate signed with RSASSA-PSS under a hash or a mask function cloak does not verify, SHA-1 by default among them,
  is read, its `signature_algorithm` `unsupported`: `Trust.addDer` and `Trust.addPem` take it as an anchor, whose own
  signature is never verified (RFC 5280 section 6.1). Where the signature is verified it is refused.
- RSASSA-PSS parameters may write out their trailer field, whose one value is 1: a verifier takes it present and absent
  (RFC 4055 section 3.1), in certificates and their keys, requests, revocation lists, OCSP responses and CMS signatures.

## [0.26.0] - 2026-12-25

### Breaking

- `services.Job.Options.timeout` is gone, with `error.ServiceExecutorRequired` in `services.Job.InitError` and
  `services.Job.init` (the same as `NativeVerification.InitOptions.timeout`, `NativeVerification.InitError` and
  `NativeVerification.init`): a deadline is the caller's. Keep it around your own executor, and `abandon` the job when
  it passes. (Each under `certificates` too: `certificates.services.Job.Options.timeout`,
  `certificates.services.Job.InitError`, `certificates.services.Job.init`,
  `certificates.NativeVerification.InitOptions.timeout`, `certificates.NativeVerification.InitError`,
  `certificates.NativeVerification.init`.)
- `tls.TicketKeys.init` refuses, with `error.InvalidOptions`, a `tls.TicketKeys.Options` lifetime and rotation that need
  more than `tls.TicketKeys.max_keys` keys, 32 of them: one for each rotation of the lifetime and the one issuing (also
  as `TicketKeys` of `tls.Connection`, `tls.Session` and `tls.dtls.Datagram`). Rotate less often: a lifetime of seven
  days takes a rotation of 19510 seconds or longer. A ring has room for that many, where it had it for 8
  (`tls.TicketKeys.Ring.keys`, `tls.Connection.TicketKeys.Ring.keys`, `tls.Session.TicketKeys.Ring.keys`,
  `tls.dtls.Datagram.TicketKeys.Ring.keys`).
- `types.seconds`, `types.milliseconds`, `types.spanSeconds`, `types.instant`, `types.secondsSpan`, `types.sameInstant`,
  `types.before`, `types.longer` and `types.positive` are gone: aegis converts with a clamp. Write
  `types.RealSeconds.fromTimestampClamped(time, .down).raw()` for `seconds(time)`, the same of `types.RealMilliseconds`
  for `milliseconds`, `types.Seconds.fromIoDurationClamped(span, .down).raw()` for `spanSeconds(span)`,
  `types.RealSeconds.fromRaw(s).toTimestamp()` for `instant(s)`, std's `.fromSeconds(s)` for `secondsSpan(s)`, std's
  `Timestamp.compare` for `before` and `sameInstant`, `types.Nanoseconds.fromIoDuration(span, .exact).isPositive()` for
  `positive(span)`, and a comparison of the two spans' `nanoseconds` for `longer`. (Also under `certificates`:
  `certificates.types.seconds`, `certificates.types.milliseconds`, `certificates.types.spanSeconds`,
  `certificates.types.instant`, `certificates.types.secondsSpan`, `certificates.types.sameInstant`,
  `certificates.types.before`, `certificates.types.longer`, `certificates.types.positive`.)
- `tls.ech.Key` is made with `tls.ech.Key.init(gpa, config, secret)`, once for all the connections of a server, and
  released with `deinit`: it copies the ECHConfig and the secret, checks them against each other there
  (`error.InvalidConfig`), and its last handle erases the secret (`retain` makes another). Its fields
  `tls.ech.Key.config` and `tls.ech.Key.secret` are gone: read the config with `wire()`. `retry` stays a field, set
  after `init` for a key that is not to be offered. A mismatched pair is no longer `error.InvalidOptions` from a
  server's `init`, which worked out every key's public half again for each connection.
- `certificates.template.NameConstraints.critical` is gone: the extension is always written critical, as every verifier
  asks, cloak's among them. Drop the field; with `false`, `certificates.issue` returned `error.InvalidCertificate`.
- `tls.dtls.Datagram.write` takes at most what a datagram of `mtu` holds, as `writeLimit` now says, and refuses more
  with `error.InvalidLength`: both ignored the MTU they are documented to keep to. Split what you send, or raise the
  MTU with `setMtu` to what your path carries, up to 16 KiB.
- `tls.dtls.Datagram.Error` has `MtuTooSmall`, and `tls.dtls.Datagram.ProvideError` with it: a `switch` that names each
  error needs one more case. `tls.dtls.Datagram.receive`, `tls.dtls.Datagram.send`, `tls.dtls.Datagram.write`,
  `tls.dtls.Datagram.provide`, `tls.dtls.Datagram.keyUpdate`, `tls.dtls.Datagram.newConnectionIds` and
  `tls.dtls.Datagram.requestConnectionIds` return these sets, and `tls.dtls.Datagram.failure` reads the private field
  `tls.dtls.Datagram.failure_now`, which is of the first.
- `tls.Session.native_max_age` is written with its type, `std.Io.Duration`: the same hour, and every use compiles as
  before.

### Added

- `Trust.Snapshot.verify`: a chain checked against a snapshot, given the chain, the time and the identity
  (`Trust.Snapshot.VerifyOptions`), with the purpose, policy, pins, evidence, limits and anchor policies optional. A
  snapshot of the system's policy asks the system on the calling task and then trusts its own roots, as `tls.Session`
  does. `verify.indexed` and `types.Request` are for a caller that keeps generations and tokens.
- `types.RealMilliseconds`: a calendar instant in whole milliseconds, beside `types.RealSeconds`.
- `PrivateKey.parse` reads a PKCS#8 key that carries its public key (RFC 5958's version 1, as RFC 8410 shows for
  Ed25519); a public key that is not the one the private key makes is `error.InvalidKey`.

### Changed

- Pins aegis 0.6.0, almanac 0.2.0 and ladar 0.1.3.
- A `Session` opens the records its transport's buffer already holds in one record buffer, given back and erased
  before it waits for more, where each record allocated, cleared and freed one.
- A write of many records to a `Session` or a `Connection` allocates its output buffer once, for all of them within
  `Limits.output`, where the buffer doubled as each was sealed and copied those before it.
- A small write that overflows a `Session`'s write buffer fills it, sends it as one record and leaves its rest there
  until the next overflow or flush, where the piece went out at once as a second, short record.
- An RSA signature or decryption takes one secret exponentiation for each factor, where it took two: the second
  inverted the blinding value, which now comes out with a product.
- RSA's products are worked out in storage erased once when an exponentiation ends, where each of the thousands in a
  signature cleared 1.8 KB.
- An RSA signature is verified, and an RSA-OAEP message encrypted, by the arithmetic RSA signs with, s2n-bignum's
  where the build has it, where std's rebuilt its constants with some two thousand passes over a 2048-bit modulus each
  time.
- A key agreement on a NIST curve, and a signature or a key on P-384 and P-521, computes one spare point doubling
  where it computed one for each window of the scalar, about an eighth of its field products.
- A P-384 or P-521 signature is verified with the generator's multiples 1 to 127 as constants, 15 KB of them for the
  two curves, where each verification computed eight of its own and added more often.
- An Ed25519 signature is verified without decoding its commitment, a field square root whose result the comparison
  that follows already decides.
- A server with ticket keys digests its client-certificate policy once in a handshake, where it did for each ticket it
  opened or issued: with revocation lists in the policy that read each of them two or three times.
- A handshake parses the peer's leaf certificate once beside its verification, where it did again for the leaf's
  signature: an Ed25519 leaf saves a point multiplication.
- The ROCA check reads an RSA modulus in 32-bit words, once for its first nine primes together, where it read it byte
  by byte for each prime.
- A chain verified for `types.Purpose.time_stamping`, a `cms.verify` timestamp's among them, must end in a leaf whose
  extendedKeyUsage is critical and lists timeStamping alone (RFC 3161 2.3), else `error.InvalidPurpose`:
  anyExtendedKeyUsage, or code signing beside it, passed. `certificates.issue` and `certificates.request` write the
  extension critical when timestamping is a certificate's one purpose.

### Fixed

- `Trust.LoadOptions.timeout` and the waits of `tls.dtls.Datagram.Timing` may be as long as `std.Io.Duration.max`: one
  too long for the clock is held to 584 years.
- `tls.TicketKeys` keeps every key a live ticket names, for a lifetime of up to 31 rotations: a ticket within its
  lifetime opens.
- A `services.Job`'s last handle frees everything the job owns, its shared block too, before it returns the job's
  charge: a `services.Budget` that counts no jobs has none of their memory out.
- `cms.verify` finds a signer's root among any number of `cms.Options.roots` and `timestamp_roots`, where past some
  twelve of them every signature was `error.VerificationLimit`; and a signature carrying 17 to 32 certificates, or
  more than 64 KiB of them, verifies within `max_bytes`.
- `certificates.issue` refuses, with `error.InvalidTemplate`, name constraints on a certificate that is no CA: every
  verifier refuses the certificate they were written into.
- `certificates.issue` and `certificates.request` refuse, with `error.InvalidTemplate`, an encipherment or agreement key
  usage for an Ed25519 or ML-DSA key: every verification refuses the certificate that states it.
- A DNS name whose A-label holds a zero-width joiner or non-joiner, as Persian and Sinhala names do, is a name:
  verifying for one, or a certificate that lists one, was `error.InvalidName`.
- `Trust.addDir` passes over a link that leads to a directory, as it does a directory: it failed the whole load.
- `Pkcs12.chain` takes each issuer by its signature as well as its name: a file holding a CA's certificates under an old
  key and a new one could give a chain that proves nothing.
- `PrivateKey.parse` and `PrivateKey.fromComponents` take an RSA key whose public exponent's top bit is set, 193 or 32771,
  as a certificate of it is taken.
- `PrivateKey.parse` reads a PEM key after text that starts with the digit 0, which it took for DER.
- A TLS 1.3 server with `require_hybrid` asks for a hybrid the client lists with a retry request, where a client that
  sent a classical share alone was refused with `error.HybridRequired`: cloak's own DTLS client, always. `tls.dtls.Cookies`
  dropped such a client's hellos without a word.
- `tls.dtls.Cookies.check` answers a hello that offers a provisioned key and no signature_algorithms, as the
  association does, where it dropped it.
- `tls.dtls.Datagram.newConnectionIds` answers the peer's request with however many it is given: after fewer than were
  asked for, the peer's next request ended the association with `error.TooManyConnectionIdsRequested`.
- A `tls.dtls.Datagram` client passes over a warning that comes before the ServerHello, as a stream does, and either
  end a user_canceled warning: each ended the association with `error.PeerAlert`.
- A DTLS 1.3 handshake whose peer goes silent after part of its flight came, or after it acknowledged this end's, ends
  with `error.HandshakeTimeout`: `tls.dtls.Datagram.timeout` named no time and the association stayed `handshaking` for
  good. It waits as long as a flight and all its retransmissions take (`tls.dtls.Datagram.Timing`). So does a server,
  of either version, that has part of a hello, or that has sent an unproven address all it may.
- A closed `tls.dtls.Datagram` names no `timeout` and sends nothing more: one closed with an acknowledgement or a
  message still due named a time already past, for as long as it was asked.
- A DTLS 1.2 association that has sent its last record ends, with `error.RecordLimit` and an alert to the peer, where
  it stayed `connected` with no way to close it. The last 16 records of a key are kept from application data, for the
  alert, ACKs and DTLS 1.3's KeyUpdate.
- A peer's connection ID that leaves a datagram of `tls.dtls.Datagram`'s MTU no room for a record ends the association
  with `error.MtuTooSmall`: the handshake stood still with no error and no timer. `setMtu` refuses an MTU that small,
  and a spare connection ID that long is discarded.
- A `tls.Session` whose write finds the connection failed, or fails it, hands the transport the alert it sealed: the
  peer saw the transport end with none while `diagnostics` said it was sent.
- A `tls.Session` read whose own answer to the peer (a post-handshake certificate, a warning) is the first write the
  transport refuses goes on with what the peer sent, as it does after a write that failed before it.
- A `tls.Session` whose random draw is no scalar of P-256 or P-384, one in 2^32 for P-256, draws again: the handshake
  ended with `error.InvalidEntropy`.
- A client that offers Encrypted Client Hello and has no server name of its own to send (an address as its identity, or
  `.server_name = .none`) gets the retry configs of a server that could not read its hello: the handshake ended with
  `error.UnsolicitedExtension`, for the server had acknowledged the public name.
- A post-handshake certificate request or answer sent in small records (`max_fragment`, or the peer's
  record_size_limit) no longer runs out of its write epoch halfway: the key update that makes room for it counts the
  records it takes.
- `.ech = .grease` works with a `peer_schemes` list of TLS 1.2 schemes alone: every handshake ended with
  `error.InvalidOptions` before its first message.
- `tls.quic.Handshake.next` gives nothing after the alert of a handshake that failed: a `peer_parameters` event with no
  bytes could follow it.
- A CRL whose number is longer than a `usize` is read, up to the 20 octets RFC 5280 names: with one among the evidence
  every path was refused with `error.DerLimit`.
- A server's own certificate trusted as its anchor is accepted when the server staples an OCSP response: no certificate
  of the path issued it, so the response says nothing here, as a CRL does not. It ended with `error.InvalidRevocation`.
- An OCSP response is matched to its certificate when the issuer's own certificate writes its name in another string
  type or letter case: the hash of the issuer's name is that of the name in the certificate asked about.
- Name constraints on URIs and mail addresses hold for a host written with a final dot, as those on DNS names do, and a
  URI with no authority (`urn:a://host`) meets none: an excluded host could be named by adding the dot.

## [0.25.3] - 2026-12-22

### Added

- `Session.takeArrived` takes in what the transport's reader already holds, never waiting, and says whether the session is
  open, has plaintext to read, was ended by close_notify or failed: for a kept connection the peer may have closed.

## [0.25.2] - 2026-12-22

### Added

- `Pkcs12.Limits.derivations`: the most password derivations one file may ask for, 8 by default.
- `verify.nativePathTo`: `nativePath` with the explicit anchors the system chose among, so a request's
  `anchor_policies` hold; `services.Job.explicitAnchors` gives a job's own copies of them.

### Fixed

- A `Session`'s transport write that fails or is canceled ends its writing: every later write is `WriteFailed` with the
  first cause in `failure`, and no byte is sealed or sent twice. What the peer sent can still be read.
- A server resumes a session only under the `peer_schemes` and `require_pq_auth` its ticket was issued under, and a TLS
  1.2 session only while its `groups` list the session's.
- A client resumes a session only under the `peer_schemes`, and for TLS 1.2 the `groups`, it was made with.
- `Pkcs12.parse` bounds a whole file's password derivations by `Pkcs12.Limits.derivations`, then `KdfLimit`: the MAC's,
  each encrypted content's and each shrouded key's. An identity's file asks for three or four.
- `Pkcs12.parse` erases every buffer it reads a file into before freeing it, an unencrypted key's among them.
- Encrypted Client Hello's HPKE contexts are erased with their owner, and no copy of them stays on the stack.
- A client that fails erases its application write secret at once, with its other secrets.
- A verification's `revocation` is `.good` only when evidence covers every certificate the policy's `coverage` names.
- A server that asks for certificates after the handshake is refused at init when its `peer_schemes` or `client_verify`
  limits leave a request nothing to accept.
- A connected TLS 1.3 client answers any handshake message but a ticket, a CertificateRequest or a KeyUpdate with
  unexpected_message.
- `Session.Signer.sign` is given `PrivateKey.max_signature` bytes (4627, where it was 1024), enough for ML-DSA; a signer
  that returns more is `SigningFailed`.
- A `Session` read canceled while it answers the peer leaves the request to the next read; a request answered with a
  failure sends the peer its fatal alert at once.
- When reading fails while another task writes, the peer is sent the first failure's fatal alert, once, or
  `Diagnostics.alert_unsent` says why not.
- A connection whose two halves close at the same moment, on two tasks, always reaches `Phase.closed`.
- A `Session`'s writer seals the slices of one vectored or repeated write together, where each made a record.
- `Limits.message` and `Limits.handshake` raised past their defaults hold for the handshake's transcript too.
- A server's `Info.server_name` is always the name its client sent; with no memory to keep it the handshake ends with
  `error.OutOfMemory`.
- `tls.SessionCache` keeps every ticket within its bounds, however many of the oldest it displaces.
- A client answers a post-handshake CertificateRequest with a context of up to 255 bytes, whatever its certificate.
- DTLS 1.3: a NewSessionTicket, KeyUpdate or connection ID message is never given up on: past the last retransmission it
  goes again when the peer is next heard from.
- DTLS 1.3: a key update takes over once the peer has acknowledged every message before it as well as its own.
- DTLS 1.3: `newConnectionIds` and `requestConnectionIds` called while a key update waits for its ACK send their message
  under the keys it brings.
- DTLS 1.3: a client offering ECH or ECH GREASE takes connection IDs up to 255 bytes, where one past some 160 failed
  with `BufferTooSmall`.
- DTLS: `dtls.Datagram.timeout` leaves out an ACK the server may not send to an unproven address yet.
- DTLS: at 255 `Timing.retransmissions` a silent peer ends the handshake with `HandshakeTimeout`.
- `tls.quic.Handshake`: the bytes of a `handshake_data` event stay in place until `ack`, whatever is provided meanwhile.
- `tls.quic.Handshake` releases the handshake's scratch and its first two levels' buffers once the peer is
  authenticated.
- A host name with `--` in a label's third and fourth places (`r1---sn-ab5l6nrk.example.com`) is a name like any other:
  only an `xn--` label's encoding is checked.
- A wildcard certificate (`*.example.com`) covers an internationalised subdomain (`xn--bcher-kva.example.com`).
- A certificate with an empty subject passes a CA's directoryName constraints (RFC 5280 section 4.2.1.10); its
  alternative names stay constrained.
- A CA certificate whose name constraints hold a zero-length dNSName is read, and the constraint covers every DNS name.
- `cms.verify` finds a signer, and a timestamp's, whose serial number has its top bit set.
- `cms.verify` reads an RFC 3161 timestamp that states a fraction of a second, and `Verified.time` carries it.
- `Trust.Limits` raised above its defaults holds through `Trust.freeze`. Verifying through a root over 64 KiB needs the
  verification's `chain_bytes` and `receipt_bytes` raised too.
- `Trust.addDir` loads a directory's files where the listing does not tell their kinds (some NFS, FUSE and XFS mounts).
- `Trust.addSystem` finds the root bundle of openSUSE, SLES, OpenELEC, and CentOS and RHEL 7.
- `Pkcs12.certificates` keeps the certificates outside the key's chain in file order wherever the key's own is.
- `PrivateKey.parse` reads the file `openssl ecparam -genkey` writes, with its `EC PARAMETERS` block.
- `NativeVerification` takes a request's `anchor_policies` and holds the system's path to the policy of the anchor it
  ends at, where every such request was `InvalidAnchorPolicy`.
- `NativeVerification` has a `code_signing` or `time_stamping` certificate judged as one, where it was judged as a TLS
  client's and refused.

## [0.25.1] - 2026-12-20

### Changed

- Development on preflight 0.23.1, the workflow generated for it; `site` in ci/preflight.json says what the package
  is in a release's `site.json`.
- Development on preflight 0.21.1, the workflow generated for it. ci/workflow.json gives the Linux release legs' measured seconds (`legs_seconds`, from the latest nightly) in place of `release_legs`, which preflight 0.21 refuses; each tier folds the legs into the fewest jobs they fit.
- Pins aegis 0.5.1, ladar 0.1.2 and almanac 0.1.1.

## [0.25.0] - 2026-12-19

### Breaking

- Post-handshake authentication counts its exchanges in one atomic word of the target's size, so it builds on every
  target, wasm32 among them (which has no 64-bit atomics): a connection makes at most 2^63 - 1 requests on a 64-bit
  target and 2^31 - 1 on a 32-bit one. `tls.Connection.requestCertificate` and `tls.Session.requestCertificate`
  refuse one past that with `error.RequestLimit`, the connection going on, where a context would repeat; a client
  asked past it ends the connection with `HandshakeLimit`. `tls.Connection.RequestError` and
  `tls.Session.RequestError` gain `RequestLimit`: an exhaustive switch over either needs the arm.
- `Trust.addFile`, `Trust.addDir` and `Trust.addSystem`, with `Trust.AddFileError`, `Trust.AddDirError` and
  `Trust.AddSystemError` (the same as `certificates.Trust.addFile`, `certificates.Trust.addDir`,
  `certificates.Trust.addSystem`, `certificates.Trust.AddFileError`, `certificates.Trust.AddDirError` and
  `certificates.Trust.AddSystemError`), are refused by name on a freestanding target, which has no file system, where
  they failed inside std: roots come from bytes there, through `Trust.addDer` and `Trust.addPem`.

### Added

- `certificates.certificate.Algorithm.checkEd25519`: the checks every Ed25519 public key gets, beside `checkEc` and
  `checkRsa`, for a key from a certificate, a raw key or one a caller builds (a JWK's x): a canonical encoding of a
  point on the curve, not the identity or the point of order 2, and of order L, with no small-order component. A
  certificate's Ed25519 key is checked by it.

### Changed

- Requires Zig 0.17.1 (`minimum_zig_version`), the family's Zig.
- Development on preflight 0.20.1 and shakedown 0.8.0, and the workflow generated for its ci, release and nightly tiers (its Linux release legs in pairs, its Windows links in one job and its riscv64 suite in three shards).
- A certificate's times are read and written through almanac's calendar (`Date`, `Time`), a new dependency, where
  cloak counted days by hand and wrote them through `std.time.epoch`; the same times are accepted, refused and
  written.

### Fixed

- RSA-OAEP decryption (`PrivateKey.decrypt`) compiles for a 32-bit target: the separator's offset slices the
  message as a usize, where a u64 was refused.

## [0.24.0] - 2026-11-27

### Breaking

- Limits are aegis scalars, a size `aegis.units.Bytes(usize)` and a count `types.Limit(.name)` (an `aegis.units.Count` named by what it counts, one type per name, so a limit passes between the options that share it), where each was a bare `usize`: `types.Limits.chain_bytes`, `types.Limits.parsed_bytes`, `types.Limits.receipt_bytes`, `types.Limits.certificates`, `types.Limits.depth`, `types.Limits.intermediates`, `types.Limits.candidates`, `types.Limits.parses`, `types.Limits.signatures`, `types.Limits.rejected`, `types.Limits.policy_nodes`, `types.Limits.constraint_work`, `types.Limits.policy_work`; `Trust.Limits.bytes`, `Trust.Limits.file_bytes`, `Trust.Limits.certificate_bytes`, `Trust.Limits.roots`, `Trust.Limits.directory_entries`; `Identity.Options.chain_bytes` and `Identity.Options.certificates` (also `ClientAuth.Options.chain_bytes`, `ClientAuth.Options.certificates`); `PrivateKey.ParseOptions.bytes`, `PrivateKey.ParseOptions.salt_bytes`, `PrivateKey.ParseOptions.password_bytes`, `PrivateKey.ParseOptions.depth`, `PrivateKey.ParseOptions.elements`, `PrivateKey.ParseOptions.iterations`; `Pkcs12.Limits.bytes`, `Pkcs12.Limits.salt_bytes`, `Pkcs12.Limits.password_bytes`, `Pkcs12.Limits.iterations`, `Pkcs12.Limits.bags`, `Pkcs12.Limits.nesting`; `SessionCache.Options.max_bytes`, `SessionCache.Options.max_entries`, `SessionCache.Options.per_key`. Migration: `.chain_bytes = .literal("64KiB")`, `.certificates = .fromRaw(16)`; read one with `.raw()`. The same fields through the `certificates` namespace: `certificates.ClientAuth.Options.certificates`, `certificates.ClientAuth.Options.chain_bytes`, `certificates.Identity.Options.certificates`, `certificates.Identity.Options.chain_bytes`, `certificates.Pkcs12.Limits.bags`, `certificates.Pkcs12.Limits.bytes`, `certificates.Pkcs12.Limits.iterations`, `certificates.Pkcs12.Limits.nesting`, `certificates.Pkcs12.Limits.password_bytes`, `certificates.Pkcs12.Limits.salt_bytes`, `certificates.PrivateKey.ParseOptions.bytes`, `certificates.PrivateKey.ParseOptions.depth`, `certificates.PrivateKey.ParseOptions.elements`, `certificates.PrivateKey.ParseOptions.iterations`, `certificates.PrivateKey.ParseOptions.password_bytes`, `certificates.PrivateKey.ParseOptions.salt_bytes`, `certificates.Trust.Limits.bytes`, `certificates.Trust.Limits.certificate_bytes`, `certificates.Trust.Limits.directory_entries`, `certificates.Trust.Limits.file_bytes`, `certificates.Trust.Limits.roots`, `certificates.types.Limits.candidates`, `certificates.types.Limits.certificates`, `certificates.types.Limits.chain_bytes`, `certificates.types.Limits.constraint_work`, `certificates.types.Limits.depth`, `certificates.types.Limits.intermediates`, `certificates.types.Limits.parsed_bytes`, `certificates.types.Limits.parses`, `certificates.types.Limits.policy_nodes`, `certificates.types.Limits.policy_work`, `certificates.types.Limits.receipt_bytes`, `certificates.types.Limits.rejected`, `certificates.types.Limits.signatures`, `tls.Connection.SessionCache.Options.max_bytes`, `tls.Connection.SessionCache.Options.max_entries`, `tls.Connection.SessionCache.Options.per_key`, `tls.Session.SessionCache.Options.max_bytes`, `tls.Session.SessionCache.Options.max_entries`, `tls.Session.SessionCache.Options.per_key`, `tls.SessionCache.Options.max_bytes`, `tls.SessionCache.Options.max_entries`, `tls.SessionCache.Options.per_key`.
- Every public declaration the entries below changed, by name, as preflight's release check reads them from ci-standard f991816 on (the check before it passed cloak's build without them, so none of these was checked against v0.23.1):
  - the interfaces with no `context: ?*anyopaque`, their fields and functions, and the options and functions that hold or take them: `NativeVerification.InitOptions.executor`, `certificates.NativeVerification.InitOptions.executor`, `certificates.services.Job.Executor.context`, `certificates.services.Job.Executor.submit`, `certificates.services.Job.Options.executor`, `services.Job.Executor.context`, `services.Job.Executor.submit`, `services.Job.Options.executor`, `tls.Connection.ClientOptions.certificate_compression`, `tls.Connection.ClientOptions.key_log`, `tls.Connection.KeyLog.context`, `tls.Connection.KeyLog.write`, `tls.Connection.ServerOptions.certificate_compression`, `tls.Connection.ServerOptions.external_psk`, `tls.Connection.ServerOptions.key_log`, `tls.Connection.offload`, `tls.Session.Custom.context`, `tls.Session.Custom.verify`, `tls.Session.Options.certificate_compression`, `tls.Session.Options.key_log`, `tls.Session.Options.signer`, `tls.Session.ServerOptions.certificate_compression`, `tls.Session.ServerOptions.external_psk`, `tls.Session.ServerOptions.key_log`, `tls.Session.ServerOptions.signer`, `tls.Session.Signer.context`, `tls.Session.Signer.sign`, `tls.Session.Trust.custom`, `tls.Session.signer`, `tls.certificate_compression.Codec.compress`, `tls.certificate_compression.Codec.context`, `tls.certificate_compression.Codec.decompress`, `tls.dtls.Datagram.KeyLog.context`, `tls.dtls.Datagram.KeyLog.write`, `tls.dtls.Datagram.Options.key_log`, `tls.dtls.Datagram.ServerOptions.external_psk`, `tls.dtls.Datagram.ServerOptions.key_log`, `tls.offload.Installer.context`, `tls.offload.Installer.install`, `tls.offload.Installer.installFn`, `tls.offload.Keys.Installer`, `tls.offload.Keys.Installer.context`, `tls.offload.Keys.Installer.install`, `tls.offload.Keys.Installer.installFn`, `tls.offload.linux.Socket.installer`, `tls.psk.Lookup.context`, `tls.psk.Lookup.find`, `tls.quic.Handshake.KeyLog.context`, `tls.quic.Handshake.KeyLog.write`, `tls.quic.Handshake.Options.certificate_compression`, `tls.quic.Handshake.Options.key_log`, `tls.quic.Handshake.ServerOptions.certificate_compression`, `tls.quic.Handshake.ServerOptions.external_psk`, `tls.quic.Handshake.ServerOptions.key_log`;
  - `Session`'s ends (`input_end`, `output_end`), its error sets, which can be `std.Io.Cancelable`, and the functions that return them: `tls.Session`, `tls.Session.AwaitError`, `tls.Session.Diagnostics.verification`, `tls.Session.FinishError`, `tls.Session.KeyUpdateError`, `tls.Session.OpenError`, `tls.Session.RequestError`, `tls.Session.VerifyError`, `tls.Session.accept`, `tls.Session.awaitCertificate`, `tls.Session.finish`, `tls.Session.keyUpdate`, `tls.Session.open`, `tls.Session.requestCertificate`;
  - the new arms (`Purpose`'s `code_signing` and `time_stamping`, `PrivateKey.Components.mldsa`), `encodePublicKey`'s `InvalidPublicKey`, and `native_max_age`, a `secondsSpan`: `certificates.PrivateKey.Components`, `certificates.certificate.Algorithm.encodePublicKey`, `certificates.certificate.Certificate.Algorithm.encodePublicKey`, `certificates.types.Purpose`, `types.Purpose`, `tls.Session.native_max_age`;
  - fields whose types are the same and only spelled by their full path in the surface: `tls.dtls.Datagram.flights`, `tls.dtls.Datagram.readable`, `tls.dtls.Datagram.sent_records`, `tls.quic.Handshake.current`, `tls.quic.Handshake.partial`.
- `Session.open` and `Session.accept` take the transport as ends that say why a read or a write failed, `aegis.io.ReadEnd` and `aegis.io.WriteEnd`, where they took a bare `*std.Io.Reader` and `*std.Io.Writer`. A canceled transport read or write comes out as `error.Canceled`, and the peer is sent nothing, where it was `ReadFailed` with the cause left in the transport's own `err`; any other transport failure is still `ReadFailed` or `WriteFailed`, its cause now in `failure()`. `Session.readEnd()` and `Session.writeEnd()` give the session's own plaintext reader and writer as ends, for a layer above. Write `.fromStream(&reader), .fromStream(&writer)` (or `.fromFile`) where `&reader.interface, &writer.interface` was; `.causeless(...)` for an end that records no cause. On aegis 525f909 (`aegis.io`).
- A key log is handed the task's `Io` with each line: `Connection.KeyLog.write` (also `Datagram.KeyLog` and QUIC's) is `fn (log: *KeyLog, io: ?std.Io, line: []const u8) void`. A `Session` hands its own `Io`, so a sink that writes to a file or a socket can write under blocked cancel protection, and a cancel lands at the handshake's next cancellation point rather than in the key-log write. The engine driven directly (`Connection`, `Datagram`, QUIC) hands null. Add the `?std.Io` parameter to your `write`.
- A caller's signer and verifier wait through the session's `Io` and can say they were canceled. `Session.Signer.sign` takes `io: std.Io` after the signer and returns `Session.SignError!usize` (`error{SigningFailed} || std.Io.Cancelable`); `Session.Custom.verify` takes `io: std.Io` after the verifier, and `Session.VerifyError` gains `Canceled`. A remote signer (an HSM, a KMS) or a verifier that checks status online returns `error.Canceled` when its task is canceled, and `Session.open` and `accept` return it, sending the peer nothing, where any failure was `signing_failed` or a refusal. Add the `std.Io` parameter to your `sign` and `verify` functions.
- A cancelled entropy draw is `error.Canceled`, where it was `EntropyUnavailable`: `PrivateKey.GenerateError`, `Issue.Error`, `Session.OpenError` and `Session.AwaitError` gain `Canceled`, and an exhaustive switch over one needs that arm. A session handshake cancelled while drawing its entropy returns `Canceled` and sends the peer nothing, where it failed with `internal_error` sent. `Session.awaitCertificate` cancelled waiting for the read lock is `Canceled`, where it was `ReadFailed` and marked the session failed.
- `Purpose` has `code_signing` and `time_stamping`: an exhaustive switch over it needs those arms.
- The interfaces a caller supplies carry no `context: ?*anyopaque`: `Connection.KeyLog`, `certificate_compression.Codec`, `Session.Custom`, `Session.Signer`, `Psk.Lookup` (`external_psk`), `services.Job.Executor` and `offload.Installer`. Each is now a field of the caller's own type; its functions take a pointer to it and recover the owner with `@fieldParentPtr`, and the options take that pointer (`key_log: ?*KeyLog`, `certificate_compression: []const *Codec`, `trust = .{ .custom = *Custom }`, `signer: ?*Signer`, `external_psk: ?*Lookup`, `executor: ?*Executor`, `Connection.offload(direction, *Installer)`). `linux.Socket` and the test kernel hold their `installer`; `Socket.installer()` is gone. A key log, for one:

  ```zig
  const Lines = struct {
      writer: *std.Io.Writer,
      key_log: cloak.tls.Connection.KeyLog = .{ .write = write },

      fn write(log: *cloak.tls.Connection.KeyLog, line: []const u8) void {
          const self: *Lines = @fieldParentPtr("key_log", log);
          self.writer.writeAll(line) catch {};
      }
  };
  var lines: Lines = .{ .writer = out };
  // options: .key_log = &lines.key_log
  ```
- `tls.offload.Installer` has `rekeysFn`: an installer says whether its kernel takes a direction's keys again, so a connection under one that does not never sends a KeyUpdate it could not follow. `tls.offload.linux.Socket` carries the kernel's `Capabilities` (from `probe`) beside its descriptor, which its installer answers from.
- `PrivateKey.Components` gains `mldsa` (an ML-DSA key from its seed): a switch over it that names every case needs one more.
- `certificates.signature.digestOf` returns `error{UnsupportedAlgorithm}![]const u8`: Ed25519, ML-DSA and an unsupported algorithm, which have no message digest, are refused as `verifyDigest` refuses them, where they reached `unreachable` (a panic for a caller passing an algorithm a certificate named). Callers add a `try`.
- `certificate.Algorithm.encodePublicKey`'s error set gains `InvalidPublicKey`: a key a caller builds whose encoding does not fit `out`, or an RSA key with an empty modulus or exponent, is refused, where it failed an assertion (undefined behaviour in ReleaseFast).
- `tls.SessionCache.store` returns whether it kept the ticket (`bool`), and `tls.SessionCache.StoreError` is gone (also as `tls.Connection.SessionCache.store`, `tls.Connection.SessionCache.StoreError`, `tls.Session.SessionCache.store` and `tls.Session.SessionCache.StoreError`): a cache keeps what it can, and a ticket empty or past `max_ticket` bytes, or one there is no memory for, is not kept, as one past the byte bound already was not, where those two were errors every caller in cloak dropped. Write `_ = cache.store(fields)` (or test the answer) where `try cache.store(fields)` was.

### Added

- `PrivateKey.publicKey`: the key's public half as a `certificate.PublicKey`, borrowing the key, where a caller encoded `publicKeyInfo` and parsed it back.
- `certificates.signature.verifies`: whether a signature verifies, for a search among candidate signers, where a refusal means only "not this one" (an OCSP response's possible issuers, a certificate's SCTs).
- `tls.Connection.Diagnostics.alert_unsent` and `tls.Session.Diagnostics.alert_unsent`: why the last alert this side tried to send was not written (no room left in the output, or a write side that could no longer seal), where such an alert was dropped with nothing to say so.
- `Pkcs12.Collector.parsed`: each collected certificate parsed once, from the copy the collector keeps, where the chain was ordered by parsing each again.
- The types public structs already held in their fields are public (`tls.Session`'s key-log relay, the DTLS datagram engine's outgoing, sent-record and readable buffers, the QUIC handshake's current and partial states, the TLS client's and server's scratch and key schedules, post-handshake authentication's exchange, the ML-KEM exchange's private half, macOS's CFArray callbacks), as glint's Z012 asks. Nothing about them changed.
- `cms.verify`: a CMS signature (RFC 5652 SignedData) verified against the caller's roots, at the time an RFC 3161 timestamp proves, failing closed (docs/design.md "CMS"); `Purpose.code_signing` and `Purpose.time_stamping`; `cloak-nuget-check`, a NuGet package's author signature and package hash checked, for a tool that pins cloak (bay's NuGet pins).
- `tls.offload.freebsd`: FreeBSD's kernel record layer (ktls(4), FreeBSD 13 and later; design C9.1). `Socket.install` gives a direction's keys to a TCP socket once (`TCP_TXTLS_ENABLE` or `TCP_RXTLS_ENABLE`; a second install is `RekeyUnsupported`, since FreeBSD has no TLS 1.3 key update), and `probe` reports what the running kernel takes. AES-GCM and ChaCha20-Poly1305 move, CCM stays in software, and so does a write direction under a peer's record_size_limit. `tls.offload.Keys.equivalentRecords` is the count a kernel that cannot read its records back reports to `offloadRecords`: ceil(2n / 1025) full-size records for n bytes, sound for any framing.
- ML-DSA keys from their seed: `fromComponents(.mldsa)` takes the 32-byte seed and optionally the public key, compared with the seed's, as RFC 9964's JOSE keys (`AKP`) carry them; the same constructor RFC 9881's seed form is read through.
- Key generation: `PrivateKey.generate(gpa, io, kind)` for P-256, P-384, P-521, Ed25519, X25519 (agreement alone: an ephemeral key, as JWE's ECDH-ES draws), ML-DSA-44/65/87 and RSA (`.{ .rsa = .@"2048" | .@"3072" | .@"4096" }`, e = 65537), entropy from `io.randomSecure`, each key built by the constructor a parsed key of its kind goes through. RSA follows FIPS 186-5 A.1.3 in constant time on every value kept: probable primes 7 mod 8 with the top two bits set, trial division by the primes below 2^12, Miller-Rabin with Table B.1's rounds, d from lambda by the small-e inverse, the whole as one scrubbed computation; generated keys pass `fromIntegers`, their factors are prime by an independent test on std, and they sign (PKCS#1, PSS) and decrypt (OAEP).
- `PrivateKey.pkcs8(gpa)`: the key as DER PrivateKeyInfo in a `SecretBytes`, what `parse` reads back (RSA's RSAPrivateKey, EC with its public point, Ed25519 and X25519 per RFC 8410, ML-DSA in RFC 9881's seed form when the seed is known, generated or read, and as its expanded key otherwise); `certificates.pem.write` armours it, or any DER.
- Certificates and requests written: `certificates.issue(gpa, io, template, subject_key, issuer)` writes and signs what a `Template` says (subject, serial, validity, SubjectAltName, CA and path length, key usage, extended key usage, key identifiers, AIA, CRL distribution points, policies, name constraints, raw extensions), self-signed or under an issuer's certificate and key, and parses and verifies what it made before returning it; `certificates.request` writes a PKCS#10 request, `certificates.Request.parse` reads one as a CA reads hostile input and `verifyRequest` checks its proof of possession. Issued roots, intermediates and leaves on every key kind verify as paths through cloak's verifier, with name constraints enforced.
- SCTs in the leaf's OCSP response (RFC 6962 section 3.3): the SignedCertificateTimestampList an OCSP response carries for the leaf (singleExtension 1.3.6.1.4.1.11129.2.4.5), stapled or in `Evidence.ocsp`, counts toward the transparency policy as a delivered list, read from the first response that validates for the leaf and only when revocation reads it (mode not `.off`).

### Changed

- cloak's own development holds it to the family's policy: `"policy": "family"` in ci/preflight.json, beside the hardened profile ci/workflow.json already declares; the hardened and hardened-tsan legs pass.
- The package a project fetches holds no test data: every fixture, vector and key the tests read moved from `src/` to `testdata/`, outside build.zig.zon's paths, and the tests, probes and benchmarks read them through the development build's `testdata` module. A fetch is 1.8 MB compressed and 8.8 MiB unpacked, where it was 18 MB and 70 MiB.
- The field routines' x86_64 choice between s2n-bignum's BMI2/ADX forms and the base ones is ladar's (`ladar.has(.x86_bmi2_adx)`, pinned at c347b66), where cloak ran CPUID itself; the family's one detection. The AArch64 choice by the core's model (MIDR) stays here, which ladar leaves to its users.
- Under a kernel that takes a direction's keys once (Linux before 6.14, FreeBSD), a TLS 1.3 connection no longer sends a KeyUpdate the kernel cannot follow, which left the peer reading a truncated stream. `keyUpdate` refuses (`NoKeyUpdate`, as under TLS 1.2); where one is due (a quarter of the record budget left, or the peer's request) the write side closes with close_notify, and the read side ends at its limit as TLS 1.2's does. A peer's KeyUpdate still ends the connection.
- RSA's private operation multiplies and squares with s2n-bignum's formally verified routines on x86_64 and AArch64: Karatsuba and `bignum_emontredc_8n` for moduli of a multiple of 8 limbs (the halves of RSA-2048, -3072 and -4096) on AArch64 and on x86_64 with BMI2 and ADX, its generic Montgomery routines at other widths and without them. Squarings now have their own routine. The exponentiation stays constant time with base blinding, fixed windows and the public check of every result.
- Ed25519 runs on formally verified arithmetic too: s2n-bignum's base and double-base multiplications and point decoding (x86_64 and AArch64), elsewhere cloak's extended-coordinate formulas over fiat-crypto's field, and its scalars on cloak's constant-time Montgomery field. Key creation, signing, verification and the certificate key check no longer use std's Edwards25519. Verification is the cofactorless equation as before (std's `verifyStrict`): S below L, A and R on the curve and not of x = 0; a key whose y is not below p is still `InvalidPublicKey`. Signatures are unchanged byte for byte.
- An RSA private key keeps its private exponent d (validated as before), so it can be written back.
- The Linux kernel record layer's tests run on CI, where they skipped: a "kernel TLS" job on Ubuntu loads the `tls` module (`zig build kernel-tls-setup`, `sudo modprobe tls`) and runs them alone (`zig build kernel-tls`), where the probe fails if the kernel has no record layer (`CLOAK_KERNEL_TLS=required`), so a skip cannot pass for a run. Elsewhere a kernel without the module still skips them.
- aegis 0.3's names: `aegis.Secret` where `aegis.secret.Secret` was, `assert.invariant` where `assert.pre` and `assert.post` were, and the trust store's load waits on its guard (`held.wait(&condition, io, deadline)`). Pins aegis breaking-0.3 (7bdb587) and shakedown's port to it, whose fault callbacks are `shakedown.Hook`s (the trust store's stalled-read test).
- Development: `cloak-nuget-check` and the misuse checks (`ci/failstop.zig`) write standard output and standard error through a streaming writer, where a positional one wrote them at an offset: output appended to a file was written over from its start (glint P014).
- Pins aegis 0.5.0 and ladar 0.1.1.

### Fixed

- A native verification job's scratch charge adds its fixed 508 bytes through a checked sum, so a depth limit whose descriptors reach the top of `usize` is `ServiceLimit` where the bare add could overflow.
- The RSA key generation's stack test builds for riscv64: its entropy source seeded ChaCha in a field's default, which runs the key setup at compile time, past the branch quota where the target has no vector path. It is seeded at run time. Tests only.
- `cloak-nuget-check` is built only for a hosted target. It is a command-line tool on `std.process` and `Io.Threaded`, which does not compile for a freestanding one; a wasm32-freestanding build now gets the library alone, where its check failed inside std.
- Windows on x86_64 links again for good: the COFF directive that gives s2n-bignum's X25519 base ladders their function entry now goes at each function's end, as ELF's does, where `.ifdef` gives it to the renamed routines alone and the local functions keep their labels (`src/crypto/vendor/shim`; the vendored files are unchanged). 0.23.1's change to the label's name did not link.
- An ML-DSA key generated in a Debug build reaches less stack than the depth its generation erases: each level's key is built in a function of its own (`Key.mldsaSeed`), where one function built every level's inline and Debug held a whole key material for each in its frame, 147944 bytes of the 131072 erased on Linux.
- A legacy PEM key (`DEK-Info`) opened with a wrong passphrase is `BadPassword` every time, where about one wrong passphrase in 256 unpadded its ciphertext and the bytes it decrypted to were `InvalidDer` or `InvalidKey`. An encrypted PKCS#8 key decrypted to a supported shape that is no supported key is `UnsupportedKey`, and one past a bound `InputLimit`, where either was `BadPassword`.

## [0.23.1] - 2026-10-31

### Fixed

- Windows on x86_64 links again: s2n-bignum's X25519 base ladders give the label their Windows entry calls a function directive, which cloak's shim named `cloak_<label>` while the label kept its own name, so the linker looked for a symbol nothing defined. The label now takes the same name (`src/crypto/vendor/shim`; the vendored files are unchanged).
- Debug builds erase 128 KiB below a private key's parse, not 96 KiB: Zig's own x86_64 backend, which compiles Debug for x86_64 Linux, has larger frames than LLVM, and an encrypted RSA key's parse reached 108 KiB there, past what was erased.
- A server with `external_psk` set panicked on a crafted pre_shared_key identity: `Psk.ImportedIdentity.parse` added the identity's leading length, and then its context length, to small constants in 16 bits, which overflowed for an identity length of 0xfffe or 0xffff or a context length of 0xfffa or more (a panic in every build, the file running with runtime safety). The lengths are now read as usize, and such an identity reads as a plain one, as other bytes do. Affected: 0.21.0 to 0.23.0.

## [0.23.0] - 2026-10-28

### Breaking

- `certificate.PublicKey` gains `x25519` (RFC 8410's id-X25519, read and written); an exhaustive switch over it needs the case. No signature verifies under it and TLS picks no scheme for it.
- Pins aegis 0.2 (0.2.3): the aegis types in cloak's API (`types.Seconds`, `types.Nanoseconds` and the other units, `Trust.AddFileError`'s `aegis.own.ReadFileError`) are aegis 0.2's, so a package on cloak and aegis 0.1 moves to aegis 0.2 with it.
- `certificate.Algorithm.Curve` gains `p521`, and TLS's `Group` and `SignatureScheme` name secp521r1 and ecdsa_secp521r1_sha512; an exhaustive switch over `Curve` needs the case.

### Added

- `Pkcs12`: PKCS#12 (PFX, `.p12`, RFC 7292) files read into their private key and certificates, the key's certificate first and then its issuers in chain order (`chain()`, what `Identity.init` takes); a key-less trust store gives its certificates alone. The MAC is checked first, before anything is decrypted: HMAC under RFC 7292's KDF (SHA-1, SHA-224, SHA-256, SHA-384, SHA-512) or PBMAC1 (RFC 9579), compared in constant time; a file without one is `Unauthenticated` unless the caller sets `require_mac = false`. Contents under PBES2 (PBKDF2 with AES-CBC or DES-EDE3-CBC) or PKCS#12's PBE (3DES, two-key 3DES, RC2-128 and RC2-40, as Windows and OpenSSL 1.x exports encrypt certificates); RC4 and public-key privacy are `UnsupportedEncryption`. BER (NSS's and Windows' writers) is normalised to DER first. Passwords are UTF-8; the BMPString form RFC 7292 asks for is made for its KDF, and an empty password is tried in both encodings writers use. One key per file (`MultipleKeys`); a key no certificate matches is `KeyMismatch`. Read against OpenSSL 4.0.3 (default, legacy, PBMAC1, no MAC, no encryption, empty and non-ASCII passwords), NSS 3.128, go-pkcs12 0.7.4, Python cryptography 46.0.5 and macOS's `security export`.
- `PrivateKey.parse` reads encrypted PKCS#8 under PKCS#12's PBE too (`openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES`): one password-based decryptor serves both.
- `cloak.cipher`, JOSE's symmetric constructions (RFC 7516 and 7518) on scrubbed kernels: `AesGcm(128 | 256)` sealing and opening under a caller's nonce and AAD (a buffer of the wrong length stops the caller, in ReleaseFast too), AES key wrap (`keyWrap`, RFC 3394, the integrity check in constant time and the output written only when it holds; keys up to 512 bytes), and `CbcHmac(.a128cbc_hs256 | .a256cbc_hs512)`, RFC 7518 §5.2's composite, its tag checked in constant time before one block is decrypted and the padding checked under masks. CBC is exposed only as the composite. AES-192 is not offered. Wycheproof's aes_gcm, aes_wrap, a128cbc_hs256 and a256cbc_hs512 files.
- RSA-OAEP (RFC 8017 §7.1): `PrivateKey.decrypt(scheme, ciphertext, noise, out)` on the blinded, publicly checked private operation, the encoding decoded in constant time, one `DecryptionFailed` for every bad ciphertext; `certificates.encryption.encrypt` for the public side. `certificate.Algorithm.Encryption` names the scheme (`oaep`: SHA-1, SHA-256, SHA-384 or SHA-512 for the label and MGF1). No RSAES-PKCS1-v1_5. Wycheproof's rsa_oaep files.
- Key agreement with a held key: `PrivateKey.agree(peer, out)`, ECDH on P-256, P-384 and P-521 (the peer on the curve, not the identity) and X25519 (an all-zero result refused, RFC 7748 §6.1). Wycheproof's ecdh_secp256r1_ecpoint, ecdh_secp384r1_ecpoint and x25519 files.
- X25519 keys: read from PKCS#8 (RFC 8410) or made by `fromComponents(.x25519)`; they agree and sign nothing.
- P-521 (secp521r1): ECDSA signatures verified (DER and r || s, every Wycheproof ecdsa_secp521r1_sha512 vector), made by a P-521 `PrivateKey` (hedged nonces; SEC 1, PKCS#8 and `fromComponents(.{ .ec = .{ .curve = .p521, ... } })`), ECDH (`PrivateKey.agree`, Wycheproof's ecdh_secp521r1_ecpoint), certificates on P-521 keys and signed with ecdsa-with-SHA512, and in TLS the signature scheme ecdsa_secp521r1_sha512 (offered by default) and the group secp521r1 (offered only when listed, as BoringSSL does). JOSE's ES512 rests on it.
- The P-521 field is formally verified code: s2n-bignum's assembly (HOL Light proofs) on x86_64 and AArch64, chosen once per process between its BMI2/ADX and base forms (x86_64) and by core (AArch64), and fiat-crypto's generated Zig (Rocq proofs) elsewhere, both vendored unchanged with their provenance (`src/crypto/vendor/PROVENANCE.md`). The scalars run on cloak's generic constant-time Montgomery field.
- `bench/jose.zig`: OAEP, agreement, key wrap, the composite and GCM beside std.
- `certificate.Algorithm.checkEc(curve, point)`: the checks every EC public key gets (an uncompressed SEC 1 point of the curve's length, on the curve), for a key built by a caller (a JWK's `x` and `y`) as `checkRsa` is for RSA; the SPKI reader uses it.
- `tls.Connection.peerLeaf()` and `Session.peerLeaf()`, with `keep_peer_leaf` on the client's and the server's options (off by default, so a connection that does not ask holds nothing more): the peer's leaf certificate (DER), both roles, TLS 1.3 and 1.2, once its chain passed the verification policy and its key signed the handshake (CertificateVerify, or a TLS 1.2 server's ServerKeyExchange); a server's later post-handshake answer that proves a certificate replaces it as that answer settles. Only the leaf is kept, in storage the connection owns until `deinit`, bounded by the chain's byte limit: what RFC 8705 binds an access token to (`x5t#S256`). Null before the handshake completes, after a failure, when the peer proved no certificate (none asked, an empty Certificate, a raw public key) and on resumption: tickets do not carry the leaf, and do not grow to, so a server binding tokens to certificates sees a resumed client as having none.

### Changed

- P-256, P-384 and X25519 run on formally verified arithmetic, as P-521 does. P-256's and P-384's fields are s2n-bignum's Montgomery multiplication, squaring and inversion (x86_64 and AArch64) with fiat-crypto's addition, subtraction and negation inlined, and fiat-crypto's Zig everywhere else. X25519 is s2n-bignum's ladder, or RFC 7748's ladder over fiat-crypto's field. The three NIST curves share one implementation (complete-by-selection additions, the masked signed-window walk, P-256's comb), and so do their ECDH, ECDSA signing and verification. P-384 no longer walks std's generic points.
- ECDSA nonces on P-256 and P-384 take the reduced digest (RFC 6979's bits2octets) into the DRBG, as P-521's did. With no noise, a signature over a digest at or above n differs from earlier releases'; any other is unchanged.
- RSA private keys load in a fraction of the time, an RSA-2048 key's checks no longer walking 8192 bits: the agreement checks reduce over the integers' encoded widths instead of the fixed 8192-bit capacity, skip the bits below the modulus's width, check e * dp and e * dq (half as long) beside d's agreement with dp and dq, and the Montgomery constants start at the modulus's top bit. Every check is the one before; the widths walked are the DER lengths, public.
- AES-CBC key-file decryption runs on the AES instructions where the target has them (AES-128 and AES-256), the fixed-arithmetic AES elsewhere and for AES-192.
- PBKDF2 keeps HMAC's keyed inner and outer states across rounds, two compressions per round instead of four, and SHA-1 runs on the ARMv8 SHA-1 instructions where the target has them (std's SHA-1 has no accelerated path).
- TLS's secrets each have an aegis owner (`Secret`, `SecretBytes`) with a lifetime of its own, where the handshake's state was wiped whole when it ended: the transcript hashes, the client and server randoms, the ECH key input (erased once the HPKE context is set up), the GREASE seed, the signature noise and signed content, the external PSK keys, the ticket age obfuscators, the opened inner hello, the record and handshake-message buffers of TLS, DTLS and QUIC, and the HMAC, key-exchange and ticket working states. What the protocol sends in the clear (session ids, cookies, connection IDs, tickets, certificates and the statements about them) is public and kept as it was.
- Shared state, locks and time are aegis's: `Identity`, `PrivateKey`, trust snapshots, verification jobs and delegated credentials count their handles with `Shared` (cleanup by the last release, an exhausted count a stop), a `Session`'s transport reader and writer are each held in a `BlockingGuarded` by the task using it, a timed trust load waits on a `Condition`, a connection's and post-handshake authentication's shared words are `Atomic` cells of their own domains, Client's ECH status is a `state.Machine`, and time converts between units through `units` (whole seconds and milliseconds saturate, as before).
- An AES-CCM record or HPKE message whose tag fails leaves no plaintext: CCM, which decrypts before it checks, applies the keystream again so the output holds the ciphertext; GCM and ChaCha20-Poly1305 check first and write nothing.

### Fixed

- A connection's record and handshake-message buffers, QUIC's per-level message buffers and the ECH inner hello were freed without being erased when they grew or were rebuilt: the previous record's plaintext and the inner hello stayed in freed memory.

## [0.22.2] - 2026-10-25

### Changed

- Pins aegis 0.1.17.

### Fixed

- Where std runs AES in software (x86_64 without AES-NI and AVX, AArch64 without its AES instructions), the record and ticket kernels left AES key schedules and round state on the stack: std's software rounds reach about 19 KiB optimized (88 KiB in Debug), and the kernels erased the 4 KiB the hardware path needs. An AES kernel now erases 32 KiB there (128 KiB in Debug); ChaCha20-Poly1305 and hardware AES keep 4 KiB. The kernels' depth test measures each kernel against its own depth. Found by the F93 campaign under x86_64 without AES-NI.
- ECH's HPKE context sealed and opened with std's AEAD directly, in no scrubbed frame and with its key and nonce passed by value, which left them on the stack on every target. It now seals and opens through the record kernels, which make the nonce inside from the base nonce and the sequence number. A new F93 test searches the stack after a context's sealing and opening, every AEAD.

## [0.22.1] - 2026-10-22

### Fixed

- Linux: the kTLS probe made, accepted and closed its loopback sockets with the kernel's own calls, past the C library where one is linked. ThreadSanitizer forgets a descriptor only at a close it sees, so the next file another thread opened under one of those numbers read as a data race "in close". They go through the C library wherever one is linked, as std's do.

## [0.22.0] - 2026-10-22

### Added

- Encrypted Client Hello over DTLS 1.3 (RFC 9849 with RFC 9147): `Datagram`'s `ech` (client) and `ech_keys` (server), and `Datagram.echRetryConfigs` after `EchRejected`. The stateless cookie check opens a first hello's ECH as the association would and answers the inner hello, its retry request confirming acceptance; the cookie keeps what the second hello opens under. A rejected client sends its last flight, then ech_required.
- `Credential.must_match_issuer` and `ClientCredential.must_match_issuer` (BoringSSL's must-match-issuer): a credential taken only when the peer's certificate_authorities names an issuer in its chain, never as a fallback; a server left with none ends with handshake_failure (`NoMatchingIssuer`).
- `max_fragment` (Connection and Session, both roles): the most plaintext one record this end sends carries, 64 to 2^14, handshake records included and a kernel's write direction too (BoringSSL's and OpenSSL's max_send_fragment); a lower record_size_limit from the peer holds over it. Datagrams have none: the MTU bounds their records.
- `Credential.delegated_only`: a server credential that signs only through its delegated credential (RFC 9345's server that never holds the certificate's key). It needs no signer, is offered only to a TLS 1.3 client that takes its delegated credential, and is passed over for the next credential otherwise.
- `permute_extensions` (Connection, Session, the datagram and QUIC clients; off by default): the hello's extensions in a random order per connection (BoringSSL's permute_extensions), kept across a retry. GREASE's ends, a datagram's leading cookie and pre_shared_key stay put. Under ECH the compressed run moves as one unit, listed in the order the outer hello carries it.

### Changed

- `dtls.Cookies.check` takes an allocator, used only while it runs and only with `ech_keys` (to open a first hello's ECH); breaking.

### Fixed

- An ECH client naming certificate_authorities (or offering raw keys, or a client certificate type) now completes the handshake: its inner hello wrote those extensions inside the run it leaves to the outer hello, so the inner hello the server rebuilt was not the client's and the handshake failed at Finished. Every extension of the inner hello's own now goes before or after that run. F157.

## [0.21.0] - 2026-10-21

### Added

- A credential's own signature schemes: `Credential.schemes` and `ClientCredential.schemes` (at most 16) name the schemes its key signs under, in that end's order, as Go's `SupportedSignatureAlgorithms` and BoringSSL's per-credential signing preferences do: for a key held where only some schemes may be used, or an order other than cloak's. The list restricts and reorders cloak's schemes for the key and never adds one; a scheme the key or the version cannot make is passed over, and a credential with no scheme the peer takes is not chosen.
- `Info.peer_scheme`: the signature scheme the peer proved possession under in the handshake (its CertificateVerify, or a TLS 1.2 server's ServerKeyExchange); null when it signed nothing.
- `Datagram.setTiming`: the retransmission timer changed mid-association, as a caller learns its path's round trip (BoringSSL's `DTLSv1_set_initial_timeout_duration`). A running wait becomes the new first wait doubled once per retransmission so far, counted from when it started (one already past is due at once); a waiting ACK moves with it.
- `peer_schemes` (both roles, every carrier, at most 16): the signature schemes an end takes from its peer, in its order, as BoringSSL's verify preferences do; they restrict and reorder cloak's for the version and never add one, in the hello's signature_algorithms, every CertificateRequest and every check of the peer's signature, and a list leaving nothing to name is refused at init.
- Imported provisioned keys (RFC 9258): `psk.External.imported` (with its `context`) makes a TLS 1.3 key an external key imported for TLS 1.3, DTLS 1.3 or QUIC and each suite hash, offered under an ImportedIdentity per hash of the offered suites with the key derived for it and an "imp binder" binder; a server's lookup sees the external identity and context (`psk.Query.imported`), and an imported key is never taken directly nor a direct one imported.
- A client offers several provisioned keys, in its order (at most four, `psk.max_keys`); after a retry request it keeps the offers of the chosen suite's hash alone.
- `Identity.initExternalPem` and `ClientAuth.initExternalPem`: a chain whose key is held elsewhere, from PEM, read as `initPem` reads it.
- `SignRequest.signWith`: signs a request with a `PrivateKey`, as cloak signs with a key it holds, for a driver that signs away from the handshake (a worker thread, a process holding the key); the connection still checks the signature against the credential before sending it.
- GREASE (RFC 8701) in a client's hello: `grease` (Connection, Session, the datagram and QUIC clients; off by default) puts a reserved value first in the suites, groups (with a one-byte share), versions and signature schemes, and two reserved extensions around the rest, drawn per connection and kept across a retry; a server choosing any of them is refused.

### Changed

- Breaking: a client's `external_psk: ?psk.External` is `external_psks: []const psk.External` (Connection, Session, the datagram and QUIC clients), at most one of them a TLS 1.2 key.
- Breaking: `Info.external_psk` is the identity of the provisioned key that authenticated the handshake (an imported key's external identity), null when none did, where it was a bool: a server now learns which provisioned client it is talking to.

### Fixed

- A TLS 1.3 client takes a server's solicited status_request or signed_certificate_timestamp on an intermediate's CertificateEntry and ignores it (RFC 8446 sections 4.4.2 and 4.4.2.1 let each certificate's entry carry its own); it refused them with illegal_parameter. A delegated credential is still the leaf's alone. F156.
- A server's delivered SignedCertificateTimestampList (TLS 1.3 in the leaf's entry, TLS 1.2 in the ServerHello) must frame as RFC 6962 section 3.3 defines it, a non-empty list of non-empty SCTs: an empty list, an empty SCT or a list that does not frame now ends the handshake with decode_error, as a configured list is refused; they reached the verifier. F155.
- A client whose ECH the server rejected completes the handshake with the outer hello before it sends ech_required (RFC 9849 section 6.1.6), answering a CertificateRequest with an empty Certificate (6.1.7) and sending its Finished; it ended at the server's Finished with no flight, so a server asking for a certificate never got the empty Certificate the RFC requires. F154.
- DTLS 1.3: message_seq no longer wraps (RFC 9147 section 5.2). After message 0xffff a message 0 is an old one and is discarded, where it was taken as the next message; this end sends no message past 0xffff and fails with the new `MessageSequenceExhausted`, where its 65,537th went out as message 0. F161.
- DTLS: a handshake fragment under keys that is cut short, lies past its record or its message, or belongs to a message past `limits.handshake.message` ends the association (decode_error; `DecodeError`, `HandshakeLimit`); it was dropped as a forged plaintext fragment is, so a peer's oversized Certificate left the handshake waiting out its timer. Plaintext fragments are still dropped. F160.

## [0.20.0] - 2026-10-21

### Added

- OCSP stapling (status_request, RFC 6066 section 8; RFC 8446 section 4.4.2.1): `Credential.ocsp` is the OCSPResponse a server staples to a client that asks (TLS 1.3 in the leaf's entry, TLS 1.2 as a CertificateStatus). A client verifying with revocation on asks for the status and hands it to the verifier as evidence; a Must-Staple certificate now verifies with its staple, where only a caller holding the response could verify one before.

### Changed

- Breaking: `Connection.VerifyFailure` (and the datagram's and QUIC's) gains `unknown`, answered with certificate_unknown, and `bad_status`, answered with bad_certificate_status_response. A `Trust.custom` verifier's `error.Failed` now goes out as certificate_unknown, not bad_certificate (RFC 8446 section 6.2: bad_certificate is for a corrupt certificate or a signature that does not verify; a verifier refusing by its own policy names neither); a revoked chain as certificate_revoked, revocation evidence missing, stale or unacceptable as bad_certificate_status_response (RFC 6066 section 8).

### Fixed

- The portable verifier reports a path its revocation evidence refuses as that refusal (`Revoked`, `MissingRevocation`, ...), not as `NoTrustedPath`; a revoked server certificate went out as unknown_ca. F153.
- A verified leaf whose Key Usage leaves out digitalSignature no longer proves possession (RFC 8446 section 4.4.2.2): the engine checks it whichever verifier took the chain, at the client, the server and post-handshake authentication, and ends the handshake with bad_certificate (`KeyUsage`). The portable verifier refused such a leaf already; a caller's verifier that did not look at key usage let it through. F152.

## [0.19.2] - 2026-10-21

### Changed

- DTLS 1.3 puts a flight's messages of one epoch in one protected record per datagram, as many as fit, and DTLS fills each datagram it leaves down to a byte of the next message; it sent a record per message, and left a datagram once less than 64 bytes of the next message fit. Plaintext and DTLS 1.2 records keep one message each (tinydtls reads no more from a record). Fewer records and datagrams for every flight; BoGo checks for this packing.
- DTLS 1.3 ACKs post-handshake messages a quarter of the first retransmission wait after the first that waits (250 ms by default), one ACK for what arrives meanwhile, as BoringSSL does; it ACKed each at once. The ACK of a client's final flight still goes at once, and now before the server's tickets; post-handshake flights go out in the order they were made.
- DTLS answers a peer's repeated flight once, at its last message, as BoringSSL does with a repeated Finished; it answered each repeated message of a flight that had no timer of its own (a DTLS 1.2 final flight).
- DTLS 1.3 ACKs name every handshake record whose fragments were all processed or held, repeats and the plaintext ServerHello included, and the list (the newest 64) outlives each ACK, so every ACK names as many records as fit (RFC 9147 section 7.1); after the handshake it was cleared with each ACK, and a repeat of a flight was ACKed at once rather than on the ACK's timer.
- DTLS 1.3: once the version is settled, any message of the peer's next flight acknowledges this end's flight, which goes no more (RFC 9147 section 7.1); at its timer the flight went again or this end ACKed. Before any keys the ACK goes in the clear. An ACK in the clear counts once DTLS 1.3 is settled, for the plaintext records it names; it counted for nothing and made the flight go again.
- A DTLS retransmission leaves out the bytes an ACK covered (RFC 9147 section 7.2); a message partly ACKed went again whole.
- After the peer's key update its old read epoch is kept four minutes after the first record under the new one, for records a reordering path brings late (RFC 9147 section 8 asks they be processed); it was erased at that first record.
- The DTLS replay window is 256 records (was 128), as BoringSSL's.
- A DTLS server meets a hello naming any version above DTLS 1.2 without supported_versions with DTLS 1.2, 0xfdff included (RFC 5246 appendix E.1 by DTLS's numbering); it refused versions below 0xfe00. F145.
- A DTLS client takes a HelloVerifyRequest with an empty cookie, as RFC 6347's opaque cookie<0..2^8-1> allows. F147.

### Fixed

- DTLS 1.3 refuses application data under the handshake keys (RFC 9147 section 6.1) with unexpected_message; it handed it to the application once the handshake completed. F144.
- An authenticated DTLS record whose inner plaintext names no content type ends the association with unexpected_message (RFC 8446 section 5.4); it was dropped. F146.
- A forged plaintext handshake message buffered ahead of its turn no longer ends a DTLS handshake: one whose turn comes once the peer's keys are in, or before the peer's ChangeCipherSpec, is dropped and its place left for the genuine message. One forged datagram from an address-spoofing attacker could end a handshake. F148.
- A DTLS 1.3 handshake that fails before this end's Finished went out sends its alert under the handshake keys, which the peer reads; it went under application keys the peer did not have yet. F149.
- A DTLS 1.3 handshake message after the peer's KeyUpdate under the epoch it retired ends the association with unexpected_message (RFC 8446 section 5.1); it was taken. F150.
- A DTLS 1.3 record with a fragment that was dropped (too far ahead to hold) is not ACKed, as RFC 9147 section 7 requires; a record was ACKed when any of its fragments was new, which could leave the peer believing a dropped fragment arrived. F151.

## [0.19.1] - 2026-10-21

### Added

- `Info.credential`: the credential this end presented in the handshake, by its index in the options' `credentials` (the server's answer, or the client's to a CertificateRequest); null on a resumption, with a provisioned key, or for a client not asked or answering with an empty Certificate.
- `PrivateKey.publicKeyInfo`: the key's public half as the DER SubjectPublicKeyInfo its certificate would carry (RSA, P-256, P-384, Ed25519, ML-DSA), so a raw public key (`Identity.initRawKey`, `ClientAuth.initRawKey`) is made from its private key alone. `certificate.Algorithm.encodePublicKey` writes any parsed key but one restricted to RSASSA-PSS.
- A client may hold credentials of both forms, certificates and raw public keys (RFC 7250): client_certificate_type lists both, in the order they first appear in `credentials`, and the client answers with a credential of the type the server selected. Mixed lists were InvalidOptions.

### Fixed

- Traffic secrets and record keys no longer stay on the stack. HKDF and the TLS 1.2 PRF over a secret, record sealing and opening, DTLS 1.3's record-number mask, ticket sealing and the cookie and ticket-key MACs now run in a scrubbed frame, as key parsing, signing and ECDH already did. Their stack is zeroed when they return, to a depth a test measures (8 KiB, 4 KiB for each record), and the AEAD nonce is made inside. The key schedule, the handshake's outputs, the DTLS and stream record epochs and record protection are now made where they are kept, never copied through the stack. The DTLS 1.3 copies had reached the heap through a certificate verifier's workspace.
- TLS 1.2 ECDSA signs under a hash other than its curve's own, as RFC 8446 section 4.2.3 reads TLS 1.2's pairs: a P-384 key under ecdsa_secp256r1_sha256, a P-256 key under ecdsa_secp384r1_sha384. A server holding only a P-384 credential answered a client listing only ecdsa_secp256r1_sha256 with internal_error (the scheme was chosen and the signer refused it), and a client never answered such a request with its certificate. `PrivateKey.sign` and `signDigest` take ECDSA under SHA-256, SHA-384 or SHA-512 on either curve (RFC 6979's bits2int). F142.
- A resumed handshake answers server_certificate_type with the type the session's server proved (the ticket keeps it), and a session whose type the client's list leaves out is not resumed. It answered nothing, which RFC 7250 reads as X.509: a client offering raw public keys alone, as BoringSSL's, refused the resumption. Tickets sealed before this release open as X.509 sessions. F143.

## [0.19.0] - 2026-10-21

### Added

- A pin with no authorities: `Verify.leaf_key` (Session's `Trust.leaf_keys`, client and server) takes certificates and trusts the leaf's key by its pin alone, the SHA-256 of its SubjectPublicKeyInfo; no path, name, validity, usage or revocation is checked, a mismatch is `PinMismatch` (bad_certificate), and the peer is authenticated by the key. curl's pinned public key with peer verification off (git's `http.pinnedPubkey` under `http.sslVerify=false`). TLS 1.3 and 1.2, every carrier; the cache key and ticket digest keep the mode and its pins. F141.

### Changed

- `Info.raw_key_pin` is `Info.pin` (a raw key's or a pinned leaf key's index), as are `SessionCache.Entry.raw_key_pin` and the ticket's client pin; `Verify.RawKey` is `Verify.Pins`. Breaking.

### Fixed

- A CertificateRequest's certificate_authorities that does not decode is DecodeError, as a ClientHello's; it was InvalidMessage (decode_error on the wire either way).

## [0.18.0] - 2026-10-21

### Added

- certificate_authorities (RFC 8446 section 4.2.4; the TLS 1.2 CertificateRequest's field, RFC 5246 section 7.4.4), both roles, every carrier. A received list is a preference in credential choice, never a refusal: of the credentials the peer can take, the first whose chain has a certificate issued by a named authority (its issuer Name equal to a named one, as Go decides) answers, else the first. A server reads the ClientHello's names in its credential walk; a client reads a CertificateRequest's (the handshake's, a post-handshake one, TLS 1.2's). Names are sent only when the caller lists them: `certificate_authorities` at a client (in a hello offering TLS 1.3; an ECH hello's inner one alone) and at a server (in every CertificateRequest), DER Names, at most `tls.max_authorities_bytes` (8 KiB) on the wire. F139, F140.
- `SignRequest.credential`: the index of the credential that signs, for a signer holding the keys of several.
- `Identity.issuers`: each certificate's issuer Name.

### Changed

- A client holds a list of credentials: `credentials: []const ClientCredential` (each a `ClientAuth` with its delegated credential, at most 32, all certificates or all raw keys) replaces `auth` and `auth_delegated` in every client's options (`Session`, `Connection`, `dtls.Datagram`, `quic.Handshake`). Breaking.

### Fixed

- certificate_authorities in a ClientHello or a TLS 1.3 CertificateRequest is decoded: an empty list, an empty name or bytes after the list are decode_error. It was ignored unread. F138.

## [0.17.9] - 2026-10-20

### Added

- `Alert.decompression_failure` (30), TLS 1.2's (RFC 5246 section 7.2.2), so a peer's alert of it is named in `Diagnostics`; cloak compresses no records and never sends it.

### Changed

- A client's initial key shares follow the caller's group order: one for the first post-quantum or hybrid group listed and one for the first classical group, at most two, in supported_groups' order (RFC 8446 section 4.2.8). They were X25519MLKEM768 and X25519 when listed, else the first group, so a list led by MLKEM1024 shared only X25519 and the hybrid it listed. The default order shares as before. Under `require_hybrid` only the first hybrid is shared, since a server could take no other.

### Fixed

- Declined early data is skipped only between handshake messages: a record of it between the fragments of the hello that answers a retry request is unexpected_message (RFC 8446 section 5.1). It was skipped. F132.
- A warning past the four passed over is `ControlFlood`, answered with unexpected_message, the peer's warning kept in `Diagnostics`: it was reported as the peer's `PeerAlert` and the connection closed with no alert, though the warning ended nothing (RFC 5246 section 7.2). F133.
- An empty protocol name selected by a server's ALPN is decode_error (ProtocolName<1..2^8-1>, RFC 7301 section 3.1); it was illegal_parameter, as a name not offered. F134.
- An empty cookie in a HelloRetryRequest is decode_error (cookie<1..2^16-1>, RFC 8446 section 4.2.2); it was illegal_parameter. F135.
- A TLS 1.3 ServerHello without key_share is missing_extension (RFC 8446 section 6.2): cloak's client offers psk_dhe_ke alone, so every ServerHello it takes needs one. It was illegal_parameter. A retry request asking for nothing stays illegal_parameter (section 4.1.4). F136.
- An empty plaintext change_cipher_spec, alert or handshake record is unexpected_message (RFC 8446 sections 5 and 5.1, RFC 5246 section 6.2.1); it was record_overflow, though nothing overflows. F137.

## [0.17.8] - 2026-10-20

### Fixed

- An exporter takes an empty label, in TLS 1.3 and TLS 1.2: RFC 8446 section 7.5 takes its labels' format from RFC 5705 section 4, which sets no minimum, and BoringSSL, OpenSSL and Go export under one. It was refused as `InvalidLabel`. F124.
- A TLS 1.2 ServerHello carrying supported_groups is taken, the extension ignored: no TLS 1.2 text forbids it and some servers send it. It was refused with illegal_parameter. In a TLS 1.3 ServerHello it stays illegal_parameter (RFC 8446 section 4.2). F125.
- KeyUpdate requests received while this end is silent get one KeyUpdate, sent before its next application data (RFC 8446 section 4.6.3); each request was answered at once with a KeyUpdate of its own. Under a kernel holding the write keys the answer still goes at once, since the kernel sends that data unseen. F126.
- quic_transport_parameters off QUIC is unsupported_extension (RFC 9001 section 8.2): a server on a stream or datagram ignored it in a ClientHello, and a stream client answered it in a ServerHello with illegal_parameter. F127.
- A hello offering TLS 1.2 alone and resuming nothing has an empty session id (RFC 5246 section 7.4.1.2); it carried the random one of middlebox compatibility, which is TLS 1.3's (RFC 8446 appendix D.4). F128.
- An alert whose level is not warning is an error alert: the connection closes and nothing answers it (RFC 8446 section 6.2, every alert whatever its level). A level outside warning and fatal was answered with unexpected_message. F129.
- A received ClientHello must end its record (RFC 8446 section 5.1): the bytes of a next message beside it, which the client sent before the server answered, are unexpected_message. A partial Finished or ClientKeyExchange after a ClientHello in one record was taken. F130.
- A client's initial key shares follow the order of its supported_groups (RFC 8446 section 4.2.8): with X25519 listed before X25519MLKEM768, the hybrid share still went first. F131.

## [0.17.7] - 2026-10-20

### Fixed

- A client in middlebox compatibility mode sends its change_cipher_spec as soon as it has the ServerHello, before any record under its handshake keys (RFC 8446 appendix D.4): an alert refusing the server's flight went out encrypted with no change_cipher_spec before it, which a middlebox, and BoringSSL's runner, reads as a protocol error. F116.
- A server resuming a session no longer acknowledges server_name, in TLS 1.3's EncryptedExtensions or TLS 1.2's ServerHello (RFC 6066 section 3). F117.
- A hello that offers TLS 1.2 alone lists only the classical groups in supported_groups: hybrid and ML-KEM groups are TLS 1.3's. F118.
- A server that declines early data skips a record of it whatever its length; one shorter than a tag was refused with bad_record_mac (RFC 8446 section 4.2.10 has every record that fails deprotection discarded). F119.
- A client answers an extension it never sent with unsupported_extension (RFC 8446 section 4.2, RFC 5246 section 7.4.1.4): an unknown type or QUIC transport parameters in EncryptedExtensions, a server_name acknowledgement without a name sent, or ALPN without any offered were illegal_parameter. An extension it knows in the wrong message stays illegal_parameter. F120.
- Fields out of their range end with decode_error (RFC 8446 section 6.2): a ServerHello's session id echo past 32 bytes, an empty NewSessionTicket ticket and a server_name acknowledgement with data were illegal_parameter. F121.
- A second HelloRetryRequest is unexpected_message whatever it asks (RFC 8446 section 4.1.4); one asking again for the group already shared was illegal_parameter. F122.
- A protected record before the receiver has any read key is unexpected_message whatever its length; a short one was bad_record_mac. F123.

## [0.17.6] - 2026-10-18

### Fixed

- A server compares a retry's second ClientHello with the first by what it offers, not the order of its extensions: the fingerprint takes them in ascending type order. Since 0.17.3 a reordered second hello was refused with illegal_parameter, which refused wolfSSL 5.9.4's DTLS 1.3 client after every retry request (its second hello moves supported_versions). RFC 8446 section 4.1.2's MUST binds the client; BoringSSL, OpenSSL and rustls compare content too. F104, F115.

## [0.17.5] - 2026-10-18

### Added

- record_size_limit (RFC 8449), both roles, TLS 1.3 and 1.2, streams and datagrams: a client offers it (the `record_size_limit` option of every client's options, or the maximum of its versions), a server answers a client that sent it (its option of the same name, or the version's maximum), and each end seals its records within the limit the peer named (plaintext ones too, once the limit is known) and refuses a protected one past its own (record_overflow; a datagram drops it). `Datagram.writeLimit` is the most one `write` takes. Under the Linux kernel record layer the write direction carries the peer's limit as TLS_TX_MAX_PAYLOAD_LEN (Linux 6.18; an older kernel refuses the move), and a read direction under a lower limit of its own stays in software. Not in QUIC.

### Changed

- A (D)TLS 1.2 server takes a ClientHello without the secure renegotiation indication (RFC 5746 section 4.4) and answers renegotiation_info only to a client that sent it or the SCSV; it refused such a hello with handshake_failure. Every renegotiation is still refused, and a non-empty renegotiated_connection in an initial hello still ends the handshake. A client still requires the server's indication. F114.

## [0.17.4] - 2026-10-18

### Fixed

- A server holding several credentials answers each client with the first, in its order, that answers the client's name and that the client can take (RFC 8446 section 4.4.2.2, RFC 5246 section 7.4.2): in TLS 1.3 a usable delegated credential or a key that signs under a scheme the client lists; in TLS 1.2 a certificate suite both offer, an ECDSA key's curve among the client's groups and a ServerKeyExchange scheme it lists. It took the first credential answering the name, and refused a client that could not take that one though another fit (one listing only ecdsa_secp384r1_sha384 against a P-256 and a P-384 credential, a TLS 1.2 client of ECDSA suites against an RSA credential listed first, a client requiring ML-DSA against a classical credential listed first). A credential of another name is never taken. F108.
- A ClientHello is decoded whole before it is judged: an empty compression-method list, or lengths that do not fit the message, end with decode_error (RFC 8446 section 6, RFC 5246 section 7.2.2); a hello whose misread compression methods lacked the null method was answered with illegal_parameter. F109.
- A handshake message or handshake past the receiver's bounds (`Limits`) ends with decode_error, the peer's length being out of the range taken; it was internal_error, which RFC 8446 section 6.2 keeps for failures unrelated to the peer. A flight of this end's own past its bound stays an internal error. F110.
- A stream ClientHello without supported_versions whose legacy_version is above TLS 1.2 negotiates TLS 1.2 whatever the number, 0xfefe and 0xffff included (RFC 5246 appendix E.1, RFC 8446 section 4.2.1); versions from 0xfe00 up were refused with protocol_version. F111.
- An empty server_name list, or an empty host name in it, ends with decode_error (RFC 6066 section 3's ranges); it was illegal_parameter, which stays for a name that decodes but is no host name. F112.
- A ClientHello carrying TLS_FALLBACK_SCSV whose version is below the server's highest ends with inappropriate_fallback whatever version it names (RFC 7507 section 3), a server of TLS 1.2 alone included; one naming TLS 1.1 was refused with protocol_version. F113.

## [0.17.3] - 2026-10-17

### Fixed

- A TLS 1.3 record whose inner plaintext (content, type and padding) would pass 2^14 + 1 bytes ends the connection with record_overflow (RFC 8446 sections 5.2, 5.4 and 6.2), decided by its length before any decryption; it was answered with bad_record_mac. F102.
- A server takes a plaintext alert as the client's own until a record opens under the client's handshake keys: a client that refuses the ServerHello has no keys to write under (RFC 8446 section 6). It was refused with unexpected_message and the client's reason lost. F103.
- The retry fingerprint keeps the extensions' order: a second ClientHello that reorders them is refused with illegal_parameter (RFC 8446 section 4.1.2); it was taken. F104.
- One change_cipher_spec after the first ClientHello is dropped whether or not either side asked for middlebox compatibility (RFC 8446 section 5), and a TLS 1.3 plaintext record's legacy version is ignored after the keys as before them; one sent by a client without a session id, or at its hello's record version, was refused with unexpected_message. F105.
- A ClientHello with pre_shared_key needs signature_algorithms only when the server authenticates by certificate (RFC 8446 sections 9.2 and 4.2.3); a PSK-DHE hello without it was refused with missing_extension. F106.
- A hello may offer any number of key shares, each group once (checked in bounded memory, like extensions), and the check that each share's group is listed is linear in both lists; past 32 shares a hello was refused with illegal_parameter. F107.

## [0.17.2] - 2026-10-17

### Fixed

- A plaintext record (a ClientHello, a refusal) is taken with any legacy record version {03,XX}, as RFC 8446 section 5.1 and RFC 5246 appendix E.1 ask; 03,00 (tlsfuzzer's hellos, SSL 3.0-era clients) and 03,04 were refused with unexpected_message. F96.
- A TLS 1.3 record that opens but whose inner plaintext names no content type, an unknown one, or is an empty alert or handshake fragment ends the connection with unexpected_message (RFC 8446 sections 5, 5.1 and 5.4), not bad_record_mac: its tag held. F97.
- A server refuses a ClientHello whose legacy_version is SSL 3.0 (0x0300) or older with protocol_version, even when it offers TLS 1.3 (RFC 8446 appendix D.5). F98.
- A server refuses a TLS 1.3 ClientHello that has supported_groups but no key_share extension with missing_extension (RFC 8446 section 9.2); it answered with a retry request. An empty share list still gets one. F99.
- Application data between the fragments of a post-handshake message (a KeyUpdate, a NewSessionTicket split over records) ends the connection with unexpected_message (RFC 8446 section 5.1); it was read. F100.
- A hello may carry any number of extensions: past 64 they were refused with illegal_parameter. Duplicates are still refused among all of them (the first 64 against a table, a longer block whole in sixteen passes over a 512-byte bit set), and the retry fingerprint orders any number by ID a high byte at a time. F101.

## [0.17.1] - 2026-10-17

### Added

- TLS 1.3 post-handshake client authentication (RFC 8446 section 4.6.2), over streams. A client offers it with `post_handshake_auth` and answers a server's CertificateRequest with its `auth` (signed with fresh noise, or by its signer for a key held elsewhere), or with an empty Certificate when the request does not take it; a server with `post_handshake_auth` asks a client that offered it with `Connection.requestCertificate` (or `Session.requestCertificate`), which returns the request's number; `Session.awaitCertificate` reads until that request's answer is checked. The answer is checked in its own transcript (the handshake's through the client's Finished, then the request's context, never repeated), its chain by `client_verify` at a fresh time, its signature by the leaf's key and its Finished by the record layer under the current read keys, with nothing between its messages; only then does `postAuthentication` reach the request's number, saying whether the client proved a certificate. One request is outstanding at a time. QUIC and DTLS refuse the options (RFC 9001 section 4.4). A client keeps 336 bytes for it, and only when it offered it.
- `Session.Diagnostics.verification`: why the verifier refused the peer's chain (`MissingTransparency`, `Revoked`, `NoTrustedPath`...), beside the alert's class.

### Changed

- A ClientHello whose post_handshake_auth extension is not empty is refused with decode_error.

## [0.17.0] - 2026-10-17

### Added

- Certificate Transparency (RFC 6962 v1 SCTs) as a verification policy: `types.Policy.transparency` names a `TransparencyPolicy`, borrowed: the caller's logs (key, operator, when retired), the counts and when the log list stops being current. A certificate is compliant by SCTs embedded in it (checked over its precertificate) from enough distinct logs, one of them not retired, or by SCTs delivered beside it from enough logs none retired, from enough distinct operators; the defaults are Chrome's and Apple's counts. Typed failures (`MissingTransparency`, `InvalidTransparency`, `StaleTransparency`, `InvalidTransparencyPolicy`); the receipt reports `transparency` and holds no longer than the list. `types.Evidence.scts` carries delivered lists.
- TLS: a client whose verification names a transparency policy asks for SCTs in both versions and checks the server's (TLS 1.3 in the leaf's entry, TLS 1.2 in the ServerHello); a server's `Credential.scts` is sent to a client that asks.

### Changed

- Breaking: `types.Policy` gains `transparency`, `types.Evidence` gains `scts`, `types.Verification` gains `transparency`, and `Credential` gains `scts` (struct literals that name every field must add them); the verification request digest is v3, so receipts and client cache keys of 0.16.0 do not carry over and a full handshake follows.

## [0.16.0] - 2026-10-17

### Added

- Delegated credentials (RFC 9345), TLS 1.3 on every carrier, both roles. A server's goes in its `Credential` (`delegated`), a client's beside its certificate (`auth_delegated`); either end takes the peer's with `accept_delegated`, which needs full verification. A taken credential is checked once the chain is verified: the certificate carries DelegationUsage and digitalSignature, the credential has not expired, runs at most seven days and ends before the certificate, the certificate's key signed it under a scheme this end listed, and its key then signs CertificateVerify under the scheme it names. A sender offers it only while a peer would take it and falls back to the certificate's key. Tickets of a session a credential authenticated end with the credential. `delegated_credentials.issue` makes one with a certificate's key, `Credential.init` takes one made elsewhere and checks it against its certificate. `Info.delegated_credential` says the peer proved possession with one.

### Changed

- Breaking: `Credential` gains `delegated` and `Info` gains `delegated_credential` (struct literals that name every field must add them); the ticket policy digest covers `accept_delegated`, so tickets issued by 0.15.0 do not resume and a full handshake follows.

## [0.15.0] - 2026-10-17

### Added

- TLS 1.2 and DTLS 1.2 PSK (RFC 4279) with TLS_PSK_WITH_AES_128_CCM_8 (0xC0A8) and TLS_PSK_WITH_AES_128_CCM (0xC0A4, RFC 6655), both roles: the PSK mode of the CoAP and LwM2M profiles (RFC 7925). Spoken only when the suites are listed with a TLS 1.2 key; plain PSK has no forward secrecy. Keys are 16 to 64 bytes. An identity the server does not know fails at the client's Finished as a wrong key does, so a prober cannot tell known identities from unknown ones. No tickets on such sessions.
- `psk.External.version`: a key is for one version, and `psk.Query.version` tells a lookup which; an answer of the other version is passed over. `dtls.Datagram` takes provisioned keys too (both versions).
- `PrivateKey.fromComponents`: a private key from its numbers, as a JWK carries them: an EC scalar (P-256, P-384) with its optional public point, an Ed25519 seed with its optional public key, or a two-prime RSA key's n, e, d, p, q, dp, dq and qi. The DER parsers go through the same constructors, so a built key gets every check a parsed one does: the scalar in range, the public half derived and compared, RSA's numbers agreeing and minimal.
- A server may hold no credential when it has a PSK lookup: it authenticates by keys alone. A client offering none it knows ends with handshake_failure (`PskRequired`).

### Security

- RSA keys with the ROCA fingerprint (CVE-2017-15361, factorable from the public key) are refused wherever cloak takes one: certificates, raw keys, a key built for `signature.verify` (which now checks every RSA key as the parsers do: size, exponent and fingerprint), and private keys, parsed or from their numbers. The fingerprint test is the published detector's, checked against its test keys.

### Changed

- Breaking: `tls.Suite` gains `.psk_aes_128_ccm` and `.psk_aes_128_ccm_8`, `Suite12.authentication()` returns `Suite12.Authentication` with `.psk`, and `Info.group` is optional (null for TLS 1.2 PSK, which has no key exchange).

### Fixed

- A TLS 1.3 server chose its credential before deciding a provisioned key, so a client offering a key it knows but taking only raw keys failed against an X.509-only server (unsupported_certificate), and a server could not be PSK-only. The credential is now chosen only for a handshake no PSK authenticates.

## [0.14.1] - 2026-10-17

### Added

- TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 (0xC0AE, RFC 7251) over TLS 1.2 and DTLS 1.2, spoken only when listed: the mandatory suite of the CoAP and LwM2M profiles (RFC 7925). A DTLS key under it ends its association after 2^7 records fail to open (`ForgeryLimit`), the 2^-57 forgery margin of every other cipher (RFC 9147 appendix B.3). Kernel TLS has no CCM_8: it stays in software.
- Raw public keys (RFC 7250) over TLS 1.2 and DTLS 1.2, both roles, with session tickets: the ServerHello answers the certificate types and a raw-key Certificate is the SubjectPublicKeyInfo alone. With CCM_8 this is CoAP's raw-key profile (RFC 7252 section 9, RFC 7925 section 4.3). A client pinning keys no longer limits itself to TLS 1.3.

## [0.14.0] - 2026-10-17

### Added

- ECDSA signatures as r || s at the curve's width (IEEE P1363), as JOSE, COSE and WebAuthn write them: `certificates.signature.verify` with `.{ .ecdsa_p1363 = hash }` takes exactly two scalars' width and nothing else (so a signature has one encoding), and `PrivateKey.sign` and `signDigest` write it for P-256 and P-384 keys. Wycheproof's four P1363 files for P-256 and P-384 pass (1192 vectors). A certificate never carries it: no algorithm identifier names it.

### Changed

- Breaking: `certificates.certificate.Algorithm.Signature` gains `.ecdsa_p1363`: code that switches on it exhaustively names the new arm.

## [0.13.0] - 2026-10-17

### Added

- Raw public keys (RFC 7250), TLS 1.3, both roles: `Verify.raw_key` (and Session's `Trust.raw_keys`) trusts a peer's key by its pin, the SHA-256 of its SubjectPublicKeyInfo, and nothing else: no certificate, name or trust store, and a peer presenting certificates is refused with unsupported_certificate. `Identity.initRawKey` and `ClientAuth.initRawKey` (and their `External` forms) make a credential of a key alone; a server holding both forms presents what each client asks for. `Info.raw_key_pin` names the pin the peer proved, also on a resumed connection; tickets and the session cache key hold the raw-key policy, so a session never resumes under the other trust.
- `Identity.form`, `Identity.entries` (what a Certificate message carries), `Identity.publicKey`, `Identity.rawKey`, `ClientAuth.entries`, `PrivateKey.matchesKey`.

### Changed

- Breaking: `Verify` gains `.raw_key`, Session's `Trust` gains `.raw_keys`, `Server.credentialFor` takes the forms the client accepts, and `SessionCache.Entry` and `Fields` gain `raw_key_pin`. A ticket issued before this release does not open (its authentication field grew), so its client does a full handshake.
- An established client connection keeps only what outlives the handshake: its options live in the handshake scratch and are released with it, so an idle client is 1,504 bytes (688 of struct, 816 of heap; 2,040 before).

## [0.12.0] - 2026-10-17

### Added

- ML-DSA-44, -65 and -87 (FIPS 204) in certificates and TLS 1.3 CertificateVerify (RFC 9881, draft-ietf-tls-mldsa: schemes `mldsa44`, `mldsa65`, `mldsa87`), both roles, server and client certificates, in cloak's own implementation: the matrix is expanded where it is used, never held, so ML-DSA-87 signs in 18 KiB of stack and verifies in 12 KiB (std's key generation and signing take 770 KiB, its verification 290 KiB). Private keys in every RFC 9881 form (seed, expanded, both), each checked; hedged signing. Matches std byte for byte and passes Wycheproof's ML-DSA vectors. Interop with OpenSSL 4.0.3 and wolfSSL 5.9.4 both roles.
- `require_pq_auth` (client and server options of every carrier): the peer authenticates with ML-DSA, its CertificateVerify and every signature on its verified path up to the anchor; a hybrid key exchange never meets it, a provisioned PSK does. TLS 1.3 only; fails with `PqAuthenticationRequired` (insufficient_security).

### Changed

- Breaking: `certificates.certificate.Algorithm.Signature` and `.PublicKey` gain `.mldsa`; `PrivateKey.max_signature` is ML-DSA-87's 4627 bytes.
- A client offering both versions lists ML-DSA's schemes after TLS 1.2's; a TLS 1.2 handshake never selects them, and a server whose credential is ML-DSA has no TLS 1.2 suite.

### Fixed

- An Ed25519 certificate whose keyUsage asserts keyEncipherment, dataEncipherment, keyAgreement, encipherOnly or decipherOnly is refused (RFC 8410 section 5), as an ML-DSA one is (RFC 9881).
- A DTLS client's hello answering a retry request leads with its cookie, so that when the path's MTU cuts it, a stateless server finds the cookie in the first fragment: a hello made longer (here by the ML-DSA schemes) had moved the cookie past it at a 256-byte MTU, and the handshake timed out.

## [0.11.3] - 2026-10-17

### Fixed

- cloak builds for every architecture again: 0.11.2's aegis 0.1.10 gave its AArch64 data-independent-timing instructions to the assembler of an unoptimized build on x86_64 (and every architecture without the mode), which refused them, so a Debug build reaching a secret computation failed outside AArch64. On aegis 0.1.11, which keeps them to AArch64 at compile time.

## [0.11.2] - 2026-10-17

### Fixed

- X25519's time depended on its secret on an Apple M3: the key shares (`x25519`, X25519MLKEM768) and HPKE (an ECH server's long-lived key, a client's encapsulation) ran without the processor's data-independent timing mode, and the timing campaign on the ReleaseFast build told a fixed secret from random ones (|t| 20 to 30; with the mode, under 3). On AArch64 Linux (an M3 under virtualization) the 32-byte comparison behind every Finished, binder, tag and cookie check was told apart by where its inputs differed (|t| 18 to 23; with the mode, about 1). Every cloak call that computes with a secret (a connection's, a QUIC handshake's or a DTLS association's calls, the cookie check and key rotation, ticket-key rotation) now runs under aegis `Timing` (Arm FEAT_DIT), and the key-exchange and HPKE kernels run as `aegis.secret.scrubbed` computations, which also erase the stack they used: their temporaries were left on it. The P-curve agreements and the signatures already were. Nothing changes where the processor has no such mode.

### Changed

- aegis 0.1.10: data-independent timing is set on AArch64 Linux builds for a baseline CPU too, where the processor has it.
- The 32-bit Montgomery arithmetic for RSA factor validation is gone: nothing has called it since 0.6.0 dropped the primality checks, and its selects had no value barrier.
- The session cache's byte bound is an aegis budget: each kept ticket holds a reservation of its bytes and returns it as it leaves its slot (taken, expired, displaced or cleared), so the count is never adjusted by hand.

## [0.11.1] - 2026-10-17

### Added

- Kernel record layers (kTLS): after the handshake either direction of a `tls.Connection` moves to the kernel through `offload(direction, installer)`, which hands over that direction's keys and record number only at a clean boundary (every byte read given to `receive`, every record and message in it complete, every plaintext byte consumed, every byte of output acknowledged) and erases its copy once the kernel holds them; a kernel that refuses them leaves the direction in software as it was. The kernel then seals or opens application data, and the connection keeps the rest: records the kernel opens that are not application data come in through `receiveControl` (alerts, NewSessionTicket, KeyUpdate, a TLS 1.2 HelloRequest), records it sends go out through `control` and `acknowledgeControl` for the kernel to seal with their type, and `offloadRecords` keeps each epoch within its record limit from the kernel's counts (a TLS 1.3 key update a quarter before it; TLS 1.2 ends there). A TLS 1.3 key update in a kernel direction turns the epoch at once and gives the kernel the next keys through `offload` again (`offloadPending`); a kernel that refuses them ends the connection rather than go back to keys the peer has dropped. Under a kernel a KeyUpdate must be its record's only message, since Linux stops its receive path only after a record that starts with one. `send`, `output`, `acknowledge` and `receive` stop a caller that uses them on a direction the kernel holds.
- `tls.offload.linux`: `Socket.install` (the "tls" upper-layer protocol, then SOL_TLS TLS_TX or TLS_RX with the cipher's uAPI struct), `Socket.records` (the kernel's record count), `CryptoInfo` (the uAPI bytes, for a caller that installs by its own path) and `probe`, which installs throwaway keys on loopback connections and reports the versions, ciphers and directions the running kernel takes and whether it takes TLS 1.3 key updates (Linux 6.14 and later). Every cipher a kernel has: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 and AES-128-CCM, TLS 1.2 and 1.3; AES-256-CCM has no kernel cipher and stays in software. Tested on Linux 6.8 (no key updates: the connection ends at one) and 7.0 (key updates both ways), sendfile included.

## [0.11.0] - 2026-10-17

### Added

- `types.Token.eql`: a request token's generation and number, compared once where a receipt, a native path or an answer is matched to its request.

### Changed

- Breaking: `tls.Group`, `tls.Suite`, `tls.SignatureScheme` and the SRTP profiles (`tls.dtls.Datagram.Srtp`) are open enums, as `tls.Alert`, the HPKE identifiers and the certificate-compression algorithms already were: any IANA number is a value, so a group, suite, scheme or profile cloak names later is no break for a caller's `switch` (one over these now needs a `_` or `else` prong), and a number read off the wire is representable. `supported()` says whether cloak speaks one. `Group.clientShareLength`/`serverShareLength`, `Suite.version` and `Srtp.keyLength`/`saltLength` return null for one it does not. `tls.Version` stays closed: TLS versions are no registry, and their order is the min/max policy.
- Breaking: `services.Budget` is made with `Budget.init(.{ .max_jobs, .max_bytes })` and keeps its counts as two aegis budgets; `reserve` returns the `Charge` a job holds and `Charge.release` returns it under the budget's guard, so a release returns exactly what its admission took (a second release of one charge stops a Debug build).
- Options naming a group, suite or SRTP profile cloak does not speak are refused (`InvalidOptions`); before, such a value could not be written. A peer's selection of one, a ticket or a DTLS cookie naming one, is refused as before, now by an explicit check at each place a number becomes one of these types.

## [0.10.5] - 2026-10-15

### Fixed

- A caller that consumes more plaintext than is readable (`Connection.consume`) or acknowledges more ciphertext than is pending (`Connection.acknowledge`, and `quic.Handshake.ack` past an event's data) is stopped in every build mode. The checks were `std.debug.assert`, which ReleaseFast takes as a fact to optimize on: such a call ran on there, with the buffer's cursors past their ends. `zig build check-failstop` runs each misuse in ReleaseFast and requires the stop.

### Changed

- Every runtime invariant (record and transcript lengths, CCM and HPKE buffer shapes, DTLS replay windows and record versions, RSA reduction bounds) is an aegis fail-stop in every build mode instead of an assertion ReleaseFast assumes.

## [0.10.4] - 2026-10-15

### Changed

- The handshake's state table is two aegis typestate machines, one per role, both versions: aegis validates each topology when it is analyzed (one edge per state and event, every state reachable from the start, no state without a way out) and a step is one table load. The states now carry what the old table kept in flags and rewrote after a step (a resumption, a certificate the server asked for, a TLS 1.2 certificate whose CertificateVerify must follow), so every transition is the table's. The phases callers see are unchanged.

## [0.10.3] - 2026-10-15

### Added

- DTLS connection IDs, both versions (RFC 9146; RFC 9147 section 9): `connection_id` on either end's options is the ID it receives with, offered or answered; once agreed every protected record carries the peer's (DTLS 1.2's tls12_cid records, DTLS 1.3's C bit), and one without this end's own, or with one when none was agreed, is dropped. `Datagram.connectionIds`, `Datagram.connectionIdOf` (the ID on a datagram, for the caller's lookup before `receive`) and `receivedNewest` (the datagram authenticated a record newer than any before it, RFC 9146 section 6's condition for following a peer to a new address). DTLS 1.3: `newConnectionIds` (spare or immediate), `requestConnectionIds`, `connectionIdsRequested`, `spareConnectionIds`, `useSpareConnectionId`; the peer's NewConnectionId and RequestConnectionId are taken only when the agreement allows them, and a request while its last is unanswered ends the association with too_many_cids_requested (`tls.Alert` names it).
- use_srtp (RFC 5764) for WebRTC: `srtp` profiles on either end's options (AES128_CM_HMAC_SHA1_80 and _32, AEAD_AES_128_GCM and AEAD_AES_256_GCM; no NULL-cipher profile, no MKI), the chosen one in `Info.srtp`, and `Datagram.srtpKeys` for this end's and the peer's master keys and salts from the "EXTRACTOR-dtls_srtp" exporter.
- `exportKeyingMaterial` (`Connection`, `Session`, `quic.Handshake`, `dtls.Datagram`) takes an optional context: null is RFC 5705's form without one, which TLS 1.2 tells from an empty context (DTLS-SRTP and EAP-TLS use it); in TLS 1.3 the two are the same. Callers passing a context are unchanged.
- A DTLS server of DTLS 1.2 alone answers the first fragment of a client's first hello with a HelloVerifyRequest (`dtls.Cookies`): OpenSSL on macOS falls back to the 256-byte minimum MTU and fragments a hello with use_srtp. A server that also speaks DTLS 1.3 still drops such a fragment, since the hello's versions may lie beyond it.
- Live interop of all this against wolfSSL 5.9.4 (DTLS 1.3 and 1.2), OpenSSL 4.0.3 and pion/dtls 3.1.12 (DTLS 1.2), both roles: connection IDs, SRTP keying material equal to each peer's, resumption from either side's tickets, key updates from cloak's side.
- After a DTLS 1.3 handshake each NewSessionTicket, KeyUpdate, NewConnectionId and RequestConnectionId is a flight of its own with its own timer (RFC 9147 section 5.8.4). A client that receives records under keys it does not hold yet answers with an ACK of what it has, or of nothing, and a server sends its handshake flight again at such an ACK or a partial one, at most once a timer period.

### Fixed

- The TLS 1.2 exporter always put a context in its seed, so keying material meant to have none (RFC 5705 section 4) could not be had; null now leaves it out.
- DTLS 1.3: a peer's KeyUpdate request while this end's NewSessionTicket waited for its ACK started a new flight, and the ticket was never sent again; a ticket lost then was lost for good.
- DTLS 1.3: a client took the server's application data for the ACK of its final flight and stopped sending that flight again, so a server that sends before the client's Finished arrives (RFC 9147 section 5.8.1 allows it) never completed when that flight was lost. Only the ACK ends the wait now.
- DTLS 1.3: a client ACKed the server's last handshake flight, which its own final flight answers (RFC 9147 section 7.1); an ACK too long for the datagram was never sent, and now lists the newest records that fit, in increasing order.

### Changed

- A server connection is 32 bytes larger at creation (two options), 1,144 bytes; an idle client connection 2,024 bytes with its struct, of the design's 2 KiB.

## [0.10.2] - 2026-10-15

### Changed

- Every comparison of a secret or a MAC (Finished, PSK binders, the AES-CCM tag, ECH confirmations, DTLS cookies, certificate pins, verification request digests, the curve-scalar range check) runs aegis's `Choice` kernels instead of std's `timing_safe`, releasing only the completed verdict. aegis 0.1.9, whose kernels now compile for every target cloak builds for.

## [0.10.1] - 2026-10-15

### Fixed

- A client that offers certificate compression and ECH together completes the handshake: its compress_certificate extension sat inside the run of extensions the encoded inner hello leaves to the outer one, so the server rebuilt an inner hello in another order than the client's, the two transcripts split, and the handshake failed with bad_record_mac. It now comes before that run.

## [0.10.0] - 2026-10-15

### Breaking

- `tls.Group` gains `mlkem768` (MLKEM768, 513) and `mlkem1024` (MLKEM1024, 514), pure ML-KEM key exchange (draft-ietf-tls-mlkem): an exhaustive switch over the groups needs the two arms.

### Added

- MLKEM768 and MLKEM1024, both roles, TLS 1.3, QUIC and DTLS 1.3: the client's share is the encapsulation key, the server's the ciphertext, the secret ML-KEM's alone; the server checks the encapsulation key (FIPS 203) and a damaged ciphertext is implicitly rejected. For a policy that wants no elliptic curve in its key exchange (CNSA 2.0): never in the default offer, used only when listed in `groups`. They are not hybrids: `require_hybrid` is not met by them, and a list of only pure groups with `require_hybrid` is refused. Failure catalogue row F91 covers them. Live interop against OpenSSL 4.0.3 (both groups) and Go 1.27.1 (MLKEM1024), both roles.
- `Group.default`, the one default offer every carrier's options take, and `Group.classical`, the groups TLS 1.2 has.

### Changed

- TLS 1.2 is offered or accepted only when a classical group (X25519, P-256, P-384) is listed: a list of only post-quantum groups no longer advertises a version it cannot agree on.
- A DTLS client's first hello carries at most one classical share (X25519 when listed), and none for a hybrid-only or post-quantum-only list: their shares do not fit one datagram beside the hello, so a stateless cookie server dropped it and the handshake timed out (X25519MLKEM768 alone, or `require_hybrid`, included). The server asks for its group with the retry request that brings its cookie.

## [0.9.2] - 2026-10-14

### Added

- DTLS 1.3 (RFC 9147) and DTLS 1.2 (RFC 6347), both roles: `tls.dtls.Datagram`, a sans-I/O association that takes whole datagrams and the caller's monotonic time, the same handshake as TLS (suites, groups, certificates, client certificates, ALPN, exporters, TLS 1.3 tickets) over its own records: epochs, record-number encryption, replay windows, message sequencing, fragmentation to the MTU (`setMtu`) and reassembly, the flight and its retransmission timer, DTLS 1.3 ACKs and key updates. Invalid datagrams are dropped, never fatal; failed openings count against each AEAD's forgery limit. `tls.dtls.Cookies` checks a server's client statelessly first (a HelloRetryRequest with a cookie, or a HelloVerifyRequest), and the admitted association resumes from it; without one the server sends at most three times what it received until the client's keys prove its address. Live interop against OpenSSL 4.0.3 (DTLS 1.2) and wolfSSL 5.9.4 (DTLS 1.3 and 1.2), both roles. Connection IDs are not built yet.
- The failure catalogue's DTLS rows (F77-F82) and fuzz properties of the datagram carrier.

### Changed

- A session ticket's format byte names its carrier too: a DTLS ticket never resumes over TLS or the reverse. TLS tickets keep their format.

## [0.9.1] - 2026-10-14

### Added

- Provisioned (external) PSKs, PSK-DHE only, TLS 1.3 and QUIC: a client offers `external_psk` (an opaque identity, its key and the key's hash) instead of a ticket; a server finds keys through `external_psk`, a lookup that sees the identity, the server name, the chosen protocol and the transport, so the caller binds each key to what it was provisioned for. A handshake on a key authenticates both ends by it, with no certificate either way and no X.509 identity implied (`Info.external_psk`); its binder is RFC 8446's "ext binder", so a key never passes for a ticket; identities are compared as exact bytes; such a session issues and keeps no tickets. Failure catalogue rows F85 and F86.

### Changed

- An idle client connection holds 48 bytes more heap (the key option, 1,992 bytes with its struct, near the design's 2 KiB) and a server connection 16 more.

## [0.9.0] - 2026-10-14

### Breaking

- `tls.Group` gains `secp256r1_mlkem768` (SecP256r1MLKEM768, 4587) and `secp384r1_mlkem1024` (SecP384r1MLKEM1024, 4589), the NIST-curve ML-KEM hybrids of draft-ietf-tls-ecdhe-mlkem: an exhaustive switch over the groups needs the two arms.

### Added

- The two hybrids, both roles, TLS 1.3 (and QUIC): the ECDH value first, then ML-KEM's, in the key share and the secret (X25519MLKEM768 keeps its ML-KEM-first order). Not in the default offer; list them in `groups`. `require_hybrid` accepts any of the three hybrids. A TLS 1.2-only offer without a classical group is refused. Failure catalogue row F91 (the group layouts).

### Changed

- The largest key share is now 1,665 bytes, so a client handshake's peak grows by about 1.4 KB (two shares and the hello's room for them), to about 49 KiB; SecP384r1MLKEM1024 keeps its ML-KEM seed and expands it again to decapsulate, rather than hold a larger expanded key in every share.

## [0.8.2] - 2026-10-14

### Added

- Certificate compression (RFC 8879) through codecs the caller supplies: `certificate_compression` on clients (decoders, offered in TLS 1.3) and servers (encoders, used when the client lists the algorithm and the result is smaller), in `tls.Connection`, `tls.Session` and `tls.quic.Handshake`; `tls.certificate_compression.Codec`. cloak holds no codec. A compressed certificate's declared length is bounded by the handshake message limit before it is decoded, and must be what the codec produces. Failure catalogue row F87.

### Changed

- An idle connection holds 16 bytes more heap (the codec option), and a server connection never spoken to 16 more.

## [0.8.1] - 2026-10-14

### Added

- Encrypted Client Hello (RFC 9849), both roles, in `tls.Connection`, `tls.Session` and `tls.quic.Handshake`, on cloak's own HPKE (RFC 9180 base mode: X25519, HKDF-SHA256, AES-GCM and ChaCha20-Poly1305). A client's `ech` option takes the server's ECHConfigList, which makes ECH required (TLS 1.3 only; `error.EchRejected` with an ech_required alert when the server does not accept it), or `.grease`. After a rejection that authenticated the config's public name, the server's retry configs are `echRetryConfigs()` (a `tls.Session` hands them over through `ech_retry`). A server's `ech_keys` are its configs with their X25519 secrets; `tls.ech` builds configs, lists and key pairs. `Info.ech_accepted` says whether a handshake used the inner hello. Failure catalogue rows F75 and F76.

### Changed

- An idle connection holds 8 bytes more in its struct (`Info.ech_accepted`), and 32 bytes more heap for a client (the ECH mode and its retry configs) and 16 for a server (its ECH keys); a client handshake's peak grows by about 750 bytes (the inner transcript and HPKE context ECH may need).

## [0.8.0] - 2026-10-14

### Breaking

- `tls.Suite` gains `aes_128_ccm_sha256`, `ecdhe_ecdsa_aes_128_ccm` and `ecdhe_ecdsa_aes_256_ccm`: an exhaustive switch over it needs the three cases.

### Added

- AES-CCM: TLS_AES_128_CCM_SHA256 (TLS 1.3) and TLS_ECDHE_ECDSA_WITH_AES_128_CCM and _AES_256_CCM (TLS 1.2, RFC 7251), for devices whose AES lacks a fast GHASH. They are offered and accepted only when listed in `suites`, never by default; CCM_8's eight-byte tag is not offered. The AEAD is cloak's own AES-CCM with a 12-byte nonce and a 16-byte tag (std's fixes a 13-byte nonce), pinned by Wycheproof, its tag checked in constant time before any plaintext is released. A CCM key protects at most 2^23 records (RFC 9147 appendix B, half GCM's), so a TLS 1.3 connection updates its keys sooner and a TLS 1.2 one closes sooner.

## [0.7.2] - 2026-10-14

### Changed

- The handshake engine is told what carries it (a stream, QUIC or datagrams), the seam the DTLS carrier drives (C8, docs/design.md "DTLS"): over datagrams it speaks DTLS's wire versions (0xfefd, 0xfefc), the ClientHello's cookie field, the "dtls13" label prefix of DTLS 1.3, DTLS 1.2's transcript of messages with their DTLS headers, and the client's answer to a HelloVerifyRequest, with no middlebox compatibility. TLS and QUIC connections are unchanged; nothing public changed.

## [0.7.1] - 2026-10-14

### Fixed

- A TLS 1.2 client certificate with an Ed25519 key is presented and signed: Ed25519 signs the handshake messages themselves (RFC 8422 section 5.10), which the client now keeps whole while such a certificate is configured. The client answered with no certificate, and a server that required one refused the connection (found by relic against OpenSSL). A TLS 1.2 server asking for a certificate accepts an Ed25519 one the same way, keeping the messages until the client's CertificateVerify.

## [0.7.0] - 2026-10-14

### Breaking

- `tls.SessionCache.take` takes the protocol version of the ticket wanted; a cache entry's `secret` (a TLS 1.3 PSK or a TLS 1.2 master secret) replaces `psk`, its `suite` is a `tls.Suite` of either version, and it records its `version` and key exchange `group`. Callers that only hand a cache to connections are not affected.

### Added

- TLS 1.2 session tickets (RFC 5077), off unless both ends ask: `resumption.tls12` on a client, `tls12_tickets` on a server (`tls.Connection`, `tls.Session`), from the same `tls.SessionCache` and `tls.TicketKeys`. An abbreviated handshake reuses the session's master secret without a new key exchange, which is why it is opt-in; the extended master secret stays required. A ticket's format names its version, so neither version's ticket resumes the other. `Info.group` of a resumed TLS 1.2 session is the original handshake's.

### Changed

- Tickets issued by 0.6.1 servers no longer open (their state gained the key exchange group): clients holding them do one full handshake.

## [0.6.1] - 2026-10-14

### Added

- TLS 1.3 session resumption, PSK-DHE only, in `tls.Connection`, `tls.Session` and `tls.quic.Handshake`. A client resumes from a `tls.SessionCache` (`resumption` option: the cache, a namespace and a maximum age), keyed by everything the session's authority depended on (server name, reference identity, ALPN, transport, the whole verification policy and trust generation, the client certificate), each ticket offered once and kept no longer than its lifetime, the maximum age from the session's full handshake and the server authentication's expiry. A server issues two tickets after each handshake and resumes from them with `tls.TicketKeys` (`tickets` option), a ring the caller rotates with its own key material: each ticket is sealed under a key derived from a fresh salt, so no nonce state is shared, and a ticket resumes only with a suite of its hash, the same server name, ALPN protocol and client-certificate policy, before its expiry and the client authentication's. `Info.resumed` says whether a handshake resumed. A resumed handshake keeps the original authentication and sends no certificate either way. Under the system's verifier a `tls.Session` resumes for at most an hour after the full handshake.
- Early data is never accepted, and a server now skips a client's declined early data (up to 64 KiB, `error.EarlyDataLimit` past it) instead of failing on it; a second ClientHello that offers early data is refused.
- Failure catalogue rows F65-F74 (resumption) and the RFC 8448 section 3 and 4 resumption vectors.

### Changed

- An idle client connection holds 192 bytes more heap and a server connection 80 more (the resumption master secret, the ticket options and the cache key).

## [0.6.0] - 2026-10-14

### Breaking

- RSA private-key parsing checks that the key's numbers agree (n = pq, e d = 1 modulo p - 1 and q - 1, dp, dq and qinv) and no longer tests p and q for primality, as Go, BoringSSL and ring do: a 4096-bit key took about 3 s to load. `PrivateKey.Entropy` and `ParseOptions.entropy` are gone, with `error.EntropyRequired`. A key whose factors are not prime releases no wrong signature: every RSA signature is checked against the public key before it leaves.

## [0.5.0] - 2026-10-14

### Breaking

- `tls.Session.failure` is a function, `failure()`, the first failure behind a `ReadFailed` or `WriteFailed`, which either task may read.
- `tls.Connection.output` takes the connection mutably: it writes what the read half owes first. `trim` keeps the output buffer once the handshake completes; `trimOutput` returns it.
- `tls.Session.info` returns `?Info`, null once the session failed: a failure erases what the handshake held, and the unwrap it did then crashed. `tls.Connection.info` reads what the handshake fixed as it completed, so either task may call it.

### Added

- A `tls.Session` may be read by one task while another writes (`reader` on one, `writer`, `keyUpdate` and `finish` on the other), with separate record states for the two halves; a KeyUpdate a peer asks for, a key update of the session's own, the refusal of renegotiation and a read failure's alert cross between them inside cloak. `tls.Connection` documents the same split for drivers of its own.
- `tls.Session.keyUpdate` and `tls.Session.exportKeyingMaterial`.
- The hardened tier: the parser properties under the fuzzer (`parser-fuzz`) and the concurrent tests under ThreadSanitizer (`concurrent`).

### Fixed

- `tls.Connection.keyUpdate` on a TLS 1.2 connection is refused with `NoKeyUpdate` instead of ending the connection.
- The test that a popped handshake output leaves no key bytes in its queue slot looks for the key's byte sequences, not for one byte value: a Debug build on the x86_64 backend fills the emptied slot with 0xaa, its pattern for undefined memory, which the test had used as its key.

## [0.4.0] - 2026-10-13

### Breaking

- `tls.Suite` lists the suites of both versions by IANA number (the three of TLS 1.3 and six of TLS 1.2); `suites` options take both and default to all nine, and `min_version` and `max_version` (`tls.Version`) bound the versions. A version is offered only when one of its suites is listed, and a client whose versions leave only TLS 1.2 must list a TLS 1.2 suite. `Info` says the `version`.
- `tls.Session.open` and `accept` take their options last, after the buffers. `tls.Session.Signer.sign` takes the whole `SignRequest`: the scheme as a `tls.SignatureScheme`, the content, and `prehashed` for a TLS 1.2 digest. `tls.Session.finish` returns `tls.Session.FinishError`.
- Times are `std.Io.Timestamp` and spans `std.Io.Duration` across the public surface: `types.Request.time`, a receipt's `validation_time`, `expires` and `revocation_expires`, `Identity.expires`, `NativeVerification.take`'s `now`, the `time` a handshake asks for (`tls.Connection.Answer.time`), `tls.Session.Clock.fixed`, and `types.RevocationPolicy.clock_skew` and `max_age` (still at most a day and a year). Certificates and revocation evidence still count whole seconds inside, rounded down from the request's time once.
- `PrivateKey.noiseLength` returns `usize`: every key a parse returns signs in the package (`Identity.noiseLength` stays optional for keys held elsewhere). `PrivateKey.max_noise` is 96 and `PrivateKey.max_signature` 512, RSA's needs. `PrivateKey.sign` with noise of the wrong length is `InvalidNoise`, no longer `SigningFailed`.
- A parsed RSA key keeps its CRT form instead of the private exponent; a valid key with a factor above 2048 bits is refused at parse as `UnsupportedKey`.
- `certificates.ecdh` is no longer public: key exchange is the TLS engine's, on cloak's own P-256 kernel and the masked P-384 walk.

### Added

- TLS 1.2, both roles, in `tls.Connection` and `tls.Session`: ECDHE (X25519, P-256, P-384) with the six AEAD suites (ECDHE-ECDSA and ECDHE-RSA with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305); the extended master secret and secure renegotiation indication required; ECDSA, Ed25519 and RSA (PSS and PKCS#1 v1.5) certificates; client certificates, ALPN and RFC 5705 exporters. The downgrade sentinel and TLS_FALLBACK_SCSV are enforced; renegotiation is refused with a warning no_renegotiation and the connection goes on; compression, RSA key exchange, CBC and legacy suites are refused.
- RSA signing: `PrivateKey.sign` takes `.pss` (MGF1 on the signing hash, a salt as long as the hash) or `.rsa` (PKCS#1 v1.5) on SHA-256, SHA-384 or SHA-512 for RSA keys of 2048 to 4096 bits, of any bit length. The private operation is constant time in the key (fixed-window CRT exponentiation with masked table reads), blinded with a value drawn from 96 bytes of noise that also carry the PSS salt, and checked against the public key on the exact bytes it releases. A TLS 1.3 CertificateVerify and a client's answer to a CertificateRequest are signed by cloak for RSA keys with rsa_pss_rsae_sha256/384/512; a key restricted to RSASSA-PSS parameters signs only under the schemes they allow.
- `PrivateKey.signDigest` and `certificates.signature.verifyDigest`: signatures over a digest already computed, as a TLS 1.2 CertificateVerify needs.
- `tls.Session.closeNotified`: whether the peer ended with close_notify, for a caller that allows a bare transport end but whose framing cannot detect truncation.
- Wycheproof campaigns for ECDH on raw P-256 and P-384 points, RSA PKCS#1 v1.5 signing known answers at 2048, 3072 and 4096 bits, and every PSS salt length of `rsa_pss_misc`.

### Changed

- P-256 key generation, agreement, ECDSA signing and verification, and a parsed key's public point, run cloak's own kernel: a precomputed base comb with complete additions, constant-time signed windows over the peer's multiples, a public double-base walk for verification, and the field in assembly on AArch64 (portable Zig elsewhere, tested equal on every pair of 256-bit operands).
- Key parsing, signing and key agreement run in a frame of their own under data-independent timing (PSTATE.DIT on AArch64 with FEAT_DIT), and the stack below them is erased when they return: the compiler's spills and copies of key material no owner can name. Keys are parsed into the owner that keeps them; parsing an RSA key reaches about 40 KB of stack, where it reached about 180 KB.
- Pins aegis 0.1.6.

### Fixed

- Keying material asked of a failed connection returned through erased secrets and stopped the process; it is `WrongPhase`.
- A TLS key or traffic secret handed from the handshake to the record layer left a copy in its queue slot and in the frames between; each copy is erased.
- A TLS 1.2 ServerHello answered ec_point_formats when the client had not sent it.
- A TLS 1.2 ClientHello that lists another compression method beside null, or a legacy version above TLS 1.2 without supported_versions, is answered in TLS 1.2, as RFC 8446 requires; TLS 1.3 hellos still list null alone.
- TLS 1.2 warning alerts (unrecognized_name before a ServerHello) are passed over a few times instead of ending the handshake; TLS 1.3 keeps every alert but close_notify and user_canceled fatal.
- TLS 1.2 failures send TLS 1.2's alerts: unsupported_extension for an unsolicited ServerHello extension, handshake_failure for a non-empty initial renegotiation_info or a hello without signature_algorithms or supported_groups, record_overflow for an oversized record.

## [0.3.0] - 2026-10-13

### Breaking

- On macOS cloak opens Security from the system the first time it evaluates native policy, where it linked Security and CoreFoundation. An Apple target links only libSystem, from what Zig ships, and builds on any host without an SDK. A system without Security, or without a symbol cloak calls, makes native evaluation return `error.SystemTrustUnavailable`, which `NativeVerification.TakeError` now holds.

## [0.2.2] - 2026-10-12

### Changed

- The tests take shakedown as bay gives it, with no `.aegis = .consumer` or `useAegis` binding: bay gives a graph one aegis, so shakedown's is this package's.

## [0.2.1] - 2026-10-12

### Changed

- Pins aegis 0.1.1, preflight 0.3.4 and shakedown 0.2.6.

## [0.2.0] - 2026-10-12

### Breaking

- cloak is developed with [bay](https://github.com/pedronaugusto/bay): preflight and shakedown are dev dependencies, and the tests, checks, examples and benchmarks are the development build's (`bay test`, `bay check`). cloak ships with aegis alone; what a project that depends on it builds is unchanged.
- `cloak` is one build module. `cloak.certificates` and `cloak.tls` are no longer modules to import; they are namespaces of `@import("cloak")`. TLS builds on the certificates, which link the native trust store, so every TLS user linked it already and a second module bought nothing. Code that wrote `@import("cloak").tls` is unchanged.
- Trust and policy generations, completion token fields, and identity and snapshot generations are distinct aegis ID types. Construct them with `.fromRaw(value)`; use `.raw()` only at encoding and native boundaries.
- `MixedTrustPolicies` is gone from `AddDerError`: a `Trust` may hold roots beside the system's policy.

### Added

- `tls.Connection`, a sans-I/O TLS 1.3 client and server:
  - X25519MLKEM768, X25519, P-256 and P-384 key exchange (the P-curves through HelloRetryRequest);
  - ALPN, SNI and an explicit reference identity;
  - client certificates, key updates and exporters;
  - an NSS key-log sink.

  A peer's certificate chain, CertificateVerify and Finished must all verify before any application byte is readable or writable.
- The TLS 1.3 server: `tls.Connection.server`, `tls.Session.accept` and `tls.quic.Handshake.server`. It has:
  - a hostile-input ClientHello parser, and one HelloRetryRequest checked against the first hello;
  - credential selection by server name (exact, or a one-label wildcard);
  - the server's order for suite, group and ALPN;
  - optional or required client certificates.

  A server connection allocates its handshake scratch when the first ClientHello arrives, so a connection nobody has spoken to costs 896 bytes. In QUIC the client's transport parameters are accepted before the server sends anything.
- `tls.Session`, the same client and server over `std.Io` readers and writers, with a strict truncation default.
  - `tls.Session.Diagnostics`, filled by `open` and `accept` when a handshake fails and by `Session.diagnostics` afterwards, says why a connection ended, which alerts crossed it, and whether a certificate was asked for.
  - `Session.rebind` gives a kept session the `Io` of the task that reads it next.
- `tls.quic.Handshake`, the record-free handshake for QUIC: per-level handshake data, traffic secrets, provisional transport parameters, and authentication as events.
- `PrivateKey.sign` and `Identity.sign`: ECDSA on P-256 and P-384, and Ed25519, from a parsed key.
  - ECDSA uses hedged nonces (32 or 48 bytes of noise, from the entropy request a handshake already makes), a masked secret multiplication and erased temporaries.
  - cloak signs a server's CertificateVerify and a client's response to a CertificateRequest itself. `tls.Session`'s `signer` is needed only for a key cloak does not hold, and `open` and `accept` return `SignerRequired` up front when one is missing.
  - `Identity.initExternal` and `ClientAuth.initExternal` carry a chain whose key is held elsewhere (a module, another process): a handshake raises a `sign` request, and the signature is checked against the leaf before it is sent.
  - RSA keys are parsed but not yet signed with.
- `Identity.initPem` and `ClientAuth.initPem`: a chain from the usual PEM file of a leaf and its intermediates. `Identity.Options.other_blocks` (`.skip`) reads a file that holds the key beside the chain.
- `Trust`: immutable indexed snapshots of the system's roots and of roots added by hand. On macOS and Windows, a chain the system refuses is still accepted when it reaches an added root under the portable verifier.
- Certificate verification:
  - bounded portable path building;
  - request-bound receipts;
  - modern signatures and pins;
  - offline CRL and OCSP evidence;
  - name-constraint and policy work bounded separately from discovery and storage.

  Native verification on macOS and Windows runs offline, with bounded admission, caller executors and late-completion ownership.
- Key formats: RSA, EC and Ed keys in their standard encodings, encrypted PKCS #8 and legacy PEM, mathematical RSA validation, and caller entropy.
- `certificates.ecdh`, ephemeral ECDH on P-256 and P-384 with masked private-scalar arithmetic; `certificates.certificate` and `certificates.signature` for strict certificate parsing and public-key signature checks.
- A scripted TLS peer with named misbehaviours for testing clients and servers, and RFC 8448 vectors.
- Benchmarks for client and server handshake CPU and private-scalar ECDH.

### Changed

- The fuzz tests are shakedown `check` properties.
- Secrets, byte capacities and spin guards are aegis's owners.
- System CA bundles leave out roots the strict parser cannot use, and keep the usable ones; explicit imports and resource limits are unchanged.
- Pins aegis 0.1.0.

### Fixed

- `tls.Session` checks a snapshot of the system's policy (`Trust.addSystem` on macOS and Windows) with the system's verifier, then with the portable one over the path the system chose. It used to hand such a snapshot, which holds no roots, to the portable verifier alone, so no public server verified there.
- A client given a fully qualified name with its trailing dot (`example.com.`) sends and checks the name without it, as RFC 6066 section 3 writes it. It used to refuse the name with `InvalidOptions`.
- PEM text before a block is skipped, as RFC 7468 section 5.2 permits: the attributes a PKCS #12 export writes, and the comments a CA bundle names each root with. Text after the last block is still refused. Reading several blocks no longer loses its place when the text ends in extra blank lines.
- The client's TLS state machine requires the response to a client certificate request before its own Finished, and accepts supplied credentials only after their possession is proved.
- P-256 and P-384 private-key derivation uses masked field reduction the compiler cannot shortcut, returns only affine public coordinates, and erases its named temporaries.
- PEM input is capped before it is trimmed, and Base64 is decoded by arithmetic, without character-indexed tables.
- Native completion cleanup releases its mutation guard before allocator callbacks; request hashing also runs outside it.
- On 32-bit targets the integer oracle uses a word-sized small addend.

[Unreleased]: https://github.com/pedronaugusto/cloak/commits/main
