Made by OpenSSL 4.1.1 on 2026-12-28 with disposable keys, over the content "signed by two" and a line feed. `root.der` is a
P-256 CA ("CN=cloak cms root", keyCertSign) that issued each signer's certificate (`openssl req -x509 -CA`, 2025-01-01 to
2045-01-01, digitalSignature, emailProtection, signer@example.com, the issuer's key identifier): signer 1 has a P-256 key, signer 2 RSA of 2048 bits,
signer 3 (`ed25519.der`) the Ed25519 key of `certificate/testdata/crl/key.pkcs8.der`. The other keys were not kept.

Each signature is `openssl cms -sign -binary -nosmimecap -outform DER`:

- `detached.p7s`: `-md sha256 -cades`, signer 1.
- `two.p7s`: `-md sha256 -nodetach -cades`, signers 1 and 2.
- `keyid.p7s`: `-md sha256 -keyid`, signer 2, detached, its certificate named by key identifier.
- `ed25519.p7s`: `-md sha512 -nodetach -cades`, signer 3, signed at 2026-12-28T19:59:00Z.
