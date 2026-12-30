# core

Platform-independent RefineID protocol core, as a family of small,
separately auditable Rust crates.

RefineID is an open implementation for Finnish FINEID (citizen and
organizational) and Estonian eID (EstEID 2025) electronic identity
cards.
This repository is populated in reviewed slices: code is reconstructed at
explicit trust boundaries, tested in isolation, and admitted only when it
starts with zero known policy debt. Platform integration (PC/SC backends,
graphical shells, OS keychain bridges) lives outside this repository; these
crates stay transport-agnostic and country-profile-neutral.

Start with [From a document request to a card command](Documentation/architecture/document-operations.md)
for the project design and its Rust and Swift comparison cases.
[Identity documents and their sources](Documentation/architecture/document-sources.md)
maps discovery, readiness and reader selection to the implementation.

Open the [Core dependency map](Documentation/architecture/core-dependencies.svg)
to see direct links between crates, or follow [card authentication](Documentation/architecture/card-authentication.svg)
from one insertion to the Windows and PKCS#11 clients.

## Crates

- `crates/apdu` (`refineid-apdu`) -- typed ISO 7816-4 commands, status
  words, outgoing command chaining, and the card transport port, with
  separate replay-safe and credential command ownership paths.
- `crates/atr` (`refineid-atr`) -- ISO 7816-3 Answer to Reset parsing as
  a typed structure: transmission convention, offered protocols, and the
  historical bytes.
- `crates/auth` (`refineid-auth`) -- PIN and PUK role types, VERIFY
  PIN1/PIN2 over the credential-command path for both citizen and
  organizational cards, the counter-safe status probe that resolves the
  card's credential numbering, the PIN and PUK lengths the card lists,
  the CHANGE REFERENCE DATA and RESET RETRY COUNTER (unblock) chains,
  the retry-risk policy, and the process-lifetime negative PIN cache
  (`PinSafetyCache`, retaining rejected values only as per-process keyed
  fingerprints).
- `crates/ber` (`refineid-ber`) -- minimal BER-TLV encoder and decoder
  with a typed tag layer.
- `crates/build-number` (`refineid-build-number`) -- the build number `B`
  of the project version `YY.M.D.B` ([version](#version)) from the UTC
  clock, and its shape check; used by `refineid-apdu`'s build script.
- `crates/cms` (`refineid-cms`) -- strict-DER CMS `SignedData` parsing and
  offline signature verification, with the RSA and ECDSA verification
  primitives and the X.509 certificate machinery they need.
  Verify-only by design, no key generation and no platform crypto dependency.
- `crates/digest` (`refineid-digest`) -- typed SHA-2 digest values and
  hash-algorithm identifiers with the digest lengths as named constants;
  no key material, no card I/O.
- `crates/emrtd` (`refineid-emrtd`) -- ICAO 9303 eMRTD application file
  reading and parsing (EF.COM inventory, TD1 MRZ, encoded face). The
  read data is shown, not authenticated: there is no passive
  authentication.
- `crates/pace` (`refineid-pace`) -- Card Access Number input type,
  EF.CardAccess parsing, the PACE handshake with a CAN or a PIN as the
  password, and secure messaging.
- `crates/pkcs15` (`refineid-pkcs15`) -- PKCS#15 file-system reads:
  selection, bounded reads, certificates as plain DER, EF.TokenInfo, the
  password objects' length ranges from EF.AOD, and the typed chip-serial
  forms.
- `crates/rapp` (`refineid-rapp`) -- the transport-independent Remote
  Authorization Proxy Protocol core: offer and pairing lifecycle, the
  mandatory Noise `XXpsk3` handshake and transport cipher, session and
  operation engines, and the optional UniFFI `bindings` surface that
  platform apps link. Transports stay underlays outside the protocol.
- `crates/remote` (`refineid-remote`) -- typed remote-operation vocabulary
  for the Remote Authorization Proxy Protocol (RAPP): the closed profile,
  action, key-profile, and signature-algorithm registries with their
  invariants carried by construction. Names and invariants only; the
  protocol engine lives in `crates/rapp`.
- `crates/sign` (`refineid-sign`) -- card-side private-key operations: the
  MSE/PSO choreography for the pre-hashed RSA (PKCS#1 and PSS) and P-384
  ECDSA signing chains, over both the citizen chain (PSO:HASH then an empty
  PSO:CDS) and the organizational chain (an inline-digest PSO:CDS), plus
  RSA decipher (PSO:DECIPHER over a command-chained cryptogram).
- `crates/web-eid` binds Web eID challenges to HTTPS origins. The
  [native host](crates/web-eid-host) selects a registry credential and
  verifies each authentication proof before returning it to the extension.
- `crates/x509` (`refineid-x509`) -- SubjectPublicKeyInfo extraction from a
  certificate: classifies the public key (RSA size, or a NIST curve) and
  exposes the SPKI bytes, pairing a certificate with the right signing
  chain. Not certificate validation.

The crate family now covers a full FINEID (citizen and organizational)
and EstEID 2025 card session: transport,
reads, PACE, PIN operations, signing, decipher, and the certificate
public key. Later work stays outside this core by design (platform
integration, full X.509 with revocation, document-format signing).

## Security posture

- PIN1, PIN2, and the PUK are distinct non-clonable types.
- PIN1 is held only in process memory, from the card's first acceptance until
  the card leaves or another invalidation event; there is no idle window, and
  it is never written to storage. PIN2 is entered for every signature or batch
  and never held between operations.
- Credential and CAN input are accepted only through explicitly unvalidated,
  zeroize-on-drop boundaries and reconstructed into validated role types.
- Anonymous protocol numbers are rejected. Hexadecimal wire values may appear
  only in a meaningful named constant or an independently audited wire/KAT
  fixture.

Constraints are traced to the
[DVV FINEID specifications](https://dvv.fi/en/fineid-specifications),
[ICAO Doc 9303](https://www.icao.int/publications/doc-series/doc-9303), and
the ISO/IEC 7816 series. See
[working method](Documentation/policy/working-method.md),
[refinement types](Documentation/policy/refinement-types.md),
[STPA](Documentation/policy/stpa.md),
[credential custody](Documentation/security/credential-custody.md),
[certificate custody](Documentation/security/certificate-custody.md),
[FINEID specifications](Documentation/reference/specifications.md), and
[supported cards](Documentation/reference/supported-cards.md).

## Build and check

The workspace uses the latest stable Rust toolchain via `rust-toolchain.toml`,
including `clippy`, `rustfmt`, and `rust-src`. The trybuild compile-fail UI
tests require `rust-src` so `rustc` renders standard-library source snippets
matching the checked-in `.stderr` expectations; if using a minimal-profile
toolchain override, install it with `rustup component add rust-src`.

```sh
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run --locked -p xtask -- check-magic-numbers
```

Every signature format is also judged by the EU DSS validator at the
level a release build must reach; that gate needs a JDK and runs at
push. See [independent validation](Documentation/process/independent-validation.md):

```sh
sh tools/dss-gate.sh
```

On Windows, see [developing on Windows](Documentation/process/windows-development.md)
for the prerequisites, line endings, and how the gates differ.

### Version

The project version is `YY.M.D.B`, in UTC. The date `YY.M.D` is the
workspace version in `Cargo.toml` and says when the code was last touched:
the pre-commit hook runs `tools/version-stamp.sh`, which moves it to
the commit's day, so it changes at most once a day. The build number `B` is the time of
day of the build as hour * 100 + minute (7 at 00:07, 2105 at 21:05) and
says how fresh the binary is; `crates/apdu/build.rs` takes it from the
clock (`crates/build-number`) on every build, or from `REFINEID_BUILD_NUMBER` when set, and nothing
in the repository records it. `refineid_apdu::BUILD_VERSION` carries the
whole version.

### Managing build cache

Incremental compilation caches and old dependency artifacts in `target/` can grow during local development.

```sh
# Sweep unused artifacts older than 14 days
cargo sweep -t 14

# Clean incremental compilation cache if disk space is needed
find target -type d -name "incremental" -prune -exec rm -rf {} +
```
