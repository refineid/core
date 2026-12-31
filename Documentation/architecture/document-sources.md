<!-- Copyright 2026 Petri Koistinen -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Identity documents and their sources

A holder can use the same identity card through a workstation reader or
a paired phone. The document identifies what the holder can use. Its
sources identify where an operation can run. The registry decides which
sources a workflow can offer. Follow [one request](document-operations.md)
for the project design, including what can change between operations.

[Card authentication](card-authentication.svg) shows the implemented local
authentication path. The [crate map](core-dependencies.svg) shows direct
dependencies from Cargo manifests. Regenerate it with
`python Documentation/architecture/core_dependencies.py` using Python 3.11
or newer.

### Reader configuration

Reader settings belong to the adapter and stay available with no document
inserted. They never travel over RAPP. Use the registry for document
operations and keep reader control out of the card APDU transport.

For the [ACS ACR1581U](https://www.acs.com.hk/download-manual/13436/REF-ACR1581U-1.03.pdf#page=110),
`refineid_pcsc::acr1581` owns the modes, command encoding, strict report
decoding and readback. The platform identifies one physical reader, binds
its public interfaces to that device and supplies `ReaderControl` for the
duration of configuration. A PC/SC name is only a discovery hint. Do not
pair interfaces by ordinal or send a command to the internal SAM.

- Contact priority uses the ICC interface. Exclusive mode suspends NFC
  polling while a card is in the contact slot. Shared mode allows both.
- USB keyboard emulation uses the PICC interface. Keep smart-card access
  in both states. Never select keyboard-only mode. A vendor-defined USB
  HID collection alone does not establish that a keyboard is enabled.

Read before presenting a switch. Recheck the mode on the same device
before writing. Require both the acknowledgement and a matching new
read. On disconnect or an uncertain result, discard that observation
and rediscover before another user action. Never replay a write.

### Local authentication and issuer discovery

A `LocalSource` belongs to one insertion. Its `AuthenticationReadiness` can
change while the document remains present. Only a ready observation can
produce an `AuthenticationCertificate`. A `CertBundle` links that leaf to
its `IssuerPath`. The Windows watcher requests a fresh registry snapshot
with `refresh_bundles_with_can`. The default `refresh_bundles` has no CAN
lookup. PKCS#11 builds its bundle directly in its own card session.
Neither client borrows readiness from another insertion.

For Finnish citizen NFC cards, the platform may supply a locally enrolled
printed CAN. A known `CitizenNfc` response selects a candidate. Inside the
same transaction, `DocumentRegistry::open_citizen` checks EF.CardAccess and
the password reference before PACE, then confirms the protected chip serial
and citizen numbering. Only then can a `CitizenChannel` reach the same
authentication and issuer logic as contact. No PIN, PUK, fallback to
plaintext or organizational credential is allowed on this path. A new
handle must prove the original chip again. `inspect_citizen_at` checks the
exact reader and insertion counter before, during and after a desktop read.

On the ACS ACR1581 PICC with a Gemalto citizen card, a new transaction
following a protected read returned `6982` on the first plain SELECT MF
and `9000` on the next. Repeat only this initial public selection once
on that status. Stop on a second refusal or any transport failure.
This rule never retries a PACE exchange or PIN operation.

`DocumentSession::read_document` keeps file selection and public reads
inside one PC/SC transaction. Its channel rejects credentials and leaves
the card powered on release. A separate PIN sequence ends with a reset.

`DocumentRegistry::inspect_contact` selects by the complete `TokenSerial`
in a public session. A transaction error cannot exclude a second reader.
Inside a second public session it checks the selected serial before
rendering it, then reads the authentication identity, policy and status
together. It checks the insertion again after release. A failed release
or changed insertion invalidates the snapshot.

The transport assembles fragmented replies on T=0 and T=1. For example,
after the first 256 bytes of an RSA-3072 signature, status `61 80` asks
for 128 more bytes. Only `GET RESPONSE` is sent for that continuation.

`OwnedCert` decodes the certificate at admission, checks the profile and
requires lossless reconstruction of the signed encoding. Consumers borrow
the fields. DER is generated for signature verification and wire formats.
The public CA directories advertised by the PKCS#15 object directory
supply candidate paths. A file identifier alone cannot identify the
issuer. For example, an organizational card advertises `3F00/4333`, while
a legacy profile can use `3F00/4336`. A different directory may reuse the
same identifier for a different object.

Issuer selection checks names, signing constraints, key identifiers when
available and signatures. A complete path ends at a self-signed CA. Trust,
revocation and permission to perform an operation remain separate decisions.

### Document profiles in Rust

```mermaid
flowchart TD
    slot[CardInsertion] --> atr{Connected ATR}
    atr -->|Finnish passport| nfc[PassportSource]
    nfc --> can[Travel only / NFC with CAN]
    atr -->|FINEID| leaf[AuthenticationLeaf]
    atr -->|Other token| dir[Estonian eID directory lookup]
    dir -->|Directory certificate| leaf
    leaf --> doc[IdentityDocument]
    doc --> caps[DocumentKind and DocumentCapabilities]
    doc --> src[LocalSource per insertion]
    src -->|Ready FINEID only| pub[Eligible authentication]
    mrz[Parsed DG1] -->|TD3 passport code| generic[ICAO passport / NFC with MRZ]
```

`DocumentKind` describes a profile. Its capabilities describe the available
applications and the credential for contactless access. Finnish citizen
cards combine eID with CAN travel access. Organizational cards use a PIN
or PUK for PACE. The Estonian directory lookup recognizes the 2025
authentication path in [GED24035_015 section 8.5](https://www.id.ee/wp-content/uploads/2025/11/ged24035_015_tdc_est_eid_developer_guide.pdf#page=90).
Other paths do not prove the 2018 profile. Unknown profiles offer no operations.

A Finnish passport recognized by ATR appears in `passports()` until its
insertion ends. Discovery sends no application commands to it. This
observation contains no holder data and has no authentication certificate.
The Windows publication path skips it.

A caller with parsed DG1 data can classify a TD3 passport independently
of its issuing country. A travel application alone also occurs on ID
cards. [ICAO Doc 9303 Part 11](https://www.icao.int/publications/documents/9303_p11_cons_en.pdf#page=16)
specifies MRZ access for PACE and makes CAN optional. The generic profile
describes the MRZ route. Reading still requires a supported PACE suite.
Classification neither starts a session nor establishes issuer trust.

### Which serial identifies the chip?

The second field of a supported FINEID citizen card's
[`EF.CIAInfo`](https://dvv.fi/documents/16079645/17324992/S4-1v42.pdf/fa2ea46c-4161-9b93-628e-5328a9cd043f?t=1769167213958#page=24)
is an OCTET STRING. `TokenSerial` holds the entire value as read.
Compare two such observations directly. `ChipSerial` holds the rendered
identifier used by existing inspection clients. An ASCII identifier and
packed octets can render identically. `PrintedSerial` can be shorter still.
Neither rendering establishes a match between two serial fields.

An ATR can select a supported read plan. Only the current registration,
source and insertion determine which observation a caller can reuse.
Changing the reader, losing the field or replacing the registration
invalidates the selection. A serial match alone grants no permission to
publish a certificate or submit a credential.

[Core’s bounded reader](../../crates/pkcs15/src/fs/ops.rs) requires the
caller to select the application. It selects EF.5032 and reads a 32-byte
window. The limit applies to the transfer. Compare every byte of the
serial inside it. A bound request stops if that field is incomplete.
The [NFC measurements](nfc-timings.md#registered-nfc-recognition)
distinguish this explicit selection from the iPhone short file read
and Android’s live certificate check. The platform owns the protected
binding to the selected registration and its lifetime.

### Authentication keys and readiness in Rust

`AuthenticationLeaf` binds one parsed certificate to its issuance profile
and optional checked key. The registry and PKCS#11 share these facts
within the observation. `DocumentCapabilities` retains only the checked
key, even when the holder still needs to activate the card.
The RSA profile retains a checked
modulus and exponent. The EC profile couples a named curve to an uncompressed
point of the corresponding width. These properties describe the public key
format. They confer no trust and grant no permission to sign.

```mermaid
flowchart LR
    cert[OwnedCert] --> leaf[AuthenticationLeaf]
    leaf --> key[AuthenticationKey]
    leaf --> profile[AuthenticationProfile]
    key --> caps[DocumentCapabilities]
    profile --> check{Current insertion ready?}
    check -->|Yes| offer[AuthenticationCertificate]
    offer -->|Immediate issuer resolution| bundle[CertBundle]
    offer -->|Deferred issuer resolution| token[PKCS#11]
    bundle --> token
    check -->|No| stop[No browser offer]
```

A `CertBundle` carries the same leaf and its own issuer path. Deferred
issuer lookup keeps the original offer. Both paths use the existing key
when creating token objects. PKCS#11 accepts RSA and P-384 and rejects
unsupported keys. Each insertion still has to prove its own readiness.

### Offline issuer discovery

The host can supply public CA candidates for a session-confirmed RAPP
authentication certificate. Core filters them by validity at the observation
time and links them to that leaf with the same `IssuerPath` search used for
card files. The session carries a `CertBundle`. A changed path replaces the
observation and retires the old selection, including pending object searches.
The host must refresh or withdraw the observation when a candidate expires.
Missing or unrelated candidates leave the leaf available. No signing
certificate read or change to the RAPP wire format is required.

An intermediate in a presentation path lets a TLS client match the CA
names in a CertificateRequest (RFC 8446 §4.2.4). Only a separate, current
trusted-list grant can confer delegator trust. No issuer lookup follows
URLs from the card or the phone.

A phone offer supplies the authentication leaf immediately. A PKCS#11
search for the certificate class alone can return that leaf on the first
page. Asking for a larger page or continuing the search resolves the
issuer path. Searches with other predicates that can match issuers,
including NSS trust records, resolve the path before matching. Withdrawal
discards pending search results, even if a replacement uses the same slot.

One `IssuerRegistry` per initialized module shares authenticated EU lists
across phone offers and deferred local card searches. It holds public list
data only. Each lookup checks every committed record against the manifest,
then evaluates list freshness, grant periods and CA validity at lookup time.
A new manifest requires signature and rollback checks. Missing or damaged
files invalidate the snapshot. CA discovery uses the parsed declaration
on `OwnedCert`. Path selection separately enforces issuer constraints and
checks the child signature.

Deferred verification, issuer reads and path construction run outside
the module lock. The module observes grant sets in registry lookup order.
A change reclassifies existing trust objects in place and invalidates
outstanding reads. A retained trust handle rechecks the grants on each read, so delegation
can return after cache recovery. An empty phone path remains retryable on the next
issuer search. Before publishing issuers, the search checks the module,
session, token generation and grant set.
Local readers without insertion evidence must still finish in one card
transaction.

### Shared model

This is the ownership view of the shared domain model. The names
below describe responsibilities across the [Rust and Swift reference
implementations](two-implementations.md). A platform owns its registry,
device discovery and UI. The protocol engines define card operations
and RAPP messages.

```mermaid
classDiagram
    direction TB
    class DocumentRegistry {
        documents
        eligibleSources()
    }
    class IdentityDocument {
        identity
        certificates
        capabilities
        lifecycle
        readiness
    }
    class LocalDocumentReader {
        authenticate()
        sign()
        managePINs()
        activate()
        readTravelDocument()
    }
    class RemoteDocumentReader {
        requestAuthentication()
        requestSignature()
        requestTravelRead()
    }
    DocumentRegistry "1" *-- "0..*" IdentityDocument : owns
    IdentityDocument "0..*" --> "0..*" LocalDocumentReader : local sources
    IdentityDocument "0..*" --> "0..*" RemoteDocumentReader : remote sources
    LocalDocumentReader "1" *-- "1" SmartCardAdapter
    SmartCardAdapter "1" *-- "0..*" SmartCardAdapterSlot
    SmartCardAdapterSlot "1" --> "0..1" CardChannel : active session
    RemoteDocumentReader ..> PairedPhone : RAPP
```

The diagram describes the target relationships. Each registered document
has at least one source across the two collections. A requester can offer
only operations supported by its selected source and, for remote access,
the [RAPP operation set](../protocols/rapp-v26.12.29.md).

## Registry for local and RAPP sources in Rust

```mermaid
flowchart TD
    Inventory["Complete PC/SC inventory"] --> Gate{"Local presence"}
    Gate -->|Occupied| Local["Withdraw phone and retire its selection"]
    Gate -->|Unknown or ambiguous| Stop["Suspend phone discovery"]
    Gate -->|Clear| Scan["Begin RemoteScan"]
    Scan --> Host["Read the paired phone outside the module lock"]
    Host --> Check{"Still clear and scan current?"}
    Check -->|No| Drop["Discard this result"]
    Check -->|Yes| Offer{"Confirmed supported authentication key?"}
    Offer -->|No| Withdraw["Withdraw the phone source"]
    Offer -->|Yes| Remote["RemoteSource · one continuous offer"]
    Local --> Probe["Classify each insertion independently"]
    Probe --> Sources["LocalSource · one per insertion"]
    Sources --> Catalog["DocumentRegistry"]
    Remote --> Catalog
    Catalog --> Identity["IdentityDocument · parsed leaf and capabilities"]
```

On Windows the PC/SC boundary excludes the Windows Hello software
credential only when the numbered system reader and its complete ATR
both match. An unfamiliar device, a missing ATR or a muted card never
qualifies for this exception.

The numbered ACS ACR1581 internal SAM interface serves a security module.
Exclude it before polling. Retain the ICC contact slot and PICC pad even
when empty, so either can suppress the suggestion to use a phone.

[DocumentRegistry](../../crates/card-ops/src/document/registry.rs) owns
insertion lifetimes and [phone selection](../../crates/card-ops/src/document/remote.rs).
After `refresh()`, `LocalDocumentReader::begin_remote()` grants one scan
only if the inventory established absence. Read the host outside the
registry lock. `finish_remote()` checks the inventory again. A new scan,
local arrival or failed inventory invalidates any outstanding result.
A changed event count between two empty readings also ends the phone
selection. A publication probe uses a `LocalScan` tied to its insertion.
A later check, mute, inventory or withdrawal retires that probe.

Inside a platform adapter, `IdentityDocument::origins()` describes the
effective route. The holder selects a document and action.
`sources()` lists only local insertions for local OS publishers.
A phone supplies a session-confirmed authentication leaf and a supported
key profile. Its national document kind stays unrecognized. An RSA or
EC key alone proves no card generation, local PIN rights, travel access,
or document signing capability.

Keep a `RemoteSource` for the duration of a selection and recheck it with
`resolve_remote()`. Pairing, displayed consent context and parsed leaf must
remain unchanged. The same offer after a withdrawal starts a new lifetime.
PKCS#11 gives the replacement new object handles even when its slot ID
survives. The host owns RAPP transport suspension, session closure and the
revocation backlog under [section 5.2](../protocols/rapp-transport-and-discovery-hierarchy.md).

## Rust contact card discovery

The platform owns a [`LocalDocumentReader`](../../crates/card-ops/src/document.rs)
over its PC/SC backend. Call `refresh()` on startup, after reader changes
and to retry busy slots. Its borrowed `DocumentRegistry` groups contact
sources by document kind and exact authentication certificate. A name match cannot merge
two cards. Keep the chosen `CardInsertion` and resolve it again after a
refresh. A replacement in the same slot needs a new selection.

The [adapter](../../crates/pcsc/src/adapter.rs) retires an insertion on
an empty slot, a missing reader or a changed PC/SC event count. Even
when a replacement is busy, the old insertion ends. The reader checks
the inventory again after certificate reads, discarding results from
insertions that ended during discovery. On an independent notification
of removal or fresh arrival, call `retire_slot(&reader_id)` before
`refresh()`. This also works when the reader reports zero events. Without
a counter, an observed gap or a specific notification, two occupied
snapshots cannot distinguish a quick swap.

An embedded PKCS#11 host can call `refineid_pkcs11::retire_local_slot`
for the same event. The standard PKCS#11 entry points use polling.
They recheck occupied slots after probing, including cached tokens.

An unrecognized, busy or newly arrived card can leave an unresolved
source. Duplicate reader names set `has_ambiguous_slots()` and an inventory
error invalidates selections. None of these establishes physical absence
for an OS certificate cleanup decision. Each local source retains its own
readiness evidence. A failed readiness check withdraws the issuer bundle.
After recovery, `refresh_bundles` reads the issuers again before publishing
a bundle. A status check alone can restore leaf eligibility.

FINEID checks both PINs on the same insertion. The preset scheme requires
both PIN-changed flags. A retry count alone cannot establish activation.
Legacy cards can lack the flags and use scheme-specific activation and retry
checks. The directory-discovered Estonian profile keeps its own AOD path.
See [credential custody](../security/credential-custody.md) for the rules.

Run the read-only hardware checks with one supported contact card.
The second check requires removing it, waiting for the empty inventory
and inserting a card in the same slot.

```sh
cargo test -p refineid-card-ops --lib document::tests::live_contact_insertion_survives_a_second_inventory -- --ignored --exact
cargo test -p refineid-card-ops --lib document::tests::live_departure_ends_the_original_selection -- --ignored --exact --nocapture
```

## One document can have several sources

A dual-interface reader can report a card on its contact and contactless
slots. A single reader can also hold two different cards. Counting slots
therefore answers neither how many documents are present nor how many
identities to show.

The registry owns one entry per verified document. It combines reports
only when the available evidence establishes the same document. Two
cards issued to the same person can have different certificates and
rights. A name match alone cannot merge them.

A document identifies local and remote readers by typed IDs. The readers
keep the live insertion or phone offer behind those IDs. Losing a source
removes its association. Losing the last source removes the catalog entry.
The workflow owns its selection and ends an operation if its source
disappears. Another source cannot inherit that authorization.

## Local precedence applies to the whole catalog

Consider a workstation using card A through its paired phone.

1. The holder inserts card B locally. The workstation suspends remote
   use and withdraws the phone offer, even though A and B differ.
2. If B cannot authenticate, authentication stays unavailable. The
   workstation cannot use the phone to get around a retry limit.
3. When B leaves, the workstation can resume discovery. The pairing
   survives suspension. A becomes available through the phone again
   only when the phone offers it again.

The same sequence applies if the holder moves A itself to the local
reader. An empty attached reader does not trigger suspension. A registry
can see all local cards, while an individual document cannot. This is
why the registry applies precedence before it evaluates eligibility.
[Transport hierarchy section 5.2](../protocols/rapp-transport-and-discovery-hierarchy.md)
defines suspension and the revocation exception. The [RAPP safety
analysis](../security/stpa-rapp.md) records the constraint as CC-86.

## Readiness belongs to the selected source

| Document information | Question | Example |
|---|---|---|
| Capabilities | What does this profile support? | Document signing |
| Lifecycle | Which setup step remains? | Awaiting activation |
| Readiness | Which operations are available through this source now? | Activation only |

The registry presents `canAuthenticate`, `canSign` and `canActivate`
for the effective source. It never combines a certificate from one
source with another source's readiness. A card awaiting activation can
appear in setup while its certificates remain unavailable to OS and
browser clients. [Certificate custody](../security/certificate-custody.md)
governs retention and the fresh certificate read for each signature.

PIN1 protects authentication and PIN2 protects signing. The local
engine checks the relevant credential before an operation can spend an
attempt. A final remaining or unreadable count prevents that use.
Activation and PUK recovery follow their own prerequisites. Detailed
counters belong to local management. The catalog exposes the decision.
See [credential custody](../security/credential-custody.md).

## Discovery and execution have different boundaries

A PIN management workflow requests a local operation on the chosen
document. The registry resolves eligibility. The bound local reader
receives the credential directly. For a remote signature the requester sends
document context and a signing request. The paired phone obtains consent
and collects PIN2 locally. Separate local and remote APIs keep PIN1,
PIN2, PUK and CAN out of remote requests.

The adapter enumerates slots. A slot opens a channel for its current
insertion. Removal or replacement invalidates the channel, so a delayed
response cannot update the replacement card. In Rust the platform adapts
that session to [CardTransport](../../crates/apdu/src/transport.rs).
The protocol engine sees typed commands regardless of the physical
interface. A RAPP request describes an operation rather than forwarding
card commands.

### Operation entry points

Start with the [registry](../../crates/card-ops/src/document/operations.rs).
An application requests an action on a document. The registry resolves
the reader before the platform collects a credential or dispatches I/O.

| Request | Selection | Evidence carried to the reader |
| --- | --- | --- |
| New browser authentication | `authenticate` | Current catalog member and a ready insertion or continuous phone offer |
| Use an OS key again | `authenticate_published` | Same publication and parsed key certificate |
| Change a token PIN | `pin_change` | Same eligible local publication |
| Activate, change or recover a PIN | `open_maintenance` or `open_contactless_maintenance` | Local insertion and operation-specific prompt, including setup-only cards |
| Native UI returning the reader and chip serial | `capture_maintenance` and `open_displayed_maintenance` | Same prompt, insertion generation, reader and chip |
| Local SCS request | `authenticate` then `authenticate_published` | One unambiguous local source, requested leaf, key and PIN role |
| Sign a file on a local card | `local_signing` | Insertion observed during selection and checked through return of the signature |

Within one linked native component, `LocalDocumentReader::with_workstation` owns the
PC/SC inventory used by inspection, maintenance, travel, document signing
and local SCS. Release the registry before a user prompt or network
operation. After consent SCS serializes the final publication check and
card transaction with inventory changes. Independently loaded libraries, processes and backends own
separate registries. No insertion or authorization crosses those boundaries. A failed inventory retires the observed insertions.

The [Web eID host](../../crates/web-eid-host) has a single-use registry
per browser request. It opens an authentication snapshot, admits a
confirmed RAPP offer only when inventory permits, and selects one ready
document. A local provider receives one `LocalLogin` binding the selected
insertion and credential to the HTTPS origin and challenge digest. It can
show that origin and obtain approval in the native PIN prompt. Each login
requires a new decision even when a PIN is cached. The phone receives the existing
`WebEidAuthenticate` operation. Core checks the same publication before and
after signing and verifies the returned signature over the bound origin
and challenge. The [Web eID protocol](https://github.com/web-eid/web-eid-system-architecture-doc)
defines the browser exchange. The platform authenticates the extension
and owns the consent UI, key provider and phone transport.

A desktop picker may omit an unrecognized proximity presentation while
a contact card answers. Some dual-interface readers intermittently detect
the seated contact card over NFC. The registry still tracks every physical
slot. The picker proves neither common identity nor permission to switch
sources. Toggling a reader's hardware configuration is unnecessary.

For EstEID, a directory path alone cannot offer authentication. A live
directory token binds the parsed leaf, key reference and PIN object.
PKCS#11 and [local SCS](../../crates/scs-local/src/credential.rs) use
the same PIN binding and confirm the live EF.AOD object before use.
SCS discovers the qualified key only for a signing request and checks the
selection again after consent. It never substitutes PIN1 for PIN2.

A platform registering a key calls `publish_local_key` or `publish_remote_key`.
The resulting `PublishedSource` constrains future operations. Withdrawing
a key ends its publication even if the same chip stays inserted. A directory
token needs a new `DirectoryAuthentication` after a mute. Its constructor
reads the directory, PIN1 parameters and authentication certificate from
the selected application. The original scan ticket binds that proof to
one publication attempt. A later scan cannot reuse it, even after the
same card resumes responding.

A native request starts a `MaintenanceEntry` before copying reader
identifiers. Once the reader is known, `DisplayedMaintenance` binds its
prompt and observed insertion before accepting credentials or queuing
a worker. Core checks both before and after selection. A queued request
cannot join a new prompt after a PIN change or follow a changed event
counter when the same card returns. A RAPP request cannot spend
a cached local PIN. The reader retains the selected route throughout the
request and discards stale results where the platform can observe a change.
Local signing opens the card connection before reading the input and
checks continuity again after signature assembly. Committing the output
ends the card operation. Removal during a file write cannot undo a
completed signature or trigger a second signature.
A new request can select a different eligible route.

### One reader per operation

[DocumentReader](../../crates/remote/src/reader.rs) binds a reader to its
request type. Consuming a `ReaderOperation` dispatches once. The shared
contract has no PC/SC dependency, so a phone-only build uses the same
document verification and assembly path.

```mermaid
flowchart TD
    Registry["DocumentRegistry · resolve action and evidence"] --> Bind["Bind request to selected reader"]
    Bind --> Auth["Browser authentication"]
    Bind --> Doc["Document signing"]
    Bind --> Maintenance["Local maintenance"]
    Maintenance --> Select["Check selected insertion inside transaction"]
    Select --> Contact["Contact · match chip serial"]
    Select --> NFC["NFC · establish selected PACE channel"]
    Contact --> Change["Check activation state, card lengths and retry floors"]
    NFC --> Change
    Change --> End["Apply selected changes and reset"]
    Bind --> SCS["SCS · direct request or transaction"]
    SCS --> Backend["Check agreement, source and selected leaf"]
    Backend --> SCSVerify["Verify exact request and encode SCS reply"]
    Auth --> Guard["Check source, session and key"]
    Guard --> IO["Release lock and dispatch once"]
    IO --> Recheck{"Same selection?"}
    Recheck -->|Yes| Reply["Return signature under session lock"]
    Recheck -->|No| Drop["Discard response"]
    Doc --> Local["Local signing reader · selected slot and PIN source"]
    Doc --> Phone["Phone signing reader · approved nonempty batch"]
    Local --> Verify["Verify signature against signed data and parsed leaf"]
    Phone --> Verify
    Verify --> Finish["Assemble only verified documents"]
```

Local authentication requires the exact insertion that published the
token. The phone uses a continuous offer and its consent context. A
failed source check ends the operation without retrying on another reader.

For document signing the local reader rechecks the card in the PIN
transaction. The phone reader accepts a nonempty batch and keeps each
answer with the document it verified. No output is written before all
answers verify. [VerifiedSignature](../../crates/cms/src/verified.rs)
retains its certificate and algorithm-specific signature value through
assembly. Signer and timestamp paths start with parsed certificates.

The [SCS reader](../../crates/scs/src/reader.rs) binds a direct request,
handshake, transaction signature or detached CMS plan to the platform
backend. Transaction requests take their purpose, origin and leaf
fingerprint from the agreement. The CMS plan binds the consent digest
to the signed attributes. The card signs the DER attributes. The selected leaf
determines the key algorithm. The backend receives a borrowed signing
message, role, origin and parsed leaf. It must confirm that leaf in the
transaction before spending a credential. The reader verifies each raw
response against that key and message before encoding a response.
[Paired SCS](scs-over-rapp.md) specifies how a phone selection fits
this contract and which operations still require protocol support.

### Activation and PIN maintenance

The [maintenance reader](../../crates/card-ops/src/pin/reader.rs)
takes only local selections. Contact discovery retains an immutable
snapshot and the original insertion. A read-only gate checks the
insertion and chip serial before prompting. A mutation checks the event
count again inside one exclusive transaction. The contact path checks
the full chip serial before changes. NFC selection retains its original
insertion and uses the selected CAN or organizational PACE path.
Call `select_contactless` before collecting credentials. The selection holds
a shared connection across entry and consumes it for the transaction.
A reader reconnect cannot substitute a new handle with a recycled count. Displayed contact
operations use the original snapshot. They never rediscover a card by serial.
Within a card-ops process, dispatch retires all pending maintenance prompts
for the reader, even if the outcome is uncertain. Start a new selection
before collecting another entry. This does not coordinate other processes.

An activation entry moves from `UnvalidatedSecret` to `ActivationInput`
and then to the card's `ActivationCode`. One transaction owns the code
through both requested slots. Both entries must fit before the first
write. A failed first write stops the batch. The second slot requires
fresh insertion, chip and activation evidence. `PartialActivation` reports
a confirmed PIN 1 change when the second check or command fails.
If the final reset fails, `ActivationCleanup` preserves only the slots
the card confirmed. No reader retries an uncertain write.

The PKCS#11 PIN change reader requires the insertion that
published the token. An entry captured before reading either PIN becomes
stale if another change finishes before session lookup resolves the reader.
It joins the same prompt generation, drops held login
state before dispatch, clears any intervening login inside the reader lane and
checks the event count and chip or certificate inside the card transaction.
The default build enables accepted local profiles. The `pin-change` feature
widens admission for testing. A phone publication cannot enter this path.


### Browser authentication in PKCS#11

```mermaid
flowchart LR
    Init["C_SignInit · key and mechanism"] --> Use["C_Sign · resolve published key"]
    Use --> Sign["DocumentRegistry · authenticate_published"]
    Sign -->|stale| Retire["Refuse before dispatch"]
    Sign --> Local["PC/SC · CardSignInput"]
    Sign --> Phone["RAPP · SignatureRequest"]
    Cache["PIN1 cache per ReaderId"] --> Local
    Local --> Answer["AuthenticationSignature"]
    Phone --> Answer
    Answer --> Guard{"Same session and key generation?"}
    Guard -->|yes| Output["Copy to caller"]
    Guard -->|no| Discard["Discard"]
```

[Reader selection](../../crates/pkcs11/src/api/sign/reader.rs) binds a
single operation to the selected source. Size queries and short buffers
leave it pending. Only the local reader can use the PIN cache.
It checks the selected session and login generation after obtaining
the reader lane and under the PIN checkout lock. The phone
reader checks the pairing, display context and key before sending a request
and again before returning the answer. These checks compare the live
offer with the selected source and the latest discovery state. A sign
can withdraw its own source on a mismatch. It cannot publish a replacement
or undo a newer observation. The host confirms the certificate
and verifies the RAPP response.

Both paths return a signature for the requested scheme. Construction
checks the width and rejects zero RSA values and zero ECDSA components.
The module releases its lock during reader I/O, then holds it from the
final session and key check through delivery. Reusing the same numeric
handles after reinitialization cannot revive an earlier operation.

## Scan results belong to the workflow

A scanner can be available before a tap identifies a document. The
workflow can start a scan without adding a placeholder to the registry.
The device with the chip collects any required CAN and owns the NFC
session. For a remote travel read the unlocked foreground phone checks
the paired grant and selected source. It uses local access silently or
asks for a missing CAN. Only the requested fields return to the peer.

The holder can inspect the result after the NFC session closes. The
workflow clears the in-memory result on dismissal or loss of app activity.
A phone offer's grace period never extends the lifetime of scan data.

### Local passport and identity card images

On Android NFC with extended APDU support, `read_foreground_document`
uses the current CAN channel. The caller chooses the workflow before
selecting the travel application. Core checks DG1 against EF.SOD and
validates the machine-readable zone before considering images.

| Workflow | Android precondition | Required DG1 fields for images |
|---|---|---|
| `ForegroundDocument::Passport` | An explicit local scan found no eID application. | FIN issuing state, TD3 layout and a code starting with P. |
| `ForegroundDocument::IdentityCard` | The holder opened the selected card's travel details. The authentication leaf read on this channel matches that card's fingerprint. | FIN issuing state, TD1 layout and a code starting with I, including I and ID. |

The reader guards every exchange against a stale scan and discards the
session at completion. Opening the identity card for login alone leaves
its travel data untouched. Other readers and remote requests keep their
existing field selection.

The same EF.SOD supplies the inventory and hashes for the portrait (DG2)
and displayed signature (DG7), as defined by ICAO Doc 9303 Part 10
sections 4.6.2, 4.7.2 and 4.7.7.
Hash consistency alone establishes no signer trust.

The first progress update includes the basic document and retained image
headers. Once the encoded file lengths are known, the total stays fixed.
Each protected read adds at most 4,096 new bytes. The ISO/IEC 7816-4 case
4E command authenticates the two-octet expected length under BSI TR-03110-3
Annex F.3. Short tails use the ordinary protected reader.

| Unsafe action | Loss scenario | Constraint and feedback |
|---|---|---|
| Read images before identifying the document | An unrelated card discloses additional data | Require the selected workflow's precondition, matching checked DG1 fields and a listed group before selecting each image. |
| Treat transfer completion as image validation | An invalid image appears or is reused | Check the complete encoded group against its inventory hash and validate its image wrapper. Only retained groups contribute to `verified_bytes()` alongside DG1 and EF.SOD. Android applies a bounded decoder before display. |
| Treat an unread signature as absent | A later scan silently omits a provisioned signature | Check `signature_listed()` to distinguish inventory absence from read failure. |
| Continue after field loss or cancellation | A result outlives its document or scan | End transfers on channel failure. Keep previously checked fields only while the same foreground scan is live. Cancellation discards the result. |

See the [Apple platform mapping](https://github.com/refineid/apple/blob/main/Documentation/design/document-sources.md)
for window selection, PIN management and system integration.

### Workstation travel requester

Use the paired session on a worker thread. Call
`Requester::await_card_report` and offer the scanner in document
selection only while `Session::can_read_travel(scan)` is true. This checks
the profile grant and the requested capability in the current report.
Pass `None` for a standalone passport scan (`travel`). For an identity view,
pass `Some(fingerprint)` of the selected authentication leaf (`card_travel`).
Never substitute one for the other. The phone resolves that document in
its registry and checks `travel_access()` and current reader availability.
An NFC phone can offer standalone scans alongside an organizational
identity without making that identity a travel document.

Combine only the requested `TravelRequest` flags in a `u16`. For example,
`SURNAME | GIVEN_NAMES` selects the two name fields independently of the
document number and personal number. If local CAN entry is required, the phone
lists the selected fields alongside that field. A text-only result needs no image
chunks. Never include the raw machine-readable zone in a result.

For `TravelRequest::DETAILS` (4092), the Custodian sets
`RappTravelDocument.signature_available` to `Some(document.signature_listed())`
from the same checked eMRTD read. For every other selection it sets
`None`. The Requester hides the signature action when
`doc.fields().signature_available` is `Some(false)`. A listed DG7 still
requires the normal selection, approval and image checks.

The Windows adapter supplies the selected fingerprint, deadline and
foreground view in this example. The callback receives `None` on polls
and returns false to cancel the operation. Coalesce UI updates.

```rust
use refineid_rapp_requester::{
    engine::OperationOutcome,
    operations::{CardOperationResult, ProgressEvent, TravelRequest},
};

let fields = TravelRequest::PORTRAIT | TravelRequest::SIGNATURE;
let scan = TravelRequest::reconstruct(fields, selected_fingerprint)?;
let outcome = requester.read_travel_document(&mut session, scan, lifetime_ms, |event| {
    if let Some(ProgressEvent::TravelRead(counts)) = event {
        view.progress(counts.accepted(), counts.total());
    }
    view.is_current()
})?;
if let OperationOutcome::Completed(CardOperationResult::TravelDocument(doc)) = outcome {
    if view.is_current() {
        view.decode_and_present_together(doc.fields())?;
    }
}
```

[Core](../../crates/rapp-requester/src/engine/operations.rs) handles
consent progress, ordering, reassembly, cancellation and timeout. The
view verifies that it still owns the request on delivery. Decode all
images with a 4096-pixel limit per axis before displaying or copying
anything. A requested DG7 image, given names or personal number may
be absent. Report the phone's SOD hash checks as such. Do not infer issuer trust or personal identity from a scan.

See the [encrypted two-peer test](../../crates/rapp-requester/tests/loopback/operations.rs)
(`standalone_travel_scan_streams_only_after_consent`) and
[RAPP §9.4](../protocols/rapp-v26.12.29.md#94-consented-travel-read-under-firefineidcard-status)
for field selection, image formats and failure handling.
