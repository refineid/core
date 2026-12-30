<!-- Copyright 2026 Petri Koistinen -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# From a document request to a card command

The holder chooses a document and an action. **DocumentRegistry resolves
where that action can run.** A browser can ask to authenticate with the
selected key without knowing which slot holds the card. A PIN change
can require a local reader without asking the UI to choose a transport.

This is the project design for [Core #88](https://github.com/refineid/core/issues/88).
[Document sources](document-sources.md) describes the implementation and
its current limits. The names below describe responsibilities in both
Rust and Swift. They do not prescribe identical public methods.

[SCS over RAPP](scs-over-rapp.md) applies the same model to the
Signature Creation Service. The browser device owns the transaction.
The selected reader owns credential entry and card access.

## Follow one request

```mermaid
flowchart TD
    Caller["App, browser bridge or OS callback"] -->|document and action| Registry["DocumentRegistry"]
    Registry -->|resolve selection| Doc["IdentityDocument · capability and readiness"]
    Doc -->|one eligible source| Reader["DocumentReader · bind one operation"]
    Reader -->|local| Local["LocalDocumentReader"]
    Reader --> Remote["RemoteDocumentReader"]
    Remote -->|RAPP request| Phone["Paired device · consent and local resolution"]
    Phone -->|on the paired device| Local
    Local --> Slot["SmartCardAdapter · slot and current CardInsertion"]
    Slot --> Tx["Card transaction · selected application"]
    Tx -->|CommandApdu| Transport["CardTransport"]
    Transport --> Card["Card"]
```

Follow the left branch on the workstation. On the right, **execution
continues on the paired device**. Its local reader talks to its own
card. RAPP carries the operation, its authorization context and permitted
result. A reader never forwards APDUs over RAPP.

The arrows show decisions. [Object ownership](document-sources.md#shared-model)
is a separate view. A runtime has one logical entry point for document
questions. This requires neither a
machine-wide service nor a full reader scan per query. Readers report
changes to the registry. A workflow keeps its own selection. The
registry can return a bound operation and release its lock before user
interaction or I/O. It has no reason to receive a PIN.

For example, a public read uses
[DocumentSession](../../crates/pcsc/src/transport.rs) to hold file
selection and reading in one transaction. Its channel rejects credential
commands. With an explicitly enrolled personal CAN, the reader can open
a protected NFC channel for these reads. The local adapter owns CAN
custody and the registry retains only the resulting public evidence.
The application interprets the card's status and refines the
response before returning it to the caller. A
[ReaderOperation](../../crates/remote/src/reader.rs) binds a request to
one reader and consumes it on dispatch.

## What survives a change of reader?

| Question | Evidence | Lifetime |
|---|---|---|
| Which issued document? | A profile-defined document identifier, scoped by issuing authority and scheme where necessary | The issuance, independent of how it is reached |
| Which key? | A validated certificate and its role and key profile | That credential, which can change independently of the holder |
| Where is it reachable? | A slot with a particular insertion, or a confirmed phone offer | Continuous observation of that source |
| What may happen now? | A bound request for that document, role, source and approval context | One operation |

Use a globally unambiguous document identity **when the profile supplies
the evidence**. Keep the issuer's scope in the type. A person's identifier
can cover several documents. A certificate serial identifies a certificate
within its issuer. An ATR, chip serial, slot, pairing or OS container
cannot substitute for the document identifier across profiles.

Discovery can precede identification. Keep uncertain observations separate.
For example, an NFC passport can offer a travel read before access to its
identity data. It requires no invented authentication certificate. A phone
offering one key proves only what its authenticated offer establishes.
Never add a tracking identifier to RAPP to fill a gap in discovery.

In Rust, the [registry](../../crates/card-ops/src/document/registry.rs)
groups local observations by document kind and parsed authentication leaf.
[DocumentSources](../../crates/card-ops/src/document.rs) holds local
insertions or a confirmed remote offer. This evidence supports the current
catalog. It does not establish a universal document number. Withdrawal
of the last source removes the entry and clears its selection. A stable
identifier gives no permission to retain a holder certificate.

## Resolve late, dispatch once

1. **Apply policy across the catalog.** Any local card suspends phone
   use, even for another document. An unknown inventory cannot prove
   absence. A busy reader is no reason to try the phone. See
   [RAPP transport hierarchy §5.2](../protocols/rapp-transport-and-discovery-hierarchy.md#52-remote-use-is-the-pairing).
2. **Answer for one source.** Capabilities describe what the profile
   supports. Lifecycle describes setup. Readiness answers whether that
   source can perform this action now. Never combine one reader's
   certificate with another's activation state or available attempts.
3. **Bind at the point of use.** A new request can use another eligible
   route to the same proven document. A platform request that already
   names a key or insertion constrains that choice. Before prompting,
   bind the source and request. Keep the holder's approval with the
   exact operation, including the selected key and content to sign.
4. **Check continuity around I/O.** Recheck before spending an attempt
   and before publishing a result. Discard a stale result. Discovery
   can start a fresh public read from the beginning. Never splice reads
   across insertions, transfer a prompt or replay a credential or signature
   request on a replacement route. A lost reply after dispatch can leave
   the outcome unknown. Report that uncertainty and inspect state with
   read-only operations where possible.

For example, moving the same card from contact to NFC can leave the
holder with the same document choice if another verified source remains.
A PIN change prompt opened on the old insertion expires. Returning the
card to the original slot cannot revive that prompt. A fresh operation
uses the access method required by the new source.

## Refinement types carry the evidence

Each boundary establishes a fact that the next layer uses directly.
The [refinement rules](../policy/refinement-types.md) apply equally to
Rust and Swift.

| Boundary | What the next layer receives | What remains to check |
|---|---|---|
| Card or RAPP input | Parsed certificate fields and algorithm-specific public key | Requested role, applicable trust policy and live source |
| Discovery | A source observation with capability, lifecycle and readiness evidence | Whether that observation is still current |
| Local maintenance | A local selection and a role-specific credential under local custody | Current insertion, activation state and retry floor before use |
| RAPP dispatch | A supported, credential-free request with its authorization context | Active offer and the custodian's decision |
| Document signing | A signature verified against the selected certificate and signed data | Whether the complete result still belongs to the caller |

Parse untrusted input once, reject invalid combinations and retain the
checked fields. Derive wire encodings at the boundary that needs them.
Test lossless reconstruction there. A wrapper around `Vec<u8>` or
Swift `Data` does not establish those facts. The same applies to a
second copy of DER kept beside a parsed certificate. Rechecking **live
state** after a card event is essential. Encoding and reparsing the same
certificate cannot establish that the card is still present.

For example, Rust's `AuthenticationLeaf` records what was read. Only a
ready observation can produce an `AuthenticationCertificate` for
publication. Keep that distinction through the OS adapter. A function
that accepts any parsed certificate and a Boolean lets callers pair the
wrong card with a successful check.

Keep local and remote request types distinct. Activation, PIN change and
PUK recovery require local access. PIN1, PIN2, PUK, activation codes and
CAN stay on the device operating the card. A phone collects any required
credential there. A requester has no field for it. The
[credential rules](../security/credential-custody.md) govern each use.

## Read only what the action needs

On a supported citizen card, `Pkcs15Ops::read_selected_token_serial`
requires an already selected PKCS#15 application on the caller's channel.
It selects the direct child EF.5032 and reads from offset zero once.
The 32-byte window covered the complete serial on the measured card.
It limits the transfer, never the number of serial bytes compared.
The parser checks the declared SEQUENCE length, unsigned version and
nonempty serial inside both the sequence and the received bytes. An
explicit end of file cannot contradict the declared length. A selection
refusal, invalid field or incomplete serial ends the request. Do not retry
another file selection or use a partial serial.

Contactless inspection uses this read for supported FINEID citizen
profiles. It still obtains the live evidence for credential and certificate
decisions. Use the complete `read_token_info` for descriptions and
other layouts. Restore the application after visiting another directory.
The full and bounded reads are alternatives for different consumers.

The regression tests in `pkcs15/tests/card_reads/token_and_auth_objects.rs`
compare the short and full results and check selection refusal, truncation,
reordered fields and different octets with the same rendering. The
[Apple timeline](https://github.com/refineid/apple/issues/138) records the
iPhone measurements. Those timings do not predict another transport.
For like-for-like measurements see the [NFC timing format](nfc-timings.md).

An authentication query needs the authentication key and its readiness,
including the required activation checks for both PINs on FINEID. It
does not require the qualified-signing certificate. Defer that read until
a consumer actually asks for signing information. Unknown signing
capability stays unknown. Never infer the signing key from the
authentication key. Read the signing certificate from the card for
each signature under [certificate custody](../security/certificate-custody.md).

## Compare the two implementations

Core owns the shared design, policies, protocol and conformance vectors.
Platform repositories explain their adapters, UI and OS constraints.
The [Apple model and UML](https://github.com/refineid/apple/blob/main/Documentation/design/identity-document-architecture.md)
describe the independent Swift implementation alongside the Rust model.
Compare observable decisions and RAPP messages using the
[two implementations](two-implementations.md) and the same synthetic
inputs. These are review cases, not a hardware test report.

| Scenario | Expected observation in both implementations |
|---|---|
| Two cards of one holder, one dual-interface reader | Distinct documents. Removing one preserves the other. |
| Readable FINEID certificate, activation incomplete | Local setup remains available where permitted. No browser identity. |
| Phone offer followed by local insertion during discovery | The late phone answer cannot repopulate the catalog. |
| Card returns to the same slot during a pending PIN change | No credential command from the stale prompt. |
| Reply lost after a write | No second write. Surface the uncertain outcome. |
| Authentication requested before signing metadata | No signing certificate read solely for authentication. |
| Rust requester and Swift custodian, then roles reversed where supported | Same protocol decisions and vector results. Credentials stay with the custodian. |

## Local authentication through a platform provider

A PKCS#11 host may register one local key provider before handing out
the function table. Discovery chooses the authentication path once per
admitted token. The same choice controls login, visibility of the private
key object and dispatch. A platform token uses the protected authentication
path. An explicit login carries no PIN and grants no signing capability.
PIN maintenance remains a separate operation on supported contact cards.

The registry binds the selected insertion and authentication certificate
to a reader operation. Core validates the mechanism and prehash before
dispatch. The provider must match the reader and leaf before prompting.
Sign once outside the module lock. Recheck the session, insertion and key
generation before delivering the result. A cancellation, stale selection
or provider failure ends the operation. Never retry with a different
reader, a host password or a phone.

Citizen NFC uses local enrollment only. Core opens PACE in each public
read transaction, checks the protected chip and current readiness and
resolves issuers separately. A phone and a platform key remain different
sources. A host without a provider retains direct local login.
