<!-- Copyright 2026 Petri Koistinen -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Signature Creation Service with a paired reader

**Design boundary.** A website calls the Signature Creation Service
(SCS) on the device running the browser. The holder can select a
certificate backed by a local card or, when supported, a paired phone.
Only the selected card operation crosses RAPP. The website sees the
same SCS response in either case.

**Current support.** macOS, Windows and Unix have local SCS backends.
iPadOS has no SCS host. [RAPP §9](../protocols/rapp-v26.12.29.md)
defines no SCS action. A paired login over TLS or Web eID therefore
does not establish SCS support. Keep the paired route unavailable
until both implementations enforce the contract below. This design
allocates no action, grant, field or wire version.

## Follow one request

```mermaid
flowchart TD
    Site["Website"] --> Host["Browser device · local SCS host"]
    Host --> Parse["SCS dispatcher · validate origin, operation and selector"]
    Parse --> Registry["DocumentRegistry · resolve eligible sources"]
    Registry --> Bind["Certificate choice · bind one source and role"]
    Bind --> Local["Local reader · local credential"]
    Bind --> Remote["RAPP requester · bound SCS operation"]
    Remote --> Phone["Paired phone · check operation and live card"]
    Phone --> Card["Phone reader · phone credential"]
    Local --> Verify["SCS reader · recheck selection and verify exact signature"]
    Card -->|signature via RAPP| Verify
    Verify --> Host
```

1. The host owns loopback TLS, HTTP limits, CORS and the browser
   connection. Preflight and version queries end there without reader
   discovery, credential prompts or a phone wake. The local SCS switch
   and permission to use a paired device are independent.
2. The [dispatcher](../../crates/scs/src/dispatcher.rs) accepts direct
   JSON or a JWT transaction at `POST /sign`. Validate the HTTPS
   Origin, request form, selector and supported algorithms before
   prompting. Treat Origin as a claim from the requester. Show its
   complete value and the certificate choice for each signature request
   ([DVV SCS 1.3, §§2.1, 2.6–2.7](https://dvv.fi/documents/16079645/17324992/DVV-SCS_HTML5-and-Digital-Signatures-1.3.pdf/9e24ff1d-7bfc-5d09-fc4a-d38f04356f01)).
3. Resolve the requested role through the [document registry](document-sources.md).
   Reject mixed usages. Authentication uses the authentication leaf.
   Only a qualified request can resolve an on-demand signing leaf.
   An authentication offer alone cannot authorize PIN 2. An inactive
   card, a passport, a blocked role or an unconfirmed phone offer cannot
   supply the requested key. Prefer an eligible local reader for the
   same identity before selection. Never substitute a different identity.
4. Bind the selected source, role and exact leaf fingerprint before
   dispatch. A local binding identifies the insertion. A phone binding
   identifies the authenticated pair, session and continuous document
   offer, including its authentication fingerprint. For signing, bind
   the qualified leaf to that offer too. Keep local generations private.
5. The [SCS reader](../../crates/scs/src/reader.rs) constructs a
   [SignRequest](../../crates/scs/src/backend.rs) with the selected
   leaf, operation, purpose, origin, algorithm, message and consent
   digest. Dispatch once through a backend bound to that selection.
   The paired backend has no local PIN callback. The phone resolves
   only an eligible local source, checks the grant, live key, retry
   floor and operation before credential use, and never forwards to
   another phone.
6. Accept one authenticated completion for the live session and
   outstanding RAPP `operation_id` (§§7.2 and 8.1). Reject stale or
   duplicate completions before decoding a signature. Recheck the
   binding after I/O. Pass the raw signature through
   `SignRequest::verify` and return only the `VerifiedReply` for that
   outstanding request. Verification proves the signature matches,
   even when two requests have identical inputs. It cannot establish
   which exchange returned it. The browser device encodes the chain, JWT or
   CMS result and the SCS outcome. A remote success status alone
   cannot release a signature.

## Preserve the meaning of the signature

| Core operation | Key on the signing device | What the paired reader must check |
| --- | --- | --- |
| `AuthenticationChallenge` | Authentication, PIN 1 | Validate the actual [direct challenge](../../crates/scs/src/challenge.rs) against Origin. In a transaction, bind `origin;nonce;serverKey` to the [agreed server key](../../crates/scs/src/execution.rs). Reject an arbitrary authentication digest. |
| `BeginHandshake` | Role selected by the request, PIN 1 or PIN 2 | Recognize the [SCS response JWT](../../crates/scs/src/begin.rs), its selected certificate and agreement context. Sign its exact JWS signing input. This signature does not approve the subsequent payload. |
| `Document` | Qualified, PIN 2 | Bind the payload digest, hash algorithm and reported Origin to the qualified key. Show the real operation without inventing a filename. |
| `CmsPades` | Qualified, PIN 2 | Bind the document digest shown to the holder to the message digest in the DER signed attributes and the selected certificate. Sign the attributes. Verify against those same bytes before CMS assembly. |

Keep HTTP requests, full documents, agreement secrets and response
assembly on the browser device. The protocol needs enough structured
evidence for the phone to validate the operation independently.
A TLS requester label, the Web eID challenge construction and a
document name plus one digest each lose required SCS context.
Do not tunnel SCS over those actions, a generic signing primitive,
APDUs or a network listener on the phone. Do not extend existing
silent login or batch authorization to SCS. PIN 1, PIN 2, PUK, CAN
and activation codes stay on the device with the reader, outside
every network message, error and log.

## Lifetime and ownership

The existing `SignRequest` alone cannot distinguish every direct
operation from execute or expose the agreed server key. The paired
contract also needs typed phase and public agreement evidence from
the validated SCS transaction. The response JWT alone omits the
service's public key. At begin the phone must check the service's
signed begin evidence, selector and public server key against the
request context, and check the response signing input. Keep a
single-use record of the verified begin on the phone, scoped to the
pair, session, offer, leaf, role, reported origin, public agreement
keys and deadline. Correlate execute with that exact begin and consume
the record before credential use. Never reconstruct it from execute
or treat execute as a direct request. Each phase has a fresh RAPP
operation ID. Reject a missing, replayed or mismatched binding.

The [transaction manager](../../crates/scs/src/transaction.rs) owns
admission, expiry and single use. Store the source binding alongside
the agreement established by a verified begin response. Execute must
consume that agreement and match its origin, server key, purpose,
source and leaf. A different route with the identical certificate is
still a different selection. Expire both bindings with the agreement,
including when no further request arrives.
Never hold a registry lock or card transaction across the two calls.

Cancellation, timeout, withdrawal, change of insertion or offer,
unpairing, session loss or requester lock ends the affected operation.
On phone lock follow [credential custody](../security/credential-custody.md#locked-phone-serves-nothing).
Send `waiting_for_unlock`, start no credential command and let a command
already sent finish normally. Resume on unlock only if the binding
and deadlines still hold. Cancellation and expiry still apply. Discard
late replies. A transport failure after dispatch can leave the card
outcome unknown. Never retry automatically, reprompt locally, claim
that no signature was made or switch readers. A new request resolves
afresh. An unrelated queue of documents stays intact.

Core owns the SCS rules and typed reader contract. The Rust requester
adapter belongs above `refineid-scs` and `refineid-rapp-requester` so
the SCS parser stays independent of PC/SC, pairing storage and UI.
Unix and Windows provide the host and source lifetime. Swift implements
the same contract independently. Android and iPhone own the phone
checks and credential UI. A protocol change requires the owner's stamp
decision and shared positive and negative vectors for both implementations.
Use the exact RAPP revision with no compatibility path.

## Acceptance checks

| Test | Observable result |
| --- | --- |
| SCS disabled, version, preflight, invalid origin, mixed selector or unsupported peer | No card command or phone prompt. A version mismatch uses the update guidance. |
| Direct login and qualified signing with synthetic local and paired readers | One choice, correct origin, one selected reader, only the matching role and a signature verified with the selected leaf. |
| Begin and execute for each role, including detached CMS | Separate operation checks. Changing the server key, origin, attributes, document digest or role fails before credential use on the phone. |
| Remove and reinsert, swap phone, switch to USB, lock the requester or revoke between calls | No surviving agreement, credential use on a replacement reader or fallback. Replaying execute fails. |
| Lock the phone before a prompt, then unlock before or after expiry | Wait without credential use. Resume only a live request. |
| Repeat identical inputs and inject the first completion during the second request | The session and operation check rejects the old completion even though its signature verifies. |
| Cancel on the phone, disconnect after dispatch, replay a reply or return a wrong-key signature | No success response, automatic retry or second prompt. A new request can start cleanly. |
| Decode both peers' synthetic request, response and error fixtures | Only the intended fields cross RAPP. No credential, PIN callback, arbitrary document bytes or agreement secret. |

Prove the routes first with scripted readers and an encrypted
two-peer test. Exercise each supported host with a real browser
and both phone platforms before claiming paired SCS support.
