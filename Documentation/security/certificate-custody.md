# Certificate custody

Rules for handling certificates and trust anchors across all RefineID
platforms. Secrets are governed by [credential custody](credential-custody.md);
holder certificates are personal data and follow stricter rules than
public trust lists.

## Trust anchors: EU Trusted Lists only

Trust originates from one source across all platforms: the European
Commission List of Trusted Lists (LOTL), bootstrapped from the pinned
EU Official Journal signing certificates and updated dynamically
through bounded ETSI TS 119 612 pivot LOTL chains.

- Cache the signed EU trusted list XMLs (LOTL, verified pivots, and
  national lists) in owner-only per-user storage (`trusted-lists/`).
- Re-verify every cached signature from scratch on load, enforce
  monotonic `TSLSequenceNumber` rollback protection on refresh, and
  withhold trust anchors from any list past its `NextUpdate`.
- Never bundle national CA or root certificates in application
  resources; only the pinned EU Official Journal LOTL signers are
  shipped.
- Never persist CA or root certificates read from a smart card to disk
  or Keychain. On-card CA certificates may be held in memory for the
  current card presence for TLS chain building, and never receive
  delegator trust unless they match an active, unexpired `CA/QC` entry
  in the verified EU Trusted List cache.
- Privileged processes (PAM, display managers, anything running as
  root) ignore environment-derived cache paths and write no cache.

## Network privacy

- Card insertion, authentication, and PKCS#11 operations perform zero
  network I/O — PKCS#11 reads the EU Trusted List cache strictly
  offline.
- Refresh the EU Trusted Lists on a periodic schedule in bulk rather
  than on card presence or per-country card lookups, so network
  traffic does not broadcast when or which identity card is in use on
  the device.

## Reader and Requester certificates

Authentication and qualified signature certificates carry the holder's
personal identity.

- Hold them in memory only while the card is in a reader or the paired
  phone is reachable.
- Drop them when the card leaves, the phone becomes unreachable or its
  RAPP session grace ends, or the process exits.
- Never write holder certificates to disk, Keychain, pairing records, or
  any persistent cache — a retained certificate advertises an identity
  nobody can use.
- When a browser queries a PKCS#11 token before a paired phone has
  reported its certificate, wake the phone and wait a bounded time
  rather than serving a stored copy.

## Registered NFC identities on the Custodian

An unlocked phone may serve the selected personal NFC identity while
its registration lasts (RAPP v26.12.27 §§8.4 and 9.2). Keep its holder
leaves with their roles and the full chip serial from a single protected
setup session in device-local secure storage. Refresh or remove the
binding as one generation. Remove it when the holder forgets the card.
Never put this record in a pairing or export the serial to a Requester.

A stored identity can supply discovery and the exact authentication
leaf for the live check in §9.2. It grants no PIN authority. Check the
live card and verify the resulting signature under the selected key.
Signing eligibility and document authorization remain separate.

For a supported serial comparison, bind the complete serial octets to
the exact setup leaf, profile and registration generation. Keep the
octets inside that protected record. Compare the entire fresh
[`TokenSerial`](../architecture/document-sources.md#which-serial-identifies-the-chip)
on the selected channel. A changed source, malformed field, refused
read or mismatch ends the request. A stored name or registration
cannot establish live activation, remaining attempts or key possession.

## Card reads

- Read the authentication certificate once per presence and keep it in
  memory while that presence lasts.
- Always read the signing certificate directly from the card for each
  signature — never embed a cached copy.
