# Certificate custody

Rules for storing certificates read from an eID card across all
platforms. Secrets are governed by [credential custody](credential-custody.md);
holder certificates are personal data and follow stricter rules than
public CA certificates.

## CA and root certificates: cached until expiry

Issuing CA and root certificates contain no personal data.

- Cache them in owner-only storage (per-user cache on Unix/Windows,
  Keychain on Apple, private app storage on Android) until they expire,
  then purge them.
- Admit a certificate only if it is an unexpired CA certificate (and,
  for a root, self-signed and the verified issuer of the accompanying
  issuing CA).
- Read CA certificates from the card only when the cache lacks an
  unexpired issuer for the chain at hand.
- Privileged processes (PAM, display managers, anything running as root)
  read from the card and write no cache.

## Holder certificates: memory only, no exception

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

## Card reads

- Read the authentication certificate once per presence and keep it in
  memory while that presence lasts.
- Always read the signing certificate directly from the card for each
  signature — never embed a cached copy.
