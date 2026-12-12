# Card Access Number (CAN) Custody Policy

Contract for every crate, platform adapter, and UI handling a Card Access
Number (CAN) or PACE password. See also [credential-custody.md](credential-custody.md)
and [certificate-custody.md](certificate-custody.md).

## Card types and sensitivity

PACE password semantics differ fundamentally between Finnish citizen cards and
Finnish organizational cards:

| Card product | PACE password | Sensitivity | Persistent storage |
| --- | --- | --- | --- |
| FINEID citizen (personal) card | 6-digit CAN printed on the card (ICAO Doc 9303 Part 5 §3.2.3) | Physical presence proof against radio-range eavesdroppers | Permitted **only** in OS device-only, non-backed-up, non-synced secret storage (Windows Credential Manager local enterprise/machine-protected credential, Android Keystore, Apple Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), keyed by chip identity once verified |
| FINEID organizational card | PIN 1 or PIN 2 (FINEID S1 v4.0, organizational cards, §2.1; FINEID S4-2 v4.0 §§4.2, 6) | **PIN-grade secret** | **Prohibited.** Must never be persisted to disk, keystore, Keychain, Credential Manager, preferences, or logs |
| Unknown card type (before card inspection proves personal) | Treated as sensitive by default | Treated as non-storable | **Prohibited** until proven to be a personal card |

## Type-level enforcement

In `refineid-pace`, `Can<K>` carries the card type as a type parameter:

- `Can` (defaulting to `Can<UnknownCan>`): reconstructed at an input border
  before card identity is proven; usable for PACE handshakes, **never**
  accepted by storage APIs.
- `Can<Personal>`: produced only after proving the card is a personal (citizen)
  card (`Can::classify_as_personal`). Platform credential storage APIs accept
  only `Can<Personal>`, making storage of an organizational or unclassified CAN
  a compile-time error.
- `Can<Organisation>`: marks an organizational-card context where the PACE
  password is PIN-grade (`Pin1` / `Pin2` in `refineid-auth`); never accepted by
  storage APIs.

## Storage key hygiene

When a platform stores a `Can<Personal>`:

1. Key the stored entry by a stable per-card identifier (such as the card's
   chip serial read after PACE succeeds) rather than solely by ATR, which is
   identical across cards of the same batch.
2. Never store a CAN before verifying that the card is a personal card (not an
   organizational card).
3. Never display a stored CAN back to the user, log its digits or length, or
   transmit it over any network or export.
4. Provide an explicit forget/clear path on card removal or user request, and
   purge any legacy ATR-keyed entries that could have been written for an
   organizational card.
