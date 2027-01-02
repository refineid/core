# Credential custody

Contract for all code handling PIN1, PIN2, PUK, CAN or an activation code
(activation PIN).
See also [security-and-usability-balance.md](security-and-usability-balance.md).

## Keep credentials on the device reading the card

In production, none of these five credentials may cross any network.
This includes encrypted connections and paired devices. Keep credentials
out of requests, responses, errors, diagnostics and forwarded card commands.

When a Mac or iPad requests travel details from an iPhone or Android
phone, only the phone may ask for the CAN or reuse a locally held CAN.
It reads the document locally and returns only the approved fields.
Losing the connection must never trigger a CAN prompt on the requester.
A local CAN prompt requires a separate read of a document present on
that device.

The custody rules below are settled product decisions (not open to
re-litigation in reviews). Non-negotiable: **no PIN is ever written to
any store that survives the process, a device restart, card removal, or
RAPP identity removal.** (An OS-reaped process component such as macOS
CryptoTokenKit extension memory is process memory, not storage.)

## Removing RefineID

A full uninstall ends custody for that installation. Reinstallation starts
empty even if the same card stays in the reader. Updates and OS offloads
that preserve app data retain the installation. The session-specific rules
below still govern lock, removal and expiry.

- Remove RefineID credentials, identities, portraits, handwritten signatures,
  certificate copies, RAPP keys and pairings, pending requests, settings,
  diagnostics, temporary documents and private trust caches. Remove the
  installation's token, browser, service and registry registrations.
  Invalidate sessions and in-flight work in surviving extensions and
  services. A late reply cannot restore a credential or authorize a new
  installation.
- Keep signed files, original inputs, saved drafts and explicit exports in
  user-controlled storage outside the app container. Never delete these,
  an output directory, shared keychains, system trust stores or unrelated
  credentials. Delete only the app's own entries in shared stores.
- Exclude custody state from backup, migration and sync. Use storage the OS
  removes with the app or a guaranteed uninstall handler. If a record can
  survive removal, including when no handler runs, protect it with a random
  installation secret that is itself excluded from restoration and destroyed
  on uninstall. Surviving metadata must be anonymous. If the platform cannot
  guarantee this, keep the data in memory only. Purge inaccessible records
  before first use by any component. A locked store or transient read failure
  is never proof of a new installation.
  See [Apple's Keychain deletion guidance](https://developer.apple.com/forums/thread/36442).
- Preserve trust-list rollback protection for every remaining installation.
  Remove shared per-user history only with its last owner. Without that
  history, bootstrap trust under [certificate custody](certificate-custody.md)
  and verify signatures and freshness before use.

Test with synthetic data. After an update, verify that registrations, pairings
and rollback protection still work. Uninstall with a card present and a request
pending. Inspect every store, then reinstall and test extensions before setup.
Check that old sessions, late replies, backups and device transfers cannot
restore access. Verify that a signed file and an unrelated credential survive
byte for byte. Distinguish physical deletion from inaccessible OS residue.

## FINEID activation before PIN use

A previously spent retry is possible even on a factory card. Treating a
counter of four as proof of activation would let a stale prompt or a held
PIN spend another retry and could lock the card. The same risk exists
when only one PIN has been set.

- Check **both** PINs on the current insertion before offering a local
  authentication identity, presenting either PIN, or changing a PIN.
  A factory flag on either PIN limits eID use to explicit activation.
  Credential primitives repeat the check independently of discovery and
  pre-prompt checks, including when using directory-derived parameters.
- Under FINEID S4-1 §4.6.2 both changed flags must confirm setup. Neither
  a readable certificate nor a full, reduced, or verified retry state proves
  that an unreadable flag has changed. Refuse when issuance is unknown.
- Only §4.6.1 cards without readable flags can use the blocked-at-issuance
  rule. For ordinary use, require a credible nonblocked state for each
  such PIN. A PUK reset on this profile is also the activation operation,
  so recovery of a blocked target remains available. A reset of a usable
  PIN requires a configured sibling. A known unchanged flag still requires
  the explicit activation flow.
- Organization PIN-PACE checks the other PIN first with `MSE:Set AT`,
  then the intended PIN. A blocked PIN stops before the first
  `GENERAL AUTHENTICATE`. PUK activation and recovery remain separate.
- Activation rechecks the target and applies the presenting credential's
  retry floor. It must never try the issuance code on a configured PIN.
  CAN/MRZ access to eMRTD and EstEID first-use rules are independent.

Regression tests use synthetic cards and assert that no credential command
is transmitted on refusal. On a real unactivated card use read-only probes
and compare both counters before and after discovery. Never test refusal
by submitting a real or invented PIN to that card.

## Reader selection and mutation hazards

The [reader model](../architecture/document-sources.md#activation-and-pin-maintenance)
separates the evidence used to prompt from authority to write. A pending
prompt may outlive the card or a previous operation. Changes use only the
local selection that opened the workflow. The table records the control
actions and feedback for these hazards.

| Unsafe control action | Loss scenario | Constraint and feedback |
|---|---|---|
| Use a prompt after a card event | A replacement card receives an unrelated credential and loses a retry | Refuse a changed event counter in the transaction. Recheck contact serials. Keep phone offers outside maintenance dispatch. |
| Reuse a competing prompt after a PIN change | A stale credential consumes a retry | Capture before entry. Retire sibling prompts on dispatch in the same card-ops process. |
| Continue a failed activation | A second command spends another attempt or updates a different card | Check both entries and targeted floors first. Require success and confirm the card again before the second write. Surface the first refusal or confirmed partial change. |
| Retry a PIN change after losing the reply | A successful write makes the original credential stale | Dispatch once. Drop the PKCS#11 login before the write and leave the outcome uncertain on transport failure. |
| Publish a signature with a replacement certificate | The response attributes a signature to the wrong key | Bind consent and the selected certificate to the platform request. Verify the signed message under that certificate before assembly. |

## Retry floor (never spend the last try)

The floor applies to operations admitted by the activation check.
RefineID never spends a credential's last try, regardless of card
profile (FINEID 5-try or Estonian eID 3-try). Before any command that
can spend a PIN1, PIN2, PUK, or activation-code try (`VERIFY`,
`CHANGE REFERENCE DATA`, `RESET RETRY COUNTER`, org-card PUK `VERIFY`,
or PACE with PIN/PUK), `refineid-auth` (`check_retry_floor_with_scheme`)
probes the card's tries left without spending one:

- **Refused:** 1 try left (the last attempt — for PIN1, PIN2, PUK, and
  activation code alike), or any unreadable count (missing counter,
  count above the card profile's retry limit — 5 on FINEID, 3 on
  Estonian eID — or PUK reported verified with no remaining count). Send
  nothing; report credential and tries left only (RAPP returns
  `retry_floor`, RAPP v26.12.29 §10.2).
- **Sent:** 2 or more tries left (within the profile's limit); PIN1/PIN2
  verified in current security context; or 0 tries left / blocked (the
  card answers without spending a try, preserving card-allowed
  recovery).
- **PUK recovery:** when recovery applies, allowed at any PIN1/PIN2 counter (0, blocked, 1, or
  higher) and gated solely by the PUK's own counter — only the last PUK
  try (or an unreadable PUK counter) is refused. Over PACE, `MSE:Set AT`
  supplies the initial counter and each refusal lowers the channel's
  tracked count ([PACE](../reference/pace.md)).

## PIN2: per signature or batch

Per FINEID S4-1 v4.2 §§4.1, 8.1.7, PIN2 is entered manually for each
qualified signature or once for a batch the holder sees whole (RAPP
v26.12.29 §9.3), carried only through that batch, and destroyed at its
end. Never held between operations. Reconstructed as `Pin2`, consumed at
most once, and zeroized on every path (on org cards, PACE with PIN2
unlocks one qualified signature without a separate `VERIFY`).

## Web eID authentication

RAPP v26.12.29 §§9.2 and 11 allow the same authenticated pairing to
use a held PIN1 silently for TLS and Web eID across sites. The phone
validates each Web eID origin, nonce hash, digest and authentication
leaf even when no prompt appears. A new entry must be verified by
the card. Never inherit a hold from another requester or a saved
identity. A reader change or retap starts a new physical session.

## PIN1: held in memory while card is present

Authentication PIN1 is held in memory while the card stays present
(never applies to PIN2 or qualified signing):

- Held in process memory only, from first card-confirmed `VERIFY`
  success until an invalidation event (no idle timer, never persisted;
  RAPP v26.12.29 §11 item 2).
- Re-presented per operation unless a fresh card probe reports PIN1
  already verified in session (FINEID S1 v4.2 §3.5). Never assume
  verification state.
- Holding is permitted **only** when the PIN1 counter is at the card
  profile's full retry limit (5 on FINEID, 3 on Estonian eID) or
  reported verified in session (`pin1_status_permits_reusable_cache`).
  An entry entered below full may be held only *after* card-confirmed
  success resets the counter to its full limit. Bound to full card token
  ID and PIN1 auth role only (no PIN management or PIN2).
- **Destructive checkout:** atomically remove from held state -> run one
  operation -> restore only on card-confirmed success, or after a
  transport glitch with proven continuous presence once a subsequent probe confirms
  the card did not decrement it. Dropped in-flight checkouts destroy the
  value.

## Locked phone serves nothing

A locked RAPP phone performs no credential operations (no held PIN1, no
prompts, no signing). Locking does not invalidate held PIN1 or pairing;
the lock screen shows the requesting computer/action and sends
`waiting_for_unlock` (RAPP v26.12.29 §8.2 item 3). Unlocking resumes the
request. Commands already on the wire finish normally. A phone with no
lock screen configured is not policed.

## Mandatory invalidation

Destroy held PIN1 immediately on:
- card removal, reader disconnection, field loss, uncertain continuity,
  token-ID mismatch or PC/SC insertion/removal count change. Invalidate
  outstanding checkouts at the same time. Neither a late response nor
  reinserting the same card can restore the old hold;
- wrong, blocked, or malformed PIN response, or decremented retry count;
- process exit, device restart, user clear, or forgotten RAPP identity
  (computer holds only a logged-in flag, never PIN1);
- any probe reporting anything other than the card profile's full retry
  limit or PIN1 verified.

Negative memory of card-rejected candidates may keep only a keyed,
constant-time-comparable fingerprint bound to full card ID and PIN role
in process memory (never persisted or reversible).

## Card Access Number (CAN) custody

Citizen-card CAN (6 digits printed on the card, ICAO Doc 9303 Part 5 §3.2.3)
proves physical presence against contactless radio-range attackers; it is
not a memorized secret, whereas organizational-card PACE uses PIN1/PIN2/PUK:
- Never display back a stored CAN, log it (digits or length), or send it
  over any network/report/export. Personal-card UI entry fields keep the
  printed 6-digit CAN visible while it is typed; organizational-card
  PACE (PIN1/PIN2/PUK) stays concealed. CLI prompts stay echo-off.
- `Can` is non-clonable, zeroizing, redacted, with no raw accessor.
- A local travel view may reopen a verified result in memory while the
  same chip stays inserted in the same slot. Bind the checked document,
  images and zeroizing CAN to that insertion. Never replay a credential
  on reopen. Monitor removal even with the view closed. Drop the cache
  on replacement, reader loss, session lock, disconnect or exit. If the
  desktop cannot monitor the session, keep the result view-scoped.
  RAPP disclosures are never admitted. Image export requires a user action.
- May be stored across sessions **only** in OS secure credential storage
  (Keychain, DPAPI, Android Keystore, desktop Secret Service) — never
  plain files, prefs, or env vars. Storage happens upstream of the
  border; reads re-enter through `UnvalidatedCan` / `Can::reconstruct`.
- Org-card PACE uses PIN1/PIN2 (4–12 digits) as a PIN role type, never
  `Can`, and is never stored.

## Representation and transport (release gates)

- Private fields, zeroize on drop; no `Clone`, `Copy`, serialization, or
  raw `Debug` on PIN/CAN types.
- Errors report shape/state only, never rejected bytes or lengths.
- Credential APDUs are separate zeroizing types consumed by a
  non-replaying transport API; APDU tracing redacts before hex
  formatting.
- UI uses OS secure text fields for PIN1, PIN2, PUK, and activation codes
  (including organizational-card PACE); personal-card printed CAN entry
  stays visible while typed. CLI reads echo-off from a terminal, never
  argv or env.

## PKCS#11 PIN1 changes

Local FINEID organizational cards and two activated citizen profiles
support `C_SetPIN` in a read/write session by default.

| Citizen document | Authentication key | Issuance scheme |
| --- | --- | --- |
| S4-1 v3.1 | RSA | Activation code is the PUK |
| S4-1 v4.0 | P-384 | Preset activation PIN |

Discovery combines document kind and key type with Core's issuance policy
from the validated authentication certificate. Cards can share an ATR.
Unknown or mismatched combinations stay write-protected by default.
For Estonian 2025 cards, discovery follows EF.DIR and the authentication
key and certificate files. Default PIN1 changes require the recognized
authentication file path, a P-384 key and the tested PIN1 reference,
lengths and padding from EF.AOD. The selected reader rechecks EF.AOD
before sending either PIN. Other directory profiles remain opt-in.

The module reads the directory leaf inside the card transaction. An
issuer request verifies the offline trusted list outside the transaction
and module lock. Publication rechecks the insertion and trust grants.
The browser PIN change uses the current and new PIN1 only.

The selected reader confirms the insertion, chip or authentication
certificate, and live PIN numbering before the PIN change. The wider
`pin-change` build option remains necessary for other local profiles.
The phone token is always write-protected.

A PIN1 change drops the cached login for the slot, including sessions
other than the caller. A subsequent operation requires a fresh login.
The module never tries the old value to infer the result of a lost
response. PIN2 management, recovery and activation remain separate.
