# Security and usability balance

RefineID rejects two common extremes:

- **Security theater:** arbitrary timers, repetitive confirmations, and
  friction that cause prompt fatigue without stopping real attackers.
- **Silent auto-piloting:** executing legally binding operations in the
  background without conscious user consent.

Instead, security rests on physical and cryptographic boundaries while
keeping everyday use fast and clear.

## Guiding principles

- **Feedback first:** STPA treats feedback as part of safety. RefineID
  never hides state in the name of security — the computer is told why
  it waits (queue, lock screen, PIN prompt, card wait), and the phone
  shows what is asked and by whom. If clear feedback breaks a security
  model, fix the model, not the feedback.
- **One job, finished:** locking the phone after approving an operation
  is natural. An operation already on the wire runs to completion; the
  next one waits for unlock.
- **Physical air-gap over arbitrary timers:** the chip's real boundary
  is physical presence. An attacker on a host with a connected card does
  not need 15 minutes — 15 milliseconds is enough. When the card is back
  in a wallet, it is unreachable indefinitely. Detach the card when
  done; do not evict PIN1 with arbitrary idle timers.
- **Seamless authentication (PIN1), deliberate signing (PIN2):** routine
  web logins execute seamlessly while the card is present and PIN1 is
  held (the click in the browser is the user's intent). Qualified
  signatures always require explicit PIN2 entry — using batch signing
  (one prompt and one PIN2 entry for a reviewed list of documents) to
  avoid prompt fatigue without allowing silent signing. See
  [credential custody](credential-custody.md) for the exact rules.
- **Effortless, offline-safe pairing:** pairing uses a short, manually
  enterable code protected by PAKE so an untrusted relay or eavesdropper
  cannot brute-force it offline, and unauthenticated auto-pairing over
  LAN/mDNS is prohibited. QR codes are optional shortcuts, never
  mandatory.
- **Proportional error handling:** typos and transient failures return
  clear feedback (including remaining card tries) and never revoke a
  pairing. Only the user revokes a pairing.
