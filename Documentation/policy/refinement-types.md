# Refinement types and named constants

Type and constant discipline across RefineID repositories. Good names
and narrow types make protocol code readable to humans, reviewable by
agents, and harder to misuse.

## No magic numbers

- **Every domain number has a name.** Anonymous domain numbers, protocol
  constants, and hand-typed hexadecimal arrays are forbidden in source
  and tests (structural `0`/`1` indexing or length math is fine).
  Assemble wire buffers and expected fixtures from named protocol
  constants; use ASCII byte strings for synthetic test payloads.
- **Where raw wire values may appear (only two places):**
  - the initializer or discriminant of a named protocol constant; or
  - a single named constant holding an opaque, externally specified
    block (known-answer vector, registered AID, DER OID) with a primary
    source citation.
- **Mechanical enforcement across all repos:** enforce via automated
  checkers in `git/hook/` and CI (e.g., `xtask check-magic-numbers` in
  Rust repos, equivalent lint checks in Swift, Kotlin, C#, and Java).
  Anonymous constants (`const _: ...`) do not count as names. Do not
  hide literals behind symlinks, `include!`, `#[path]`, or macros. Any
  temporary exemption requires explicit owner approval.

## Core type rules

- **A type is a predicate.** Encode invariants with private fields and a
  single fallible constructor. A wrapper whose constructor cannot fail
  asserts nothing and is ceremony (a review defect).
- **Validate once at the border, trust after.** Boundary data enters as
  an `Unvalidated*` type; the constructor checks every spec invariant
  once and consumes the raw input. Downstream code never re-validates —
  if validation is incomplete, fix the constructor.
- **Every byte is meaning, transit, or citation:**
  - *Meaning:* domain type with validated fields (e.g., `ChipSerial`).
  - *Transit:* short-lived raw bytes between I/O and one constructor or
    serializer; never stored in a domain type.
  - *Citation:* named constant for an opaque externally specified block
    (e.g., `FINNISH_EID_AID`, KAT, DER OID) with source citation.
- **Nothing raw beside the typed.** Domain types never retain their
  parsed input bytes; re-serialize from typed meaning when wire bytes
  are needed and pin with round-trip tests.
- **Deconstruct to the depth of meaning.** Split everything the spec
  constrains or software consults (e.g., RSA modulus/exponent). Keep
  opaque pass-through values (e.g., card signatures) in an
  algorithm-typed, length-checked container.
- **Static vs. dynamic.** Lift spec-fixed values into types (sized
  arrays, algorithm markers, consumed-once typestates). Keep
  runtime-chosen values (e.g., card-reported counters or modulus width)
  as validated fields.
- **Nominal types at borders.** Border and domain functions take nominal
  unvalidated or refined types — never generic byte-likeness bounds
  (`AsRef<[u8]>`, `Into<Vec<u8>>`). Nominal port traits (e.g., card
  transport) are fine.
- **Secrets are custody, not data.** Private fields, zeroize on drop, no
  `Clone`/`Copy`/serialization/raw `Debug`, no raw accessors, at-most-once
  wire consumption (see [credential custody](../security/credential-custody.md)).
- **Banned patterns:** never introduce unrestricted raw APDU
  constructors, `Clone` on command buffers, silent byte-slice copies,
  credential bytes in generic command types, or automatic credential
  retry paths.
- **Name by origin.** State where a value comes from (`ChipSerial`,
  `PrintedSerial`) rather than stacked adjectives. Carry renames across
  sharing repos in the same round.
- **The checker is a floor.** Passing a linter or `xtask` never proves a
  design sound. Never quiet a check with a wrapper or attribute; fix the
  design or raise the tension openly.

## Quick review smell tests

Flag immediately during review if you see:
- a wrapper with an infallible constructor (ceremony);
- a domain struct keeping raw bytes next to parsed fields;
- validation duplicated past the border constructor;
- a literal, hex array, or linter suppression hiding an unnamed domain
  value.
