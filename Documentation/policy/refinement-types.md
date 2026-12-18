# Refinement types and named constants

Type and constant discipline across RefineID repositories. Good names
and narrow types make protocol code readable, reviewable and harder to
misuse.

## Core type rules

- **The type name is a promise that every value passed its test.**
  Keep fields private so outside code cannot break checked values.
  Only the type's own module creates values, and every way of creating
  one must check and fail, be impossible to break, or keep different
  meanings apart by name. A path doing none of these is ceremony.
- **Validate once at the border, trust after.** Data from outside
  arrives first as an `Unvalidated*` type: not yet trusted. Its
  constructor checks every specification rule once, and downstream
  code never checks them again. If a check is missing, fix the
  constructor.
- **Every byte is meaning or citation:**
  - *Meaning:* software understands the byte and stores its information
    in a named field, after checking the byte.
  - *Citation:* bytes copied exactly from an outside specification into
    a named constant, source cited; the software does not look inside
    them.
  Raw input exists only until its constructor has checked it; no type
  stores raw bytes past that call.
- **Nothing raw beside the typed.** Domain types never retain their
  parsed input bytes; re-serialize from typed meaning when wire bytes
  are needed and pin with round-trip tests.
- **Deconstruct to the depth of meaning.** Split everything the spec
  constrains or software consults.
- **Static vs. dynamic.** Lift spec-fixed values into types. Keep
  runtime-chosen values as validated fields.
- **Nominal types at borders.** Border and domain functions take nominal
  unvalidated or refined types, never raw byte shapes: in Rust `&[u8]`,
  `&mut [u8]`, `Vec<u8>`, `AsRef<[u8]>`, `Into<Vec<u8>>`; in other
  languages their equivalents (`Data`, `ByteArray`, `byte[]`,
  `Span<byte>`). Named boundary traits are fine when they name a
  specific outside interface; they must not become a channel for raw
  bytes.
- **Secrets are custody, not data.** Private fields; wipe the secret
  from memory when finished. Never copy it, serialize it, or print it.
  It leaves the type only through a consume-once path, and reaches the
  wire at most once.
- **Banned patterns:** no raw authority, no duplicated effects, no
  silent copies, no secrets in generic machinery, no automatic
  spending of credential attempts.
- **Name by origin.** State where a value comes from (`ChipSerial`,
  `PrintedSerial`) rather than stacked adjectives. Carry renames across
  sharing repos in the same round.
- **The checker is a floor.** Passing a linter or `xtask` never proves a
  design sound. If a check fails, fix the design or say openly why the
  rule and the design conflict. Camouflage is forbidden: no dirty
  tricks to bypass the rules. Do the hard work: understand the data
  types and what they carry.

## No magic numbers

- **Every domain number has a name.** Anonymous domain numbers, protocol
  constants, and hand-typed hexadecimal arrays are forbidden in source
  and tests. Assemble wire buffers and test inputs from named protocol
  constants; expected fixture values are test-local named constants,
  never imports of the production constants they verify. Use ASCII
  byte strings for synthetic test payloads.
- **Raw wire values stand only at their cited definition.** A literal
  may appear only in the initializer of a named constant whose name is
  the specification's own term for that value, with the primary-source
  citation on that item. Giving a value a name does not justify it:
  `const FOO: u8 = 0x80;` without a citation is still a magic number.
- **Mechanical enforcement:** Hooks and CI run automated checkers. An
  anonymous constant is not a name. Hiding a literal behind any
  indirection is camouflage, not naming. There are no exemptions: fix
  the code or remove it.

## Quick review smell tests

Flag immediately during review if you see:

- a construction path that establishes nothing (ceremony);
- a domain struct keeping raw bytes next to parsed fields;
- validation duplicated after the border constructor;
- a literal, hex array, or linter suppression hiding an unnamed domain
  value;
- an expected fixture importing the production constant it verifies;
- a new border, refined, or secret type without a compile-fail or fuzz
  test that tries to misuse it.
