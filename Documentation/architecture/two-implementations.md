# Two reference implementations, one document

RefineID is deliberately bilingual. The card stack and the RAPP protocol
exist twice: in Rust, in this repository, and in Swift, in
`apple` (`CardCore`, `RappEngine`). This is a design decision
of the maintainer (recorded 2026-11-07), not an accident of history, and
a reviewer who finds "the same thing implemented twice" there has found
the design working.

## Why

A protocol that exists as one codebase is defined by that code,
accidents included. A second implementation in a different language is
the cheapest way to find out which parts of a protocol are
specification and which are habit: every place the two engines disagree
is a sentence the document had not nailed down. Standards bodies ask for
two interoperating implementations before a protocol is called done for
this reason. Developing against two implementations also generalises the
ideas: what survives translation into both languages is the design, the
rest was an idiom.

## What makes it an asset rather than a cost

- **The document and the vectors are the source of truth, not either
  engine.** The RAPP document (`Documentation/protocols/rapp-v26.12.25.md`) and
  the FINEID card specifications define the behaviour. The conformance
  corpora under `Documentation/protocols/vectors/` are derived by
  `tools/rapp-vectors/generate.py` from standard-library primitives,
  never from an engine, and both engines are tested against the same
  files. The Apple repository keeps a byte-identical copy under
  `Documentation/rapp-conformance/`.
- **A wire change is finished when both engines pass the regenerated
  vectors.** Same change, same day, one definition of done. The wire
  version triple is bumped with every change of wire vocabulary (RAPP
  section 10.1 item 4) so that an engine left behind fails at the
  handshake, loudly, instead of half-working. The document version is
  the wire version: one stamp, moved together, with the document, its
  state machine, corpora and models renamed to it and every citation
  following (`core` merges first, then `apple` follows
  immediately).
- **Bilingual where it pays.** The protocol, the cryptography and the
  card commands are implemented twice. Platform glue (user interface,
  key storage, system services) is per platform anyway and gains nothing
  from a second implementation.

## Where each decision lives

Core records the [shared document model and comparison cases](document-operations.md),
[refinement rules](../policy/refinement-types.md) and protocol definitions.
Apple keeps its [Swift design and UML](https://github.com/refineid/apple/blob/main/Documentation/design/identity-document-architecture.md)
alongside CardCore and RappEngine. Compare behavior at the same boundaries.
When the engines disagree, check the specification and add a discriminating
case to the shared corpus where the protocol needs clarification.

Windows, Unix and Android use the Rust crates. Platform repositories
document the OS integration they own, such as the
[Windows browser adapters](https://github.com/refineid/windows/blob/main/doc/browser-architecture-and-rapp.md).
An OS callback can constrain the selected source. It does not redefine
card commands, credential policy or RAPP.
