# Verification lanes

The checks that run beyond the push floor: deeper property testing with
coverage, Miri, fuzzing, bounded proofs, symbolic protocol models, and
incremental mutation testing. They run nightly on the build server and
report on the dashboard and by mail. Fuzz targets are also compile-checked
on push so parser refactors cannot silently break a target.

## Lanes

| Lane | Tool | Input in this repository | Claim it checks |
|------|------|--------------------------|-----------------|
| coverage | `cargo llvm-cov` (`PROPTEST_CASES=1024`) | workspace tests | workspace tests pass under expanded proptest budgets and report coverage |
| miri | `cargo +nightly miri test` | pure parsing crates | the tests execute without undefined behaviour under the interpreter |
| fuzz | cargo-fuzz (libFuzzer) | `fuzz/` targets, one per border constructor | arbitrary bytes never make a constructor panic; round trips hold |
| kani | Kani bounded model checker | `#[cfg(kani)]` harnesses beside each border constructor | the same claims as fuzzing, proved for every input up to a named bound |
| proverif | ProVerif | `Documentation/protocols/models/*.pv` | RAPP secrecy and authentication properties, each tied to the STPA record; fails if models are absent |
| tamarin | Tamarin | `Documentation/protocols/models/*.spthy` | every lemma verifies under a second prover with full derivation checks, plus `-D=REVOCATION` when guarded; fails if models are absent |
| mutants | `cargo-mutants` | changed hunks since the last tested commit in selected crates (full sweep on demand) | tests catch mutations on modified lines outside `fmt::Display` / `fmt::Debug` |

The lane runner, its budgets and the dashboard live in the release
repository's build-server scripts; the provisioning script there installs
every tool under the builder's home. Each tool brings its own pinned
nightly compiler; this repository stays on stable.

## Writing for the lanes

- A Kani harness or fuzz target states one claim about one border
  constructor. Bounds are named constants with a comment saying what they
  bound; the loop unwinding depth is the crate's `default-unwind` in its
  manifest, with a comment naming the bound it derives from, and
  `cargo kani` runs from the crate's directory so that setting is read.
  No example bytes: inputs are `kani::any()` or the fuzzer's.
- Keep `fuzz/` compiling on stable (`cargo check --manifest-path fuzz/Cargo.toml --bins`);
  `tools/verify-push.sh` enforces this whenever `fuzz/` or a fuzzed crate changes.
- A protocol model follows the stamped specification. Where the engine
  and the specification disagree, the model follows the specification
  and the disagreement is a defect to fix in the engine or a change for
  the owner to stamp.
- A lane that finds a real defect is answered by fixing the constructor,
  engine, or missing test in the same change, not by loosening the harness.
