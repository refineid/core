# core

Protocol core for national electronic identity cards and canonical home
of shared RefineID engineering policies.

## Required reading

Read these canonical policies before making changes:

- [working-method.md](Documentation/policy/working-method.md)
- [refinement-types.md](Documentation/policy/refinement-types.md)
- [stpa.md](Documentation/policy/stpa.md)
- [credential-custody.md](Documentation/security/credential-custody.md)
- [certificate-custody.md](Documentation/security/certificate-custody.md)
- [two-implementations.md](Documentation/architecture/two-implementations.md)

## Hard stops (zero exceptions)

- **No credential transport in production.** PIN1, PIN2, PUK, CAN and
  activation codes never travel over any network, including encrypted
  RAPP sessions. Prompt only on the device reading the card. Hosts use
  `CKF_PROTECTED_AUTHENTICATION_PATH`. Personal card CAN lives only in
  the platform secure store. Development exceptions require case-by-case
  approval.
- **Zero credential logging.** Never log or format PIN1, PIN2, PUK, CAN,
  activation codes, candidate lengths, non-digit bytes or offsets (`diag!`,
  tracing, errors, or debug harnesses).
- **Public repo hygiene:** never put credentials, personal data,
  persistent device IDs, real MACs/IPs, private paths, or private repo
  names in commits, PRs, issues, logs, screenshots, or fixtures.
- **No gate bypass:** enable hooks once (`git config core.hooksPath git/hook`
  or `sh tools/install-hooks.sh`); never `--no-verify` or weaken checks.

## Engineering and verification

- **Simplicity:** Choose the simplest implementation that preserves
  correctness, safety and accessibility.
  Follow [RefineID interface design](https://github.com/refineid/apple/blob/main/Documentation/design/ui.md).
  Make actions obvious. Omit redundant instructions.
- **Floor (warnings denied):** `cargo fmt --check`, `cargo build`,
  `cargo test`, `cargo clippy --all-targets`, `cargo doc --no-deps`,
  `cargo run -q -p xtask -- check-magic-numbers`, and EU DSS validation
  (`sh tools/dss-gate.sh`, see
  [independent-validation.md](Documentation/process/independent-validation.md)).
  Safe Rust only; `rust-toolchain.toml` stays `stable`; justify new deps.
- **No backwards compatibility:** delete replaced code, APIs, and formats
  and update callers in the same change. Comments and docs state present
  behavior only.
- **Specs & evidence:** `Documentation/protocols/` states current state
  only; only the owner issues/amends UTC stamps (RAPP stamp updates
  merge here first, then `apple`). Cite primary specs; never claim
  card-mutating behavior works without real-hardware observation.
- **Nightly lanes:** raise red nightly lanes
  ([verification-lanes.md](Documentation/process/verification-lanes.md))
  with the owner.

## Commits, branching, and review

- **Identity & messages:** Author and Committer must be
  `Petri Koistinen <petri.koistinen@refineid.fi>`. Imperative commits,
  no trailers or AI attribution. New and touched source and script files
  carry yearless `Copyright Petri Koistinen` and
  `SPDX-License-Identifier: Apache-2.0` (enforced on commit, push, and CI
  by `tools/touched-files-gate.py`).
- **Signing:** SSH-sign every commit, including merges and commits produced
  by a rebase. Check `git config --get gpg.format` (ssh), `user.signingkey`
  and `commit.gpgsign` (true) in this checkout. Use `git commit -S` and
  verify the branch with `git log --format="%h %G?" origin/main..HEAD`.
  Check GitHub verification after pushing. Never copy a private key.
- **Branching:** small, low-risk edits (typos, small `Documentation/`
  updates) may commit directly to `main` once `git/hook/` passes.
  Features, risky changes, or parallel work use a worktree under
  `~/rid/wt/core-<topic>` and a squash-merged PR.
- **Review:** follow [working-method.md](Documentation/policy/working-method.md)
  and [.agents/skills/deep-code-review/SKILL.md](.agents/skills/deep-code-review/SKILL.md)
  for independent review tiers.
