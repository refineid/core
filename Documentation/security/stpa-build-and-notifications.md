# STPA of Build, Dependency Update, and Notification Processes

**Applies to:** RefineID's central Dependabot controller (`refineid/.github`), per-repository GitHub Actions workflows (`core`, `unix`, `windows`, `android`, `apple`, `java`, `hack`), and the build server (`bob.refineid.fi`, configured by the release repository; see [verification-lanes.md](../process/verification-lanes.md)).

The method is System-Theoretic Process Analysis (STPA); see [stpa.md](../policy/stpa.md). Every loss, hazard, constraint, and status entry below reflects the active control structure across RefineID's repositories.

## 1. Purpose: losses, hazards, and system constraints

### Stakeholder losses

| ID | Loss |
| :--- | :--- |
| BN-L1 | The maintainer receives email that requires no action from them (alert fatigue). |
| BN-L2 | The maintainer does not receive timely email for a failure, advisory, or review hold that genuinely requires human action. |
| BN-L3 | A verified, vetted, past-cooldown compatible component update fails to merge smoothly and silently in the background. |
| BN-L4 | A critical security advisory affecting a pinned dependency is not detected, surfaced, and applied quickly. |
| BN-L5 | Background dependency updates, security scans, or build verification silently stop working, leaving repositories with stale components or unverified code. |
| BN-L6 | An unverified, unvetted, tampered, or policy-disallowed change is auto-merged to `main` or published as a binary. |

`BN-L1` through `BN-L5` are operational and security-velocity losses; `BN-L6` is the dual integrity loss that bounds how `BN-L3` and `BN-L4` are achieved.

### System-level hazards

| ID | Hazard | Losses |
| :--- | :--- | :--- |
| BN-H1 | A controller notifies the maintainer about a normal waiting state, a transient condition, a repeated unchanged fault, or a propagated stale assignment. | BN-L1 |
| BN-H2 | A build, scanner, update controller, or mail path fails or is disabled without producing a durable, bounded alert. | BN-L2, BN-L5 |
| BN-H3 | A dependency PR whose blocker cleared (upstream `cargo-vet` audit landed on `main`, or cooldown expired) is never re-verified or re-evaluated. | BN-L3, BN-L5 |
| BN-H4 | A critical security advisory waits behind weekly schedules, disabled security updates, non-failing scanner warnings, or normal cooldown windows. | BN-L4 |
| BN-H5 | Two controllers with conflicting rules act on the same PR or notification channel. | BN-L1, BN-L3, BN-L6 |
| BN-H6 | Version-selection cooldown and lockfile resolution disagree on the target version of a compatible update. | BN-L1, BN-L3, BN-L6 |
| BN-H7 | A repository or dependency ecosystem is omitted from automated updates, advisory scanning, or staleness alerting. | BN-L2, BN-L4, BN-L5 |
| BN-H8 | A change merges to `main` or publishes without passing verification, `cargo-vet`, provenance checks, and sensitive-package review rules. | BN-L6 |

### System-level constraints

| ID | System constraint | Prevents |
| :--- | :--- | :--- |
| BN-SC1 | Every maintainer email maps to one current, actionable state transition; normal waits (`waiting_for_vet`, in-flight CI, cooldown) and unchanged recurring states emit zero mail. | BN-H1 |
| BN-SC2 | Every controller, verification lane, and scheduled scanner has an explicit failure and liveness feedback path to the maintainer, independent of the component that failed. | BN-H2 |
| BN-SC3 | When upstream vetting imports refresh on `main`, open `waiting-for-vet` PRs are re-verified within one controller sweep so newly vetted updates land silently without waiting for overdue escalation. | BN-H3 |
| BN-SC4 | Critical security advisories across every shipped ecosystem (Cargo, Gradle, Maven, Actions, Nix/OS) are detected within 24 hours, alerted immediately, and given a fast path past ordinary update cadence and cooldown. | BN-H4 |
| BN-SC5 | Exactly one policy-enforcing controller owns merge, rebase, managed bot labels, and maintainer-alert decisions for Dependabot PRs. | BN-H5 |
| BN-SC6 | Automated updates never silently drift from declared metadata or bypass cooldown, and mismatching PRs do not generate noise while still waiting on vetting or superseding. | BN-H6 |
| BN-SC7 | Every shipped repository and dependency ecosystem is covered by both automated updates (or explicit tracking) and actionable staleness/advisory feedback. | BN-H7 |
| BN-SC8 | No automated merge or binary publication bypasses SHA-anchored verification, `cargo-vet`, file/diff allowlists, or manual review for sensitive/breaking/prerelease updates. | BN-H8 |

## 2. Control structure

```
                           Maintainer
               ^  actionable mail only      |  policy, audits.toml,
               |  (GitHub notifyd + SMTP)   |  manual merges, fixes
               |                            v
   +-----------+----------------------------------------------------+
   |           |               GitHub & Controllers                 |
   |           |                                                    |
   |  +------------------+   PRs / rebases   +-------------------+  |
   |  | GitHub Dependabot|------------------>| Target Repo PRs & |  |
   |  | (weekly + 7d CD, |<-- @dependabot ---| main branch       |  |
   |  |  security PRs)   |      rebase       +---------+---------+  |
   |  +------------------+                        ^    |            |
   |                                              |    | pull_req   |
   |   +-------------------------+   merges /     |    v            |
   |   | Central Controller      |   rebases /    |  +-----------+  |
   |   | (refineid/.github, 3h)  |----------------+  | Verifier  |  |
   |   +-------------------------+   labels/alerts   | Workflows |  |
   |        ^                                        +-----+-----+  |
   |        | supply-chain/ tree SHA                       |        |
   |   +----+--------------------+  imports.lock           |        |
   |   | refresh-vet-imports.yml |---------------> main <--+        |
   |   | (Sun 04:00 UTC)         |                                  |
   |   +-------------------------+                                  |
   |                                                                |
   |   +-------------------------+  dedup issues  +--------------+  |
   |   | dependency-audit (daily)|--------------->| GitHub Issues|  |
   |   | dependabot-overdue (14d)|                | -> notifyd   |  |
   |   | track-core-main (1h)    |                +--------------+  |
   |   | flake-update (Fri)      |                                  |
   |   +-------------------------+                                  |
   +----------------------------------------------------------------+
                                    |
                                    | git poll (15s on main)
                                    v
   +----------------------------------------------------------------+
   |              Build of Binary (bob.refineid.fi)                 |
   |                                                                |
   |  +--------------------+   failures/recov.   +---------------+  |
   |  | Buildbot master    |-------------------->| MailNotifier  |  |
   |  | tests-*, scans-*,  |                     | (FAIL/EXCEP)  |  |
   |  | hardening-*, build |  osv-scanner (FAIL) +-------+-------+  |
   |  | cargo-outdated     |  stale >=8d (FAIL)          |          |
   |  |                    |------> red-lanes report --->+-> SMTP   |
   |  +--------------------+        (12:30 UTC daily)    |          |
   |                                                     |          |
   |  +--------------------+   OnFailure + monthly       |          |
   |  | Host systemd timers|---------------------------->+          |
   |  | (apt, reboot, TLS) |                                        |
   |  +--------------------+                                        |
   +----------------------------------------------------------------+
```

### Controllers, control actions, and feedback

| Controller | Control actions | Feedback received |
| :--- | :--- | :--- |
| GitHub Dependabot | Open, rebase, and supersede dependency PRs (weekly version updates with 7-day cooldown plus immediate security updates); copy assignees from superseded PRs | `.github/dependabot.yml`, repo `dependabot_security_updates` setting, `@dependabot rebase` comments, upstream registries |
| Central Dependabot Controller ([dependabot_reconcile.py](https://github.com/refineid/.github/blob/main/scripts/dependabot_reconcile.py)) | Squash-merge `ELIGIBLE` PRs (incorporating verified `verify-vet` `imports.lock` refreshes via CAS `createCommitOnBranch` with `[dependabot skip]` after re-checking live `main`, with post-merge parent ancestry verification and automatic next-sweep recovery of interrupted intermediate commits); post `@dependabot rebase` on `STALE` (including `waiting_for_vet` Cargo PRs after any configured `supply-chain/` store updates on `main` and expired/legacy vet artifacts); wait silently on verified Cargo cooldown drift; post/patch deduplicated `@maintainer` alerts and manage bot labels (`waiting-for-vet`, `dependency-review`, `dependency-failed`, `dependency-major`); open/update one `dependabot-controller` issue on failure | GitHub REST/GraphQL API snapshots of PRs, commits, Git trees/blobs, verifier runs/jobs/steps, manifest-SHA-bound `vet-imports` artifacts, bot comments/labels; crates.io publication timestamps |
| Verifier Workflows (`dependabot-verify.yml`, `check.yml`, `dependabot-verify-actions.yml`) | Build, test, `cargo audit`, unlocked read-only `cargo vet check --output-format=json` (strictly distinguishing `fail (vetting)` from infrastructure errors, verifying clean/allowed workspace state before waiting or success, verifying post-refresh `--locked`, and uploading a 30-day `imports.lock` artifact whose `manifest.json` SHA-256 is embedded in `verify-vet`'s own SHA-anchored marker step) | `pull_request` events (`opened`, `synchronize`, `reopened`, `ready_for_review`) |
| `refresh-vet-imports.yml` (`core`, `unix`, `windows`, `android`) | Regenerate and squash-merge `supply-chain/imports.lock` (including per-crate `native/*/supply-chain/imports.lock` on `android`) daily (04:00 UTC) using an isolated store copy with `--no-minimize-exemptions` plus live-`main` freshness and post-merge ancestry checks, trigger bounded verifier reruns for settled `waiting-for-vet` Cargo PRs (>=20h since last completion, <29d since creation) when no `main` refresh merged, and open/update one `vet-import-refresh` issue on failure | Upstream Mozilla/Google/Bytecode Alliance/ISRG/Embark registries; open `waiting-for-vet` Cargo PRs |
| `cargo-transitive-updates.yml` (`core`, `unix`, `windows`, `android`) | Daily (04:30 UTC) fail-closed pipeline via `refineid/.github/actions/cargo-transitive-updates`: select at most one vetted, past-cooldown compatible update for a transitive Cargo dependency (never direct `Cargo.toml` dependencies owned by Dependabot), run the repository's full unprivileged quality floor on it, re-verify the SHA-256-bound artifact (`base_sha`, `Cargo.lock` schema/edges, `policy/dependabot-policy.json`, and crates.io cooldown/yanked status) in a separate privileged job, squash-merge safe updates, or open a deduplicated labeled review PR for sensitive/structural ones; open/update one `cargo-transitive-updates` issue on failure | `policy/dependabot-policy.json`, upstream `cargo-vet` registries, crates.io timestamps, open PRs, and live `main` |
| `dependency-audit.yml` (`core`, `unix`, `windows`, `android`) | Run `cargo audit -D warnings` daily (`0 5 * * *`) and on `Cargo.lock` pushes to `main`; open one `dependency-audit` issue, edit in place when advisory IDs are unchanged, and comment only when the advisory set changes | RustSec database; Gradle/Maven advisory coverage runs nightly on `bob.refineid.fi` via `osv-scanner` |
| `dependabot-overdue.yml` (`core`, `unix`, `windows`, `android`, `apple`, `java`, `.github`) | Assign and `@mention` maintainer on Dependabot PRs open >14 days (Sun/Fri/Sat 05:30 UTC) | Open Dependabot PR ages and `dependency-overdue` label |
| `track-core-main.yml` (`unix`, `windows`, `android`) | Hourly check of `refineid/core` `main`; squash-merge verified submodule updates, track incompatibilities silently for 24h without assignment, notify once via `@mention` after 24h, and close resolved issues by editing the body without a closing comment | `git ls-remote` on `core` `main`, build/test exit status |
| `flake-update.yml` (`unix`) | Weekly `nix flake update` + verify + squash-merge; open/update one `flake-update` issue on failure | Nix flake check/build |
| Build of Binary (`bob.refineid.fi`) | Build binaries, run `tests-*`, nightly `scans-*` (`cargo-audit`, `cargo-vet`, `vet-prune`, `cargo-outdated`, `osv-scanner`, `semgrep`, `gitleaks`), nightly `workflows` liveness watchdog, `hardening-*`; alert on failures/recoveries and send daily red-lanes summary | 15s GitPoller on `main` across repositories, step exit codes (`osv-scanner` findings, >=8-day stale vetted Cargo updates, and missing/disabled/stale scheduled GitHub workflows escalate to `FAILURE`) |
| Host systemd timers (`bob.refineid.fi`) | Unattended OS security upgrades, idle-gated reboots, TLS renewal/probes, failure mail, monthly TLS status summaries | Unit exit status and host idle gate |

## 3. Unsafe control actions

Type codes follow [stpa.md](../policy/stpa.md): `N` not provided when needed, `P` provided causing a hazard, `T` too early/late/out of order, `D` stopped too soon or applied too long.

| ID | Controller | Type | Unsafe control action | Hazard |
| :--- | :--- | :--- | :--- | :--- |
| BN-UCA1 | Central Controller | P / T | Posts a `@maintainer` `Review` alert while a PR is waiting on upstream `cargo-vet` audits (`waiting_for_vet`) or before verification has started/finished, immediately sends `Blocked` mail on transient pre-verification CI setup outages, or re-pings when a `Blocked` PR recovers to `Review` with the same already-reported review reasons. | BN-H1 |
| BN-UCA2 | `track-core-main.yml` | D / P / T | Alerts the maintainer immediately during same-day cross-repo updates, posts repeated comments while `core` `main` remains incompatible, emits content-free assignment stubs, or sends redundant close-and-comment emails when auto-resolving a `core-tracking` issue. | BN-H1 |
| BN-UCA3 | `dependency-audit.yml` | D / P | Posts a new comment on the open `dependency-audit` issue on every scheduled run or `Cargo.lock` push even when the failing advisory set has not changed. | BN-H1 |
| BN-UCA4 | GitHub Dependabot | P | Copies a stale maintainer assignee from a superseded PR onto the new replacement PR, causing email on every future bot rebase/supersede comment. | BN-H1 |
| BN-UCA5 | Per-repo auto-merge workflow | P | Squash-merges Cargo or Gradle Dependabot PRs directly on `workflow_run` without enforcing `dependabot-policy.json` (manual-review crypto/build/publishing packages, `disallow_prerelease`, `disallow_zero_major`, `major_update`, `Cargo.lock`-only allowlist, metadata matching). | BN-H5, BN-H8 |
| BN-UCA6 | `refresh-vet-imports.yml` + Central Controller | N | Refreshes `supply-chain/imports.lock` on `main` without re-verifying or rebasing open `waiting-for-vet` PRs, leaving newly vetted updates stuck until `dependabot-overdue` fires at 14 days. | BN-H3 |
| BN-UCA7 | Central Controller / GitHub Actions | N | Fails during scheduled reconciliation (`dependabot-controller.yml`), `refresh-vet-imports.yml`, or `flake-update.yml` — or is silently auto-disabled after 60 days of repo inactivity — without sending a durable alert. | BN-H2 |
| BN-UCA8 | Buildbot `MailNotifier` + red-lanes report | N | Treats `WARNINGS` as green on `scans-*`, suppressing email when `osv-scanner` finds a vulnerability (Gradle/Maven/OSV) or when `cargo-outdated` detects vetted, past-cooldown Cargo updates sitting unmerged for days because background automation stalled. | BN-H2, BN-H4 |
| BN-UCA9 | GitHub Repo Config + `dependabot.yml` | N / T | Leaves `dependabot_security_updates` disabled on product repositories and relies solely on weekly version updates with a 7-day cooldown, delaying security-fix PR creation. | BN-H4 |
| BN-UCA10 | `dependency-audit.yml` | T / N | Audits only Cargo lockfiles once weekly and omits non-Cargo ecosystems from daily advisory checks. | BN-H4, BN-H7 |
| BN-UCA11 | Central Controller + `dependabot-policy.json` | N | Omits `refineid/java` (which runs Dependabot for Maven and Actions) and `refineid/.github` from reconciliation and overdue tracking. | BN-H7 |
| BN-UCA12 | GitHub Dependabot (Cargo updater) | P | Declares the highest post-cooldown version in PR metadata while `cargo update` resolves `Cargo.lock` to a newer compatible version still inside cooldown, creating `cargo_lock_version_mismatch`. | BN-H6 |
| BN-UCA13 | Central Controller | N | Fails to validate non-vet verification job SHA markers and synthetic merge-commit parents when `verify-vet` reports `waiting_for_vet`, masking broken build checks. | BN-H2, BN-H8 |
| BN-UCA14 | Central Controller | T | Escalates `verifier_run_not_started` using mutable `pr.updated_at` (postponed indefinitely by comments/labels) or escalates a freshly detected in-flight rerun using old head `commit_date`. | BN-H1, BN-H2 |
| BN-UCA15 | `dependabot-overdue.yml` | T | Pings the maintainer on a PR that is still waiting solely because of missing `imports.lock` re-verification rather than genuinely missing upstream audits, or misses `refineid/java`. | BN-H1, BN-H7 |
| BN-UCA16 | Host monthly summary timers | P | Sends monthly "all OK" TLS certificate and probe summary emails even when nothing is expiring or failing. | BN-H1 |

## 4. Controller constraints and current status

Status legend: **Enforced** (active in repositories/configuration), **Partial** (core path enforced; bounded follow-up noted), **Open** (tracked for future work).

| ID | Controller constraint | Against | Status |
| :--- | :--- | :--- | :--- |
| BN-CC1 | Defer `Review` alerts while `waiting_for_vet`, `verifier_run_pending:*`, `verifier_run_not_started`, `verifier_setup_failure:*`, or `verifier_rerun_changed_during_evaluation` holds; classify failures strictly in allowlisted pre-verification setup steps of required jobs (before a strictly skipped SHA marker) as transient waits (auto-rebasing when `main` advances and escalating to `Blocked` after 24h from the head's earliest failed run); patch `Blocked` -> `Review` recoveries in place without re-pinging only when dependency identity is positively verified and all review reasons were already reported; reconfirm PR head, holds, and run state before mutating labels or issuing recovery rebases. | BN-UCA1 | **Enforced** — [dependabot_reconcile.py](https://github.com/refineid/.github/blob/main/scripts/dependabot_reconcile.py). |
| BN-CC2 | Share non-vet SHA-marker and synthetic merge-commit parent validation across both normal and `waiting_for_vet` verification paths. | BN-UCA13 | **Enforced** — [dependabot_reconcile.py](https://github.com/refineid/.github/blob/main/scripts/dependabot_reconcile.py). |
| BN-CC3 | Age `verifier_run_not_started` from immutable head `commit_date` (fallback `updated_at`), age `verifier_run_pending:*` from `run_started_at`, age `verifier_setup_failure:*` from the head's earliest currently failed verifier run `created_at` so failed reruns cannot reset the 24h clock, auto-rebase stale unstarted (both `commit_date` and `updated_at` present and >=15m old) or setup-failed PRs when `main` advances, and let newly detected in-flight reruns settle on the next sweep. | BN-UCA14 | **Enforced** — [dependabot_reconcile.py](https://github.com/refineid/.github/blob/main/scripts/dependabot_reconcile.py). |
| BN-CC4 | Retire per-repo direct auto-merge workflows (`dependabot-auto-merge.yml`) and manage `waiting-for-vet` centrally so `refineid/.github` is the single merge and policy authority. | BN-UCA5 | **Enforced** — `dependabot-auto-merge.yml` removed across `core`, `unix`, `windows`, `android`, and `apple`; `waiting-for-vet` managed by [dependabot_reconcile.py](https://github.com/refineid/.github/blob/main/scripts/dependabot_reconcile.py). |
| BN-CC5 | Close the `supply-chain/` -> `waiting-for-vet` feedback loop: run read-only `verify-vet` unlocked against configured upstream registries (strictly classifying `fail (vetting)` via JSON so tool/config failures fail closed, and binding the `manifest.json` SHA-256 into `verify-vet`'s own marker step), incorporate verified `imports.lock` refreshes into Cargo PR squash-merges via CAS `createCommitOnBranch` with live-`main` pre-merge checks, post-merge parent ancestry verification, recoverable intermediate-commit handling, and continuous `cargo-vet --locked` scans on `bob.refineid.fi`, trigger bounded `@dependabot rebase` when any configured `supply-chain/` store on `main` (including all per-crate `native/*/supply-chain/` stores on `android`) differs from `checked_base_sha`, and re-run settled `waiting-for-vet` Cargo verifiers on the daily 04:00 UTC schedule (>=20h since completion, <29d since run creation). | BN-UCA6, BN-UCA15 | **Enforced** — [dependabot_reconcile.py](https://github.com/refineid/.github/blob/main/scripts/dependabot_reconcile.py), `dependabot-verify.yml` (`core`, `unix`, `windows`), `check.yml` (`android`), and `refresh-vet-imports.yml` (`core`, `unix`, `windows`, `android`). |
| BN-CC6 | Enable `dependabot_security_updates` across all 6 product repositories (`core`, `unix`, `windows`, `android`, `apple`, `java`) and scan dependencies daily for security advisories (Cargo via `dependency-audit.yml`; Gradle/Maven/OSV nightly on `bob.refineid.fi`). | BN-UCA9, BN-UCA10 | **Enforced** — GitHub `dependabot_security_updates` enabled on all 6 repos; `dependency-audit.yml` runs daily (`0 5 * * *`); nightly `osv-scanner` fails loud on `bob.refineid.fi`. |
| BN-CC7 | Fail loud on `bob.refineid.fi` when `osv-scanner` reports vulnerability findings (`rc=1`) or when vetted, past-cooldown Cargo updates remain unmerged on `main` for 8+ days across runs (persisted per `(crate_root, crate, old_version)`, failing closed on corrupt state) so BoB acts as an independent liveness watchdog for GitHub's background update pipeline; automate vetted, past-cooldown transitive Cargo updates via `cargo-transitive-updates.yml` (`core`, `unix`, `windows`, `android`) so transitive crates do not stall waiting on Dependabot; shift offline `cargo vet prune --locked` and local `semgrep` scans left into `tools/verify-push.sh`. | BN-UCA7, BN-UCA8 | **Enforced** — Buildbot `scans-*` and stale-outdated watchdog on `bob.refineid.fi`, `cargo-transitive-updates.yml`, and local `tools/verify-push.sh` (`core`, `unix`, `windows`, `android`). |
| BN-CC8 | Deduplicate and quiet scheduled failure issues: `track-core-main.yml` opens and updates `core-tracking` issues silently without assignment, notifies once via `@mention` only after 24 hours of continuous incompatibility, and closes resolved issues (on auto-merge or manual `main` sync) by editing the body without a closing comment; `dependency-audit.yml`, `refresh-vet-imports.yml`, `flake-update.yml`, and `dependabot-controller.yml` notify once on creation via `@mention` in the issue body (no `--assignee` stub) and edit in place when unchanged (`dependency-audit.yml` comments with `@mention` only when the parsed advisory ID set changes). | BN-UCA2, BN-UCA3 | **Enforced** — `.github/workflows/track-core-main.yml` (`unix`, `windows`, `android`), `.github/workflows/dependency-audit.yml` (`core`, `unix`, `windows`, `android`), `.github/workflows/refresh-vet-imports.yml` (`core`, `unix`, `windows`, `android`), `.github/workflows/flake-update.yml` (`unix`), and `.github/workflows/dependabot-controller.yml` (`refineid/.github`). |
| BN-CC9 | Add durable failure alerting and anti-inactivity liveness for scheduled GitHub workflows (`dependabot-controller.yml`, `refresh-vet-imports.yml`, `flake-update.yml`) so token expiry or GitHub's 60-day inactivity auto-disable surfaces promptly. | BN-UCA7 | **Enforced** — `dependabot-controller.yml`, `refresh-vet-imports.yml` (`core`, `unix`, `windows`, `android`), and `flake-update.yml` (`unix`) open or update deduplicated failure issues, and `bob.refineid.fi` runs a nightly public-API workflow liveness watchdog across all 21 scheduled workflows (persisting unresolved failures so transient API errors cannot emit false recoveries). |
| BN-CC10 | Never assign the maintainer to Dependabot PRs outside `dependency-overdue` or explicit human assignment, and keep non-overdue open PRs free of stale pre-controller assignees so Dependabot does not copy them onto superseded PRs. | BN-UCA4 | **Enforced** — Central controller never assigns PRs, per-repo auto-merge workflows are removed, and stale assignees on open unvetted PRs are cleared. |
| BN-CC11 | Bring `refineid/java` (Maven + Actions Dependabot) and `refineid/.github` workflow updates under central reconciliation and overdue tracking. | BN-UCA11, BN-UCA15 | **Enforced** — `refineid/.github` has `.github/dependabot.yml` and `dependabot-overdue.yml`; `refineid/java` has `dependabot_security_updates`, nightly `osv-scanner`, `dependabot-verify.yml`, `dependabot-overdue.yml`, Maven `pom.xml` policy coverage in `dependabot-policy.json` and `dependabot-controller.yml`, and active `refineid-dependabot-automerge` GitHub App access. |
| BN-CC12 | Handle Dependabot Cargo cooldown mismatch without noise or cooldown bypass: retain `cargo_lock_version_mismatch` as a merge refusal, stay silent while `waiting_for_vet` (BN-CC1), and avoid immediate `Review` noise when an already-vetted crate's lockfile patch lags Dependabot's declared version inside the 7-day cooldown window. | BN-UCA12 | **Enforced** — Verified forward compatible patch drift whose resolved crate version was published inside the cooldown window waits silently (`waiting_for_cooldown_supersede:*`) for a bounded grace period without merging, verified against crates.io publication timestamps in [dependabot_reconcile.py](https://github.com/refineid/.github/blob/main/scripts/dependabot_reconcile.py). |
| BN-CC13 | Monthly host TLS summary mail policy on `bob.refineid.fi`: retain monthly certificate and TLS probe summaries explicitly as the SMTP liveness heartbeat guarding `BN-L5` for mail delivery. | BN-UCA16 | **Enforced** — Monthly certificate and TLS probe summary timers serve as the explicit SMTP liveness heartbeat. |

## 5. Accepted residual risks

| ID | Residual risk | Bound |
| :--- | :--- | :--- |
| BN-R1 | Upstream `cargo-vet` registries (Mozilla, Google, Bytecode Alliance, ISRG, Embark) may never audit a crate version. | `dependabot-overdue.yml` surfaces the PR after 14 days so the maintainer either writes a local audit in `supply-chain/audits.toml` or closes it. |
| BN-R2 | Both GitHub Actions notifications and the build server's local SMTP mail path could fail simultaneously during a wider outage. | Independent channels (GitHub `notifyd` vs. `bob.refineid.fi` SMTP) avoid single-path blind spots, and the build dashboard (`bob.refineid.fi/ci/`) remains directly inspectable. |
| BN-R3 | A 7-day cooldown delays routine non-security updates by 7 days by design to reduce exposure to freshly published supply-chain compromises. | Bounded to 7 days for non-security updates; GitHub Dependabot security updates and daily advisory scans (`BN-CC6`) surface published vulnerabilities without waiting for weekly cadence. |
| BN-R4 | GitHub Dependabot may hit upstream outages or drop a webhook without opening or rebasing a PR. | Bounded by `bob.refineid.fi`'s independent nightly `cargo-outdated` 8-day staleness watchdog (`BN-CC7`) and the central controller's 12-hour rebase stall escalation. |
