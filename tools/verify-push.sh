#!/bin/sh
# Copyright Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Smart quality gate for pre-push and release verification.
#
# Usage:
#   tools/verify-push.sh                         # full matrix (all lanes, collects all failures)
#   tools/verify-push.sh --full                  # full matrix (all lanes, collects all failures)
#   tools/verify-push.sh --base <rev> --head <rev>  # scoped to affected crates & lanes
#
# Bypassing this gate is prohibited for every contributor, human or AI agent alike.
set -eu

root=$(git rev-parse --show-toplevel)
cd "$root"

# Hooks may run from GUI clients whose PATH lacks the rustup shims.
if command -v brew > /dev/null 2>&1; then
    rustup_bin="$(brew --prefix rustup 2> /dev/null)/bin"
    if [ -d "$rustup_bin" ]; then
        PATH="$rustup_bin:$HOME/.cargo/bin:$PATH"
        export PATH
    fi
fi

mode_arg="--full"
base_rev=""
head_rev="HEAD"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --full)
            mode_arg="--full"
            shift
            ;;
        --base)
            mode_arg="--scoped"
            base_rev="${2:-}"
            shift 2
            ;;
        --head)
            head_rev="${2:-HEAD}"
            shift 2
            ;;
        *)
            echo "verify-push: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

if [ "$mode_arg" = "--scoped" ] && [ -n "$base_rev" ]; then
    scope_env=$(PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/push-scope.py" --root "$root" --base "$base_rev" --head "$head_rev")
else
    scope_env=$(PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/push-scope.py" --root "$root" --full)
fi
eval "$scope_env"

echo "pre-push scope: $SCOPE_MODE ($SCOPE_REASON)"

failed_lanes=""
run_lane() {
    label="$1"
    shift
    echo "=== $label ==="
    if "$@"; then
        return 0
    fi
    echo "FAILED: $label" >&2
    if [ -n "$failed_lanes" ]; then
        failed_lanes="${failed_lanes}
  - ${label}"
    else
        failed_lanes="  - ${label}"
    fi
    return 0
}

run_cargo_for_affected() {
    subcmd="$1"
    shift
    if [ "$RUN_ALL_CRATES" = "1" ] || [ -z "$AFFECTED_PACKAGES" ]; then
        cargo "$subcmd" --workspace "$@"
        return $?
    fi
    PYTHONDONTWRITEBYTECODE=1 python3 -c '
import os, sys
cmd = sys.argv[1]
pkgs = sys.argv[2].split()
args = ["cargo", cmd]
for pkg in pkgs:
    args.extend(["-p", pkg])
args.extend(sys.argv[3:])
os.execvp(args[0], args)
' "$subcmd" "$AFFECTED_PACKAGES" "$@"
}

if [ "$RUN_RUST" = "0" ]; then
    run_lane "source checks (meta-only)" sh "$root/tools/run-source-checks.sh" --meta-only
else
    run_lane "source checks" sh "$root/tools/run-source-checks.sh"

    rustc_sysroot=$(rustc --print sysroot)
    if command -v cygpath > /dev/null 2>&1; then
        rustc_sysroot=$(cygpath -u "$rustc_sysroot")
    else
        rustc_sysroot=$(printf '%s' "$rustc_sysroot" | tr "\\" "/")
    fi
    if [ ! -d "$rustc_sysroot/lib/rustlib/src/rust/library/core/src" ]; then
        echo "pre-push: active Rust toolchain is missing the rust-src component required by trybuild UI tests." >&2
        echo "Install it with: rustup component add rust-src" >&2
        exit 1
    fi

    # Note: do NOT override RUSTFLAGS with -D warnings here; changing RUSTFLAGS
    # invalidates the entire Cargo build cache vs. dev builds. `cargo clippy -- -D warnings`
    # denies both rustc and clippy warnings while keeping target/ warm.
    if [ "$RUN_ALL_CRATES" = "1" ] || [ -n "$AFFECTED_PACKAGES" ]; then
        run_lane "cargo test" run_cargo_for_affected test
        run_lane "cargo clippy" run_cargo_for_affected clippy --all-targets -- -D warnings
    fi

    if [ "${RUN_FUZZ_CHECK:-0}" = "1" ]; then
        run_lane "fuzz target compile check" cargo check --manifest-path "$root/fuzz/Cargo.toml" --bins
    fi

    if [ "$RUN_RAPP_BINDINGS" = "1" ]; then
        # Library alone without dev-dependencies keeps test-vectors off.
        run_lane "clippy refineid-rapp (lib)" cargo clippy -p refineid-rapp -- -D warnings
        run_lane "clippy refineid-rapp (bindings lib)" cargo clippy -p refineid-rapp --features bindings -- -D warnings
        run_lane "clippy refineid-rapp (bindings all-targets)" cargo clippy -p refineid-rapp --features bindings --all-targets -- -D warnings
        run_lane "test refineid-rapp (bindings)" cargo test -p refineid-rapp --features bindings
    fi

    if [ "$RUN_PKCS11_PIN_CHANGE" = "1" ]; then
        run_lane "clippy refineid-pkcs11 (pin-change)" cargo clippy -p refineid-pkcs11 --features pin-change --all-targets -- -D warnings
        run_lane "test refineid-pkcs11 (pin-change)" cargo test -p refineid-pkcs11 --features pin-change
    fi

    if [ "$RUN_CARD_OPS_NO_DEFAULT" = "1" ]; then
        check_card_ops_no_pcsc_tree() {
            if cargo tree -p refineid-card-ops --no-default-features --edges normal,build --locked \
                | grep -Eq '(^|[[:space:]])(refineid-pcsc|pcsc-sys|pcsc) v'; then
                echo "refineid-card-ops --no-default-features must not pull PC/SC dependencies" >&2
                return 1
            fi
        }
        run_lane "verify refineid-card-ops (no-default-features) has no PC/SC deps" check_card_ops_no_pcsc_tree
        run_lane "clippy refineid-card-ops (no-default-features)" cargo clippy -p refineid-card-ops --no-default-features --all-targets -- -D warnings
        run_lane "test refineid-card-ops (no-default-features)" cargo test -p refineid-card-ops --no-default-features
    fi

    if [ "$RUN_DOC_SIGN_NO_DEFAULT" = "1" ]; then
        run_lane "clippy refineid-doc-sign (no-default-features)" cargo clippy -p refineid-doc-sign --no-default-features --all-targets -- -D warnings
        run_lane "test refineid-doc-sign (no-default-features)" cargo test -p refineid-doc-sign --no-default-features
    fi

    if [ "$RUN_DSS_GATE" = "1" ]; then
        run_lane "clippy refineid-doc-sign (testkit)" cargo clippy -p refineid-doc-sign --features testkit --all-targets -- -D warnings
        run_lane "EU DSS validation gate" sh "$root/tools/dss-gate.sh"
    fi

    if [ "$RUN_DOCS" = "1" ]; then
        run_cargo_doc() {
            RUSTDOCFLAGS="-D warnings" run_cargo_for_affected doc --no-deps
        }
        run_lane "cargo doc" run_cargo_doc
        if [ "$RUN_RAPP_BINDINGS" = "1" ]; then
            run_lane "cargo doc refineid-rapp (bindings)" env RUSTDOCFLAGS="-D warnings" cargo doc -p refineid-rapp --features bindings --no-deps
        fi
        if [ "$RUN_PKCS11_PIN_CHANGE" = "1" ]; then
            run_lane "cargo doc refineid-pkcs11 (pin-change)" env RUSTDOCFLAGS="-D warnings" cargo doc -p refineid-pkcs11 --features pin-change --no-deps
        fi
        if [ "$RUN_CARD_OPS_NO_DEFAULT" = "1" ]; then
            run_lane "cargo doc refineid-card-ops (no-default-features)" env RUSTDOCFLAGS="-D warnings" cargo doc -p refineid-card-ops --no-default-features --no-deps
        fi
        if [ "$RUN_DOC_SIGN_NO_DEFAULT" = "1" ]; then
            run_lane "cargo doc refineid-doc-sign (no-default-features)" env RUSTDOCFLAGS="-D warnings" cargo doc -p refineid-doc-sign --no-default-features --no-deps
        fi
    fi

    if [ "$RUN_AUDIT" = "1" ] && command -v cargo-audit > /dev/null 2>&1; then
        run_lane "cargo audit" cargo audit -D warnings
    fi
    if [ "$RUN_VET" = "1" ]; then
        check_vet_prune() {
            (
                set -eu
                tmp_store=$(mktemp -d "${TMPDIR:-/tmp}/refineid-vet-prune.XXXXXX")
                trap 'rm -rf "$tmp_store"' EXIT
                trap 'rm -rf "$tmp_store"; exit 130' INT
                trap 'rm -rf "$tmp_store"; exit 143' TERM
                cp -R "$root/supply-chain/." "$tmp_store/"
                cargo vet prune --locked --store-path "$tmp_store"
                if ! diff -ru "$root/supply-chain" "$tmp_store"; then
                    echo "pre-push: stale cargo-vet entries in supply-chain/; run 'cargo vet prune'" >&2
                    exit 1
                fi
            )
        }
        run_lane "cargo vet" cargo vet --locked
        run_lane "cargo vet prune (check)" check_vet_prune
    fi
fi

if command -v semgrep > /dev/null 2>&1; then
    run_semgrep_check() {
        if [ -n "$base_rev" ]; then
            PYTHONDONTWRITEBYTECODE=1 python3 -c '
import pathlib, subprocess, sys
base, head = sys.argv[1], sys.argv[2]
out = subprocess.check_output(["git", "diff", "--name-only", "--diff-filter=ACMR", "-z", base, head])
files = [p.decode("utf-8") for p in out.split(bytes([0])) if p and pathlib.Path(p.decode("utf-8")).is_file()]
if not files:
    sys.exit(0)
sys.exit(subprocess.call(["semgrep", "scan", "--config", "p/default", "--metrics=off", "--disable-version-check", "--error", "--", *files]))
' "$base_rev" "$head_rev"
        else
            semgrep scan --config p/default --metrics=off --disable-version-check --error
        fi
    }
    run_lane "semgrep" run_semgrep_check
fi

if ! git diff --exit-code --quiet; then
    echo "pre-push: working tree has unstaged modifications" >&2
    if [ -n "$failed_lanes" ]; then
        failed_lanes="${failed_lanes}
  - clean working tree"
    else
        failed_lanes="  - clean working tree"
    fi
fi

if [ -n "$failed_lanes" ]; then
    echo "" >&2
    echo "pre-push FAILED in the following lanes:" >&2
    printf '%s\n' "$failed_lanes" >&2
    exit 1
fi

echo "pre-push gates passed ($SCOPE_MODE)"
