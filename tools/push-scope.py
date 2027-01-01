#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Compute the minimal sound verification scope for a git diff range.

Usage:
  python3 -B tools/push-scope.py --base <rev> --head <rev>
  python3 -B tools/push-scope.py --full

Prints POSIX sh variable assignments describing which verification lanes
must run. Any unrecognized path, missing base, or metadata failure fails
safe to SCOPE_MODE=full.
"""

from __future__ import annotations

import argparse
from collections import deque
import json
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

META_EXACT = {
    ".editorconfig",
    ".gitignore",
    "AGENTS.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
}

META_PREFIXES = (
    ".github/",
    "Documentation/",
    "git/hook/",
)

SUPPLY_CHAIN_EXACT = {
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain.toml",
}

SUPPLY_CHAIN_PREFIXES = (
    ".cargo/",
    "supply-chain/",
)

DSS_PREFIXES = ("tools/dss-gate/",)
DSS_EXACT = {"tools/dss-gate.sh"}
RAPP_VECTORS_PREFIXES = ("tools/rapp-vectors/",)
FUZZ_PREFIX = "fuzz/"
FUZZ_PACKAGES = frozenset({
    "refineid-apdu",
    "refineid-atr",
    "refineid-ber",
    "refineid-cms",
    "refineid-doc-sign",
    "refineid-emrtd",
    "refineid-pace",
    "refineid-pkcs15",
    "refineid-rapp",
    "refineid-x509",
})


def is_meta_path(path: str) -> bool:
    if path in META_EXACT or path.startswith(META_PREFIXES):
        return True
    if path.startswith("tools/") and "/" not in path[len("tools/") :]:
        if path in DSS_EXACT:
            return False
        if path.endswith((".sh", ".py")):
            return True
    return False


def is_supply_chain_path(path: str) -> bool:
    return (
        path in SUPPLY_CHAIN_EXACT
        or path.endswith("/Cargo.toml")
        or path.startswith(SUPPLY_CHAIN_PREFIXES)
    )


def load_workspace_graph(
    root: Path,
) -> tuple[dict[str, str], dict[str, set[str]], set[str]]:
    """Return (dir_rel -> pkg_name, pkg_name -> reverse_dependents, all_pkgs)."""
    raw = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=root,
        text=True,
    )
    meta = json.loads(raw)
    ws_root = Path(meta["workspace_root"]).resolve()
    packages = meta["packages"]
    ws_ids = set(meta["workspace_members"])

    dir_to_pkg: dict[str, str] = {}
    ws_pkgs: set[str] = set()
    rev_deps: dict[str, set[str]] = {}

    for pkg in packages:
        if pkg["id"] not in ws_ids:
            continue
        name = pkg["name"]
        ws_pkgs.add(name)
        rev_deps.setdefault(name, set())
        manifest_dir = Path(pkg["manifest_path"]).resolve().parent
        rel = manifest_dir.relative_to(ws_root).as_posix()
        dir_to_pkg[rel] = name

    for pkg in packages:
        if pkg["id"] not in ws_ids:
            continue
        name = pkg["name"]
        for dep in pkg.get("dependencies", []):
            dep_name = dep["name"]
            if dep_name in ws_pkgs and dep_name != name:
                rev_deps.setdefault(dep_name, set()).add(name)

    return dir_to_pkg, rev_deps, ws_pkgs


def map_path_to_package(path: str, dir_to_pkg: dict[str, str]) -> str | None:
    best_match: tuple[int, str] | None = None
    for pkg_dir, pkg_name in dir_to_pkg.items():
        if pkg_dir == ".":
            continue
        prefix = f"{pkg_dir}/"
        if path == pkg_dir or path.startswith(prefix):
            if best_match is None or len(pkg_dir) > best_match[0]:
                best_match = (len(pkg_dir), pkg_name)
    return best_match[1] if best_match is not None else None


def reverse_closure(seeds: set[str], rev_deps: dict[str, set[str]]) -> set[str]:
    visited = set(seeds)
    queue: deque[str] = deque(seeds)
    while queue:
        current = queue.popleft()
        for dependent in rev_deps.get(current, ()):
            if dependent not in visited:
                visited.add(dependent)
                queue.append(dependent)
    return visited


def full_scope(all_pkgs: set[str] | None = None, reason: str = "full") -> dict[str, object]:
    return {
        "SCOPE_MODE": "full",
        "SCOPE_REASON": reason,
        "AFFECTED_PACKAGES": sorted(all_pkgs) if all_pkgs else [],
        "RUN_RUST": True,
        "RUN_ALL_CRATES": True,
        "RUN_RAPP_BINDINGS": True,
        "RUN_RAPP_VECTORS": True,
        "RUN_PKCS11_PIN_CHANGE": True,
        "RUN_CARD_OPS_NO_DEFAULT": True,
        "RUN_DOC_SIGN_NO_DEFAULT": True,
        "RUN_DSS_GATE": True,
        "RUN_FUZZ_CHECK": True,
        "RUN_DOCS": True,
        "RUN_AUDIT": True,
        "RUN_VET": True,
    }


def classify_paths(
    paths: list[str],
    dir_to_pkg: dict[str, str],
    rev_deps: dict[str, set[str]],
    all_pkgs: set[str],
) -> dict[str, object]:
    if not paths:
        return full_scope(all_pkgs, "empty diff range")

    if all(is_meta_path(p) for p in paths):
        return {
            "SCOPE_MODE": "meta",
            "SCOPE_REASON": "non-Rust scripts, hooks, workflows, or docs only",
            "AFFECTED_PACKAGES": [],
            "RUN_RUST": False,
            "RUN_ALL_CRATES": False,
            "RUN_RAPP_BINDINGS": False,
            "RUN_RAPP_VECTORS": False,
            "RUN_PKCS11_PIN_CHANGE": False,
            "RUN_CARD_OPS_NO_DEFAULT": False,
            "RUN_DOC_SIGN_NO_DEFAULT": False,
            "RUN_DSS_GATE": False,
            "RUN_FUZZ_CHECK": False,
            "RUN_DOCS": False,
            "RUN_AUDIT": False,
            "RUN_VET": False,
        }

    seed_pkgs: set[str] = set()
    run_dss_explicit = False
    run_rapp_vectors = False
    run_fuzz_explicit = False

    for path in paths:
        if is_meta_path(path):
            continue
        if is_supply_chain_path(path):
            return full_scope(all_pkgs, f"workspace/supply-chain file changed ({path})")
        if path.startswith(FUZZ_PREFIX):
            run_fuzz_explicit = True
            continue
        if path in DSS_EXACT or path.startswith(DSS_PREFIXES):
            run_dss_explicit = True
            if "refineid-doc-sign" in all_pkgs:
                seed_pkgs.add("refineid-doc-sign")
            continue
        if path.startswith(RAPP_VECTORS_PREFIXES):
            run_rapp_vectors = True
            if "refineid-rapp" in all_pkgs:
                seed_pkgs.add("refineid-rapp")
            continue
        pkg = map_path_to_package(path, dir_to_pkg)
        if pkg is None:
            return full_scope(all_pkgs, f"unclassified path ({path})")
        seed_pkgs.add(pkg)

    affected = reverse_closure(seed_pkgs, rev_deps)
    if not affected:
        if run_fuzz_explicit:
            return {
                "SCOPE_MODE": "scoped",
                "SCOPE_REASON": "fuzz targets changed",
                "AFFECTED_PACKAGES": [],
                "RUN_RUST": True,
                "RUN_ALL_CRATES": False,
                "RUN_RAPP_BINDINGS": False,
                "RUN_RAPP_VECTORS": False,
                "RUN_PKCS11_PIN_CHANGE": False,
                "RUN_CARD_OPS_NO_DEFAULT": False,
                "RUN_DOC_SIGN_NO_DEFAULT": False,
                "RUN_DSS_GATE": False,
                "RUN_FUZZ_CHECK": True,
                "RUN_DOCS": False,
                "RUN_AUDIT": False,
                "RUN_VET": False,
            }
        return full_scope(all_pkgs, "no workspace package mapped")

    if "xtask" in seed_pkgs:
        # Policy checker changes must re-check the full workspace magic-number policy.
        run_all_crates = False
    else:
        run_all_crates = affected == all_pkgs

    rapp_affected = "refineid-rapp" in affected or run_rapp_vectors
    pkcs11_affected = "refineid-pkcs11" in affected
    card_ops_affected = "refineid-card-ops" in affected
    doc_sign_affected = "refineid-doc-sign" in affected or run_dss_explicit
    fuzz_affected = run_fuzz_explicit or bool(affected & FUZZ_PACKAGES)

    return {
        "SCOPE_MODE": "scoped",
        "SCOPE_REASON": f"affected crates: {' '.join(sorted(affected))}",
        "AFFECTED_PACKAGES": sorted(affected),
        "RUN_RUST": True,
        "RUN_ALL_CRATES": run_all_crates,
        "RUN_RAPP_BINDINGS": rapp_affected,
        "RUN_RAPP_VECTORS": rapp_affected,
        "RUN_PKCS11_PIN_CHANGE": pkcs11_affected,
        "RUN_CARD_OPS_NO_DEFAULT": card_ops_affected,
        "RUN_DOC_SIGN_NO_DEFAULT": doc_sign_affected,
        "RUN_DSS_GATE": doc_sign_affected,
        "RUN_FUZZ_CHECK": fuzz_affected,
        "RUN_DOCS": True,
        "RUN_AUDIT": False,
        "RUN_VET": False,
    }


def changed_paths(root: Path, base: str, head: str) -> list[str]:
    out = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head],
        cwd=root,
    )
    return [p.decode("utf-8") for p in out.split(bytes([0])) if p]


def emit_shell(scope: dict[str, object]) -> str:
    lines: list[str] = []
    for key, value in scope.items():
        if isinstance(value, bool):
            encoded = "1" if value else "0"
        elif isinstance(value, list):
            encoded = " ".join(str(v) for v in value)
        else:
            encoded = str(value)
        lines.append(f"{key}={shlex.quote(encoded)}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute push verification scope.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base", default=None)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        dir_to_pkg, rev_deps, all_pkgs = load_workspace_graph(args.root)
        if args.full or not args.base:
            scope = full_scope(all_pkgs, "explicit --full" if args.full else "no base revision")
        else:
            paths = changed_paths(args.root, args.base, args.head)
            scope = classify_paths(paths, dir_to_pkg, rev_deps, all_pkgs)
    except Exception as exc:
        scope = full_scope(None, f"scope fallback ({exc})")

    if args.json:
        print(json.dumps(scope, indent=2, sort_keys=True))
    else:
        sys.stdout.write(emit_shell(scope))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
