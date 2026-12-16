#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Enforce a 500-line maximum for Rust source files with a shrinking ratchet."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

MAX_LINES = 500
DEFAULT_RATCHET_PATH = pathlib.Path("tools/file-length-ratchet.json")


def iter_rust_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Return sorted relative paths of all `.rs` files under `crates/`."""
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return []
    files: list[pathlib.Path] = []
    for path in sorted(crates_dir.rglob("*.rs")):
        if "target" in path.parts:
            continue
        files.append(path.relative_to(root))
    return files


def count_lines(path: pathlib.Path) -> int:
    """Count newline-delimited lines in a UTF-8 source file."""
    return len(path.read_text(encoding="utf-8").splitlines())


def load_ratchet(path: pathlib.Path) -> dict[str, int]:
    """Load the shrinking-ratchet baseline map."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: ratchet must be a JSON object")
    out: dict[str, int] = {}
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"{path}: invalid ratchet entry {key!r}: {value!r}")
        out[key] = value
    return out


def check_files(
    root: pathlib.Path,
    ratchet: dict[str, int],
    max_lines: int = MAX_LINES,
) -> list[str]:
    """Validate all Rust files against `max_lines` and the shrinking `ratchet`."""
    errors: list[str] = []
    seen: set[str] = set()

    for rel in iter_rust_files(root):
        key = rel.as_posix()
        seen.add(key)
        lines = count_lines(root / rel)
        cap = ratchet.get(key)
        if cap is None:
            if lines > max_lines:
                errors.append(
                    f"{key}: {lines} lines exceeds the {max_lines}-line limit "
                    "(split the file into focused submodules)"
                )
        else:
            if cap <= max_lines:
                errors.append(
                    f"{key}: ratchet cap {cap} <= {max_lines}; remove it from the ratchet"
                )
            elif lines > cap:
                errors.append(
                    f"{key}: {lines} lines grew past its ratchet cap of {cap} "
                    f"(target limit: {max_lines})"
                )
            elif lines <= max_lines:
                errors.append(
                    f"{key}: {lines} lines is now within {max_lines}; "
                    "run `python3 tools/check-file-length.py --update-ratchet` to remove it"
                )

    for key in sorted(ratchet):
        if key not in seen:
            errors.append(
                f"{key}: ratcheted file no longer exists; "
                "run `python3 tools/check-file-length.py --update-ratchet`"
            )

    return errors


def build_ratchet(
    root: pathlib.Path,
    existing: dict[str, int],
    max_lines: int = MAX_LINES,
    allow_new: bool = False,
) -> dict[str, int]:
    """Compute a tightened ratchet map (never raises existing caps)."""
    updated: dict[str, int] = {}
    for rel in iter_rust_files(root):
        key = rel.as_posix()
        lines = count_lines(root / rel)
        if lines <= max_lines:
            continue
        if key in existing:
            updated[key] = min(existing[key], lines)
        elif allow_new:
            updated[key] = lines
    return dict(sorted(updated.items()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Repository root directory",
    )
    parser.add_argument(
        "--ratchet",
        type=pathlib.Path,
        default=DEFAULT_RATCHET_PATH,
        help="Path to the shrinking ratchet JSON file",
    )
    parser.add_argument(
        "--update-ratchet",
        action="store_true",
        help="Tighten the ratchet file for any shrunk or removed files",
    )
    parser.add_argument(
        "--init-ratchet",
        action="store_true",
        help="Initialize the ratchet file with existing files over the limit",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    ratchet_path = args.ratchet if args.ratchet.is_absolute() else root / args.ratchet
    existing = load_ratchet(ratchet_path)

    if args.init_ratchet or args.update_ratchet:
        updated = build_ratchet(root, existing, allow_new=args.init_ratchet)
        ratchet_path.write_text(
            json.dumps(updated, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {len(updated)} ratcheted entries to {ratchet_path.relative_to(root)}")
        return 0

    errors = check_files(root, existing)
    if errors:
        for err in errors:
            print(f"file-length policy: {err}", file=sys.stderr)
        return 1
    print(f"file-length policy: clean (cap {MAX_LINES} lines, {len(existing)} legacy ratcheted)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
