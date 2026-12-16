#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Enforce that Rust unit tests live in separate files, not inline in production code."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

_RAW_STR_RE = re.compile(r'(?:b|c)?r(#*)"')
_STR_RE = re.compile(r'(?:b|c)?"')
_CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\([^]]*\btest\b[^]]*\)\s*\]", re.DOTALL)
_TEST_ATTR_RE = re.compile(r"#\[\s*(?:[\w:]+::)?test\b")

_TEST_FILE_SUFFIXES = (
    "_tests.rs",
    "_test.rs",
    "_interop.rs",
)
_TEST_FILE_NAMES = {
    "tests.rs",
    "test.rs",
    "interop.rs",
    "fixtures.rs",
    "testkit.rs",
    "test_support.rs",
    "test_util.rs",
}
_TEST_DIR_NAMES = {
    "tests",
    "authorization_tests",
}


def is_dedicated_test_file(rel: pathlib.Path) -> bool:
    """Return True if `rel` is a dedicated test or test-support file."""
    if rel.name in _TEST_FILE_NAMES:
        return True
    if any(rel.name.endswith(suffix) for suffix in _TEST_FILE_SUFFIXES):
        return True
    if any(part in _TEST_DIR_NAMES for part in rel.parts[:-1]):
        return True
    if any(part.endswith("_tests") or part.endswith("_interop") for part in rel.parts[:-1]):
        return True
    return False


def strip_comments_and_strings(src: str) -> str:
    """Replace Rust comments and string/char literals with spaces, preserving newlines."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            if j == -1:
                j = n
            out.append(" " * (j - i))
            i = j
            continue
        if src.startswith("/*", i):
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
            continue
        if c in ("r", "b", "c"):
            m = _RAW_STR_RE.match(src, i)
            if m:
                closing = '"' + m.group(1)
                end = src.find(closing, m.end())
                end = n if end == -1 else end + len(closing)
                out.append(re.sub(r"[^\n]", " ", src[i:end]))
                i = end
                continue
        if c in ('"', "b", "c"):
            m = _STR_RE.match(src, i)
            if m:
                j = m.end()
                while j < n:
                    if src[j] == "\\":
                        j += 2
                    elif src[j] == '"':
                        j += 1
                        break
                    else:
                        j += 1
                out.append(re.sub(r"[^\n]", " ", src[i:j]))
                i = j
                continue
        if src.startswith("b'", i):
            j = i + 2
            if j < n and src[j] == "\\":
                j += 2
                while j < n and src[j] != "'":
                    j += 1
            else:
                j += 1
            if j < n and src[j] == "'":
                j += 1
            out.append(" " * (j - i))
            i = j
            continue
        if c == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 2
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    j += 1
                    out.append(" " * (j - i))
                    i = j
                    continue
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                out.append("   ")
                i += 3
                continue
        out.append(c)
        i += 1
    return "".join(out)


def find_violations_in_source(rel: pathlib.Path, src: str) -> list[str]:
    """Return policy violation messages for a single non-test Rust file."""
    cleaned = strip_comments_and_strings(src)
    violations: list[str] = []

    # 1. Detect inline #[cfg(...test...)] ... mod <name> {
    inline_mod_re = re.compile(
        r"#\[\s*cfg\s*\([^]]*\btest\b[^]]*\)\s*\]"
        r"(?:\s*#\[[^\]]*\])*"
        r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(\w+)\s*\{",
        re.DOTALL,
    )
    for m in inline_mod_re.finditer(cleaned):
        line = cleaned[: m.start()].count("\n") + 1
        violations.append(
            f"{rel.as_posix()}:{line}: inline test module `mod {m.group(1)} {{ ... }}` "
            "is forbidden (move it to a separate test file and declare `mod ...;`)"
        )

    # 2. Detect bare #[test] / #[tokio::test] in non-test files
    if not violations:
        for m in _TEST_ATTR_RE.finditer(cleaned):
            line = cleaned[: m.start()].count("\n") + 1
            violations.append(
                f"{rel.as_posix()}:{line}: `#[test]` in a production source file is forbidden "
                "(move tests to a separate test file)"
            )

    return violations


def iter_rust_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Return sorted relative paths of all `.rs` files under `crates/` and `tools/`."""
    files: list[pathlib.Path] = []
    for base in ("crates", "tools"):
        base_dir = root / base
        if not base_dir.is_dir():
            continue
        for path in sorted(base_dir.rglob("*.rs")):
            if "target" in path.parts:
                continue
            files.append(path.relative_to(root))
    return files


def check_repo(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rel in iter_rust_files(root):
        if is_dedicated_test_file(rel):
            continue
        src = (root / rel).read_text(encoding="utf-8")
        errors.extend(find_violations_in_source(rel, src))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Repository root directory",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    errors = check_repo(root)
    if errors:
        for err in errors:
            print(f"separate-tests policy: {err}", file=sys.stderr)
        return 1
    print("separate-tests policy: clean (all tests in separate files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
