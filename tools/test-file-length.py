#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/check-file-length.py."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

MODULE_PATH = pathlib.Path(__file__).with_name("check-file-length.py")
SPEC = importlib.util.spec_from_file_location("check_file_length", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class FileLengthPolicyTests(unittest.TestCase):
    def _write(self, root: pathlib.Path, rel: str, lines: int) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("// line\n" * lines, encoding="utf-8")

    def test_accepts_files_within_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write(root, "crates/demo/src/lib.rs", MOD.MAX_LINES)
            self.assertEqual(MOD.check_files(root, {}), [])

    def test_rejects_new_file_over_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._write(root, "crates/demo/src/big.rs", MOD.MAX_LINES + 1)
            errors = MOD.check_files(root, {})
            self.assertEqual(len(errors), 1)
            self.assertIn("exceeds the 500-line limit", errors[0])

    def test_ratchet_allows_unchanged_and_rejects_growth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rel = "crates/demo/src/legacy.rs"
            self._write(root, rel, 650)
            self.assertEqual(MOD.check_files(root, {rel: 650}), [])
            self._write(root, rel, 651)
            errors = MOD.check_files(root, {rel: 650})
            self.assertEqual(len(errors), 1)
            self.assertIn("grew past its ratchet cap of 650", errors[0])

    def test_ratchet_flags_stale_entries_once_file_shrinks_or_vanishes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rel = "crates/demo/src/shrunk.rs"
            self._write(root, rel, 400)
            errors = MOD.check_files(root, {rel: 650, "crates/demo/src/gone.rs": 700})
            self.assertEqual(len(errors), 2)


if __name__ == "__main__":
    unittest.main()
