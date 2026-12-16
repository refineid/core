#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/check-separate-tests.py."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "check-separate-tests.py"
SPEC = importlib.util.spec_from_file_location("check_separate_tests", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class SeparateTestsPolicyTest(unittest.TestCase):
    def test_accepts_out_of_line_test_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "crates/demo/src/lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text("pub fn add(a: u32, b: u32) -> u32 { a + b }\n\n#[cfg(test)]\nmod tests;\n")
            tests = root / "crates/demo/src/tests.rs"
            tests.write_text("#[test]\nfn works() { assert_eq!(super::add(1, 2), 3); }\n")
            self.assertEqual(MOD.check_repo(root), [])

    def test_rejects_inline_cfg_test_module(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "crates/demo/src/foo.rs"
            src.parent.mkdir(parents=True)
            src.write_text("#[cfg(test)]\nmod tests {\n    #[test]\n    fn bad() {}\n}\n")
            errors = MOD.check_repo(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("inline test module", errors[0])

    def test_rejects_bare_test_attribute_in_production_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "crates/demo/src/foo.rs"
            src.parent.mkdir(parents=True)
            src.write_text("#[test]\nfn stray() {}\n")
            errors = MOD.check_repo(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("#[test]", errors[0])

    def test_ignores_test_attribute_in_comments_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "crates/demo/src/foo.rs"
            src.parent.mkdir(parents=True)
            src.write_text('/// Mentioning `#[test]` in docs is fine.\npub const S: &str = "#[test]";\n')
            self.assertEqual(MOD.check_repo(root), [])

    def test_accepts_split_test_submodules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            part = root / "crates/demo/src/foo/tests/part_1.rs"
            part.parent.mkdir(parents=True)
            part.write_text("#[test]\nfn ok() {}\n")
            self.assertEqual(MOD.check_repo(root), [])


if __name__ == "__main__":
    unittest.main()
