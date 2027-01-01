#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Usage: python3 -B tools/test-push-scope.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).with_name("push-scope.py").resolve()
SPEC = importlib.util.spec_from_file_location("push_scope", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
push_scope = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(push_scope)


class PushScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir_to_pkg = {
            "crates/apdu": "refineid-apdu",
            "crates/emrtd": "refineid-emrtd",
            "crates/rapp": "refineid-rapp",
            "crates/pkcs11": "refineid-pkcs11",
            "crates/card-ops": "refineid-card-ops",
            "crates/doc-sign": "refineid-doc-sign",
            "tools/xtask": "xtask",
        }
        self.rev_deps = {
            "refineid-apdu": {"refineid-emrtd", "refineid-card-ops", "refineid-pkcs11", "refineid-doc-sign"},
            "refineid-emrtd": set(),
            "refineid-rapp": {"refineid-doc-sign"},
            "refineid-card-ops": {"refineid-pkcs11"},
            "refineid-pkcs11": set(),
            "refineid-doc-sign": set(),
            "xtask": set(),
        }
        self.all_pkgs = set(self.dir_to_pkg.values())

    def classify(self, paths: list[str]) -> dict[str, object]:
        return push_scope.classify_paths(paths, self.dir_to_pkg, self.rev_deps, self.all_pkgs)

    def test_meta_only_skips_rust(self) -> None:
        scope = self.classify([
            ".github/workflows/core-quality.yml",
            "git/hook/pre-push",
            "tools/verify-push.sh",
            "Documentation/reference/pace.md",
        ])
        self.assertEqual(scope["SCOPE_MODE"], "meta")
        self.assertFalse(scope["RUN_RUST"])
        self.assertFalse(scope["RUN_DSS_GATE"])
        self.assertFalse(scope["RUN_FUZZ_CHECK"])
        self.assertFalse(scope["RUN_AUDIT"])

    def test_leaf_crate_scopes_tightly(self) -> None:
        scope = self.classify(["crates/emrtd/src/lib.rs"])
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertEqual(scope["AFFECTED_PACKAGES"], ["refineid-emrtd"])
        self.assertTrue(scope["RUN_RUST"])
        self.assertFalse(scope["RUN_RAPP_BINDINGS"])
        self.assertFalse(scope["RUN_PKCS11_PIN_CHANGE"])
        self.assertFalse(scope["RUN_CARD_OPS_NO_DEFAULT"])
        self.assertFalse(scope["RUN_DSS_GATE"])
        self.assertTrue(scope["RUN_FUZZ_CHECK"])
        self.assertFalse(scope["RUN_AUDIT"])

    def test_base_crate_expands_reverse_dependencies(self) -> None:
        scope = self.classify(["crates/apdu/src/lib.rs"])
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertEqual(
            scope["AFFECTED_PACKAGES"],
            [
                "refineid-apdu",
                "refineid-card-ops",
                "refineid-doc-sign",
                "refineid-emrtd",
                "refineid-pkcs11",
            ],
        )
        self.assertFalse(scope["RUN_RAPP_BINDINGS"])
        self.assertTrue(scope["RUN_PKCS11_PIN_CHANGE"])
        self.assertTrue(scope["RUN_CARD_OPS_NO_DEFAULT"])
        self.assertTrue(scope["RUN_DOC_SIGN_NO_DEFAULT"])
        self.assertTrue(scope["RUN_DSS_GATE"])

    def test_rapp_triggers_bindings_and_dependent_doc_sign(self) -> None:
        scope = self.classify(["crates/rapp/src/lib.rs"])
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertEqual(scope["AFFECTED_PACKAGES"], ["refineid-doc-sign", "refineid-rapp"])
        self.assertTrue(scope["RUN_RAPP_BINDINGS"])
        self.assertTrue(scope["RUN_DSS_GATE"])
        self.assertFalse(scope["RUN_PKCS11_PIN_CHANGE"])

    def test_dss_gate_script_triggers_dss_lane(self) -> None:
        scope = self.classify(["tools/dss-gate.sh"])
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertTrue(scope["RUN_DSS_GATE"])
        self.assertEqual(scope["AFFECTED_PACKAGES"], ["refineid-doc-sign"])

    def test_supply_chain_change_falls_back_to_full(self) -> None:
        for path in ("Cargo.toml", "Cargo.lock", "supply-chain/audits.toml", "rust-toolchain.toml"):
            with self.subTest(path=path):
                scope = self.classify([path])
                self.assertEqual(scope["SCOPE_MODE"], "full")
                self.assertTrue(scope["RUN_AUDIT"])
                self.assertTrue(scope["RUN_VET"])
                self.assertTrue(scope["RUN_DSS_GATE"])

    def test_fuzz_target_change_scopes_to_fuzz_check(self) -> None:
        scope = self.classify(["fuzz/fuzz_targets/cms.rs"])
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertEqual(scope["AFFECTED_PACKAGES"], [])
        self.assertTrue(scope["RUN_RUST"])
        self.assertFalse(scope["RUN_ALL_CRATES"])
        self.assertTrue(scope["RUN_FUZZ_CHECK"])
        self.assertFalse(scope["RUN_DOCS"])

    def test_non_fuzz_leaf_crate_skips_fuzz_check(self) -> None:
        scope = self.classify(["crates/pkcs11/src/lib.rs"])
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertFalse(scope["RUN_FUZZ_CHECK"])

    def test_unknown_path_fails_safe_to_full(self) -> None:
        scope = self.classify(["unexpected/new-file.txt"])
        self.assertEqual(scope["SCOPE_MODE"], "full")


if __name__ == "__main__":
    unittest.main()
