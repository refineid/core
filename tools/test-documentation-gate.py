#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Usage: python3 -B tools/test-documentation-gate.py."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('documentation-gate.py').resolve()


class DocumentationGateTests(unittest.TestCase):
    def setUp(self):
        self.env = os.environ.copy()
        # Hooks export repository-local Git variables; fixture repos must not
        # inherit their parent's index or object directory.
        for key in subprocess.check_output(['git', 'rev-parse', '--local-env-vars'], text=True).split():
            self.env.pop(key, None)
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'user.name', 'Synthetic Author')
        self.git('config', 'user.email', 'author@example.com')
        self.write('README.md', 'Read me\n')
        self.write('source.swift', 'let value = 1\n')
        self.commit()
        self.base = self.git('rev-parse', 'HEAD').strip()
        self.git('update-ref', 'refs/remotes/origin/main', self.base)

    def tearDown(self):
        self.directory.cleanup()

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, text=True, stderr=subprocess.PIPE, env=self.env)

    def write(self, path, content):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def commit(self):
        self.git('add', '.')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Synthetic change')

    def gate(self, mode='commit', old=None):
        data = ''
        if mode == 'push':
            data = f'refs/heads/topic {self.git("rev-parse", "HEAD").strip()} refs/heads/topic {old or "0" * 40}\n'
        return subprocess.run(['python3', '-B', str(SCRIPT), mode, 'origin'], cwd=self.root, input=data, text=True, capture_output=True, env=self.env)

    def test_meta_commit_checks_the_staged_header(self):
        for name in ["tools/documentation-gate.py", "tools/check-spdx-headers.py",
                     "tools/verify-commit.sh", "git/hook/pre-commit"]:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(SCRIPT.parent.parent / name, target)
        (self.root / "tools/run-source-checks.sh").write_bytes(b'test "$1" = "--meta-only"\n')
        self.git("config", "user.name", "Petri Koistinen")
        self.git("config", "user.email", "petri.koistinen@refineid.fi")
        self.git("config", "core.hooksPath", "git/hook")
        script = "tools/new script.sh"
        self.write(script, "exit 0\n")
        self.git("add", script)
        self.write(script, "# Copyright 2026 Petri Koistinen\n# SPDX-License-Identifier: Apache-2.0\n")
        with self.assertRaises(subprocess.CalledProcessError) as failed:
            self.git("hook", "run", "pre-commit")
        self.assertIn(script + ": expected:", failed.exception.stderr)
        self.git("add", script)
        self.write(script, "exit 0\n")
        self.git("hook", "run", "pre-commit")

    def test_prose_uses_index_not_worktree(self):
        self.write('README.md', 'Updated\n')
        self.git('add', '.')
        self.write('README.md', '[broken](missing.md)\n')
        self.assertEqual(self.gate().returncode, 0)

    def test_mixed_unknown_and_executable_are_strict(self):
        for path in ['source.swift', 'unknown.md', 'Documentation/protocol/spec.md', 'Scripts/check.sh']:
            with self.subTest(path=path):
                self.git('reset', '--hard', self.base)
                self.git('clean', '-fdq')
                self.write('README.md', 'Updated\n')
                self.write(path, 'Changed\n')
                self.git('add', '.')
                self.assertEqual(self.gate().returncode, 1)
        self.git('reset', '--hard', self.base)
        self.git('update-index', '--chmod=+x', 'README.md')
        self.assertEqual(self.gate().returncode, 1)

    def test_executable_document_is_strict(self):
        self.write('README.md', '#!/bin/sh\necho executable\n')
        self.git('add', '.')
        self.assertEqual(self.gate().returncode, 1)

    def test_links_and_whitespace(self):
        for content in ['Trailing space \n', '[missing](absent.md)\n']:
            self.write('README.md', content)
            self.git('add', '.')
            self.assertEqual(self.gate().returncode, 2)
        self.write('README.md', '[source](source.swift)\n')
        self.git('add', '.')
        self.assertEqual(self.gate().returncode, 0)

    def test_rename_from_code_is_strict(self):
        self.git('mv', 'source.swift', 'AGENTS.md')
        self.assertEqual(self.gate().returncode, 1)

    def test_document_deletion_is_strict(self):
        self.git('rm', 'README.md')
        self.assertEqual(self.gate().returncode, 1)

    def test_symlink_is_strict(self):
        self.write('README.md', 'source.swift')
        blob = self.git('hash-object', '-w', 'README.md').strip()
        self.git('update-index', '--cacheinfo', f'120000,{blob},README.md')
        self.assertEqual(self.gate().returncode, 1)

    def test_push_new_and_existing_branch(self):
        self.write('README.md', 'Updated\n')
        self.commit()
        self.assertEqual(self.gate('push').returncode, 0)
        self.assertEqual(self.gate('push', self.base).returncode, 0)

    def test_push_reverted_code_is_strict(self):
        self.write('source.swift', 'Changed\n')
        self.commit()
        self.write('source.swift', 'let value = 1\n')
        self.write('README.md', 'Updated\n')
        self.commit()
        self.assertEqual(self.gate('push').returncode, 1)

    def test_push_without_base_is_strict(self):
        self.write('README.md', 'Updated\n')
        self.commit()
        self.git('update-ref', '-d', 'refs/remotes/origin/main')
        self.assertEqual(self.gate('push').returncode, 1)

    def test_push_sha256_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.check_call(
                ['git', 'init', '-q', '-b', 'main', '--object-format=sha256'],
                cwd=root,
                env=self.env,
            )
            subprocess.check_call(['git', 'config', 'user.name', 'Synthetic Author'], cwd=root, env=self.env)
            subprocess.check_call(['git', 'config', 'user.email', 'author@example.com'], cwd=root, env=self.env)
            (root / 'Documentation' / 'reference').mkdir(parents=True)
            (root / 'Documentation' / 'reference' / 'pace.md').write_text('Initial\n')
            subprocess.check_call(['git', 'add', '.'], cwd=root, env=self.env)
            subprocess.check_call(
                ['git', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Initial'],
                cwd=root,
                env=self.env,
            )
            base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True, env=self.env).strip()
            self.assertEqual(len(base), 64)
            subprocess.check_call(['git', 'update-ref', 'refs/remotes/origin/main', base], cwd=root, env=self.env)

            (root / 'Documentation' / 'reference' / 'pace.md').write_text('Updated\n')
            subprocess.check_call(['git', 'add', '.'], cwd=root, env=self.env)
            subprocess.check_call(
                ['git', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Doc update'],
                cwd=root,
                env=self.env,
            )
            head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True, env=self.env).strip()
            for old in ('0' * 64, base):
                res = subprocess.run(
                    ['python3', '-B', str(SCRIPT), 'push', 'origin'],
                    cwd=root,
                    input=f'refs/heads/main {head} refs/heads/main {old}\n',
                    text=True,
                    capture_output=True,
                    env=self.env,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == '__main__':
    unittest.main()
