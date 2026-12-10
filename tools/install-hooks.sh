#!/bin/sh
# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
# Keep this script 100% POSIX sh compatible.
# Enable this repository's shared git hooks (one-time, per clone).
#
# core.hooksPath is a local setting git does not apply automatically on clone,
# so each working copy runs this once. It points git at the tracked git/hook
# directory, activating the once-a-day version date stamp and the mandatory
# quality gates: fast checks at commit, the full floor at push.
set -eu

root=$(git rev-parse --show-toplevel)
chmod +x "$root/git/hook/"* "$root/tools/"*.sh
git -C "$root" config core.hooksPath git/hook
echo "git hooks enabled: core.hooksPath = git/hook"
