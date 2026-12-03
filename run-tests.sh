#!/usr/bin/env bash
set -euo pipefail

# Run the cert-check test suite (unit, integration, and formal invariant tests).
# Any extra arguments are forwarded directly to `cargo test` (for example:
# `./run-tests.sh aws_` or `./run-tests.sh -- --nocapture`).

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$repo_root"

exec cargo test "$@"
