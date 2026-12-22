#!/usr/bin/env bash
# Run in a checkout, not on a production service. No deployment or service restart.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
test -f Cargo.lock || { echo "Cargo.lock is required for release verification" >&2; exit 1; }
echo "Checking deployment script syntax"
for script in scripts/*.sh; do
    bash -n "$script"
done
echo "Running backup regression tests"
python3 -B - <<'PY'
import sys
import unittest
suite = unittest.defaultTestLoader.discover("tests", pattern="test_*.py")
if not suite.countTestCases():
    sys.exit("No Python regression tests discovered")
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
PY
echo "Running locked Rust tests"
cargo test --locked
echo "Compiling locked release"
cargo build --release --locked
echo "Release verification passed; no services or production data were changed."
