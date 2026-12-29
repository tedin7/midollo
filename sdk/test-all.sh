#!/usr/bin/env bash
# Type-check and run all unit & zero-heap @budget tests across all 11 Midollo Blood packages.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BLOOD_BIN="${BLOOD_BIN:-blood}"

for pkg in "$ROOT"/packages/*; do
  name="$(basename "$pkg")"
  echo "=== [$name] check + test ==="
  (
    cd "$pkg"
    "$BLOOD_BIN" check --all-errors
    "$BLOOD_BIN" test --dev
  )
done
echo "ALL 11 MIDOLLO PACKAGES PASSED!"
