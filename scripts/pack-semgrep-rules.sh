#!/usr/bin/env bash
# Build data/semgrep-rules/rules.json from the scanner image. Run again whenever that image is rebuilt.
# The output stays out of Git: the Semgrep rules have their own licence, which limits redistribution.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data/semgrep-rules
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$PWD/data/semgrep-rules:/rules" -v "$PWD/scripts/pack-semgrep-rules.py:/pack.py:ro" \
  "${GATE_SCANNER_IMAGE:-code-audit-kit/static:0.1.0}" python -I /pack.py
