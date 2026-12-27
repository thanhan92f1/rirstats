#!/bin/sh
# Build a single-file zipapp: python3 rirstats.pyz <command> ...
# The package has no runtime dependencies, so the archive is self-contained.
set -eu
out=${1:-dist/rirstats.pyz}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp -R src/rirstats "$stage/"
find "$stage" -name '__pycache__' -prune -exec rm -rf {} +
cat > "$stage/__main__.py" <<'PY'
import sys

from rirstats.cli import main

sys.exit(main())
PY
mkdir -p "$(dirname "$out")"
python -m zipapp "$stage" -p "/usr/bin/env python3" -o "$out"
echo "built $out"
