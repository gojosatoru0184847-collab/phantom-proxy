#!/usr/bin/env bash
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
cd -- "$project_dir"
runtime="$(printenv RUNTIME || printf auto)"
if [ "$#" -gt 0 ]; then runtime="$1"; fi
if [ "$runtime" = auto ]; then
  if command -v node >/dev/null 2>&1 && node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' 2>/dev/null; then
    runtime=node
  else
    runtime=python
  fi
fi
case "$runtime" in
  node|nodejs)
    command -v node >/dev/null || { echo 'Node.js >=18 diperlukan.' >&2; exit 1; }
    node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' ||
      { echo 'Node.js >=18 diperlukan.' >&2; exit 1; }
    exec node Backend/server.js
    ;;
  python|python3)
    command -v python3 >/dev/null || { echo 'Python >=3.8 diperlukan.' >&2; exit 1; }
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' ||
      { echo 'Python >=3.8 diperlukan.' >&2; exit 1; }
    exec python3 Backend/server.py
    ;;
  *)
    echo 'Guna: bash start.sh [auto|node|python]' >&2
    exit 2
    ;;
esac
