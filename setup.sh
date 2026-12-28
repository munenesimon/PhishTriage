#!/usr/bin/env bash
# Linux/macOS setup: ./setup.sh
set -u
cd "$(dirname "$0")"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || { echo "Python 3.11+ required"; exit 1; }
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
if pip install --require-hashes --no-deps -r requirements.lock; then
  echo "Installed the locked versions (hashes checked), including all optional features."
else
  echo "The locked install failed; falling back to version ranges (not hash-checked)."
  pip install -r requirements.txt || { echo "CORE INSTALL FAILED"; exit 1; }
  echo "Optional packages:"
  grep -v '^\s*#' requirements-optional.txt | sed 's/#.*//' | while read -r spec; do
    [ -z "$spec" ] && continue
    if pip install "$spec" >/dev/null 2>&1; then echo "  $spec: installed"; else echo "  $spec: NOT installed (feature unavailable)"; fi
  done
fi
pip install pytest pypdf cryptography >/dev/null 2>&1
echo "Done. Run: python -m pytest -q   then   streamlit run app.py"
