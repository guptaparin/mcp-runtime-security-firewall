#!/usr/bin/env bash
# Starts the firewall daemon and the console. Ctrl+C stops both.
#   ./start.sh             (add --build after pulling changes)
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python="$root/.venv/bin/python"
[ -x "$python" ] || [ ! -x "$root/.venv/Scripts/python.exe" ] || python="$root/.venv/Scripts/python.exe"  # Git Bash
if [ ! -x "$python" ]; then
  echo "First run: creating .venv ..."
  "$(command -v python3 || command -v python)" -m venv "$root/.venv"
  python="$root/.venv/bin/python"
  [ -x "$python" ] || python="$root/.venv/Scripts/python.exe"
fi
if ! "$python" -c "import mcpfw.launcher, uvicorn, onnxruntime" 2>/dev/null; then
  echo "Installing Python dependencies (needs the network) ..."
  "$python" -m pip install -e "$root[dev]"
fi
exec "$python" -m mcpfw.launcher "$@"
