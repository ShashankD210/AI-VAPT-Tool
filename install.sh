#!/usr/bin/env bash
# Safe, unprivileged development/runtime environment bootstrap.
# This script intentionally does not install OS packages, create privileged
# services, alter firewall rules, create databases, or run the application.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
INSTALL_DIR="${INSTALL_DIR:-${SCRIPT_DIR}/.venv}"
EXTRAS="scan,report"

usage() {
    cat <<'EOF'
Usage: ./install.sh [--dev] [--help]

Options:
  --dev     Also install development/test dependencies.
  --help    Show this help.

Environment:
  PYTHON       Python executable (default: python3)
  INSTALL_DIR  Virtual environment path (default: .venv in this repository)

The installer only creates a virtual environment and installs this project.
It does not use sudo, install system services, open firewall ports, or deploy
the API. Configure API authentication and scan scope before starting a server.
EOF
}

for arg in "$@"; do
    case "$arg" in
        --dev) EXTRAS="scan,report,dev" ;;
        --help|-h) usage; exit 0 ;;
        *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

if ! command -v "$PYTHON" >/dev/null 2>&1; then
    echo "Python executable not found: $PYTHON" >&2
    exit 1
fi

"$PYTHON" - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required.")
print(f"Using Python {sys.version.split()[0]}")
PY

mkdir -p "$(dirname -- "$INSTALL_DIR")"
if [[ ! -x "$INSTALL_DIR/bin/python" ]]; then
    "$PYTHON" -m venv "$INSTALL_DIR"
fi

"$INSTALL_DIR/bin/python" -m pip install --upgrade pip
"$INSTALL_DIR/bin/python" -m pip install -e "${SCRIPT_DIR}[${EXTRAS}]"

cat <<EOF

Environment ready: $INSTALL_DIR
Activate with: source "$INSTALL_DIR/bin/activate"

Before starting the API, configure:
  VAPT_API_TOKEN=<long-random-secret>
  VAPT_SCAN_ALLOWED_TARGETS=<exact-approved-hosts-or-IPs>

Start locally with:
  python "$SCRIPT_DIR/vapt_tool.py" server

The API binds to 127.0.0.1 by default. Use a separately reviewed service
manager/reverse proxy for production deployment.
EOF
