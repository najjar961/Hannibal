#!/usr/bin/env bash
# Hannibal — MacBook (Apple silicon) setup.
#
# The MacBook runs the orchestrator, the wraith containers and the dashboard;
# the model runs in LM Studio on your home PC, reached over the LAN at home and
# over Tailscale when you travel. See docs/REMOTE_MODEL.md for the PC side.
#
# Usage (from the repo root):
#   bash scripts/setup-mac.sh                       # install + build, then prompt for the PC address
#   bash scripts/setup-mac.sh --pc 100.x.y.z        # non-interactive
#   bash scripts/setup-mac.sh --pc najjar.tailXXXX.ts.net --model qwen3.6-35b-a3b
#
# Safe to re-run: every step checks before it changes anything.
set -euo pipefail

PC=""
MODEL="qwen3.6-35b-a3b"
PORT="1234"
while [ $# -gt 0 ]; do
  case "$1" in
    --pc)    PC="$2"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    --port)  PORT="$2"; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
say() { printf '\n\033[1m▸ %s\033[0m\n' "$*"; }

[ "$(uname -s)" = "Darwin" ] || { echo "this script is for macOS" >&2; exit 1; }

# ── 1. Homebrew ───────────────────────────────────────────────────────────────
if ! command -v brew >/dev/null 2>&1; then
  say "Installing Homebrew"
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
  eval "$(/opt/homebrew/bin/brew shellenv)"
fi

# ── 2. Python, OrbStack (Docker), Tailscale ───────────────────────────────────
say "Installing python, OrbStack and Tailscale (skips what's already there)"
brew list python@3.12 >/dev/null 2>&1 || brew install python@3.12
brew list --cask orbstack  >/dev/null 2>&1 || brew install --cask orbstack
brew list --cask tailscale >/dev/null 2>&1 || brew install --cask tailscale

# Optional host-side tools — the sandbox image already carries them, these are
# just handy for manual work outside Hannibal.
brew list nmap >/dev/null 2>&1 || brew install nmap

# ── 3. Hannibal itself (venv + editable install → `hannibal` command) ─────────
say "Creating .venv and installing hannibal"
PY="$(brew --prefix)/bin/python3.12"
[ -d .venv ] || "$PY" -m venv .venv
./.venv/bin/pip install -q --upgrade pip
./.venv/bin/pip install -q -e .

# ── 4. Docker daemon (OrbStack) + wraith image ────────────────────────────────
say "Starting OrbStack"
open -ga OrbStack || true
for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
if ! docker info >/dev/null 2>&1; then
  echo "OrbStack didn't come up — open it once by hand, accept its prompts, re-run this script." >&2
  exit 1
fi
if docker image inspect hannibal-wraith:latest >/dev/null 2>&1; then
  echo "wraith image already built (rebuild: docker build -t hannibal-wraith:latest -f docker/wraith.Dockerfile .)"
else
  say "Building the wraith image (arm64, a few minutes the first time)"
  docker build -t hannibal-wraith:latest -f docker/wraith.Dockerfile .
fi

# ── 5. Model endpoint → ~/.hannibal.env, sourced from ~/.zshrc ────────────────
if [ -z "$PC" ]; then
  echo
  echo "Address of your PC running LM Studio."
  echo "  Use its Tailscale name/IP (works at home AND when travelling),"
  echo "  e.g. najjar.tailXXXX.ts.net or 100.x.y.z  — see: tailscale status"
  read -r -p "PC address: " PC
fi
[ -n "$PC" ] || { echo "no PC address given" >&2; exit 2; }

ENVF="$HOME/.hannibal.env"
cat > "$ENVF" <<EOF
# Hannibal model endpoint — written by scripts/setup-mac.sh
export HANNIBAL_BACKEND=openai
export HANNIBAL_BASE_URL=http://$PC:$PORT/v1
export HANNIBAL_MODEL=$MODEL
# export HANNIBAL_API_KEY=...   # if you enabled API tokens in LM Studio
EOF
chmod 600 "$ENVF"
grep -q '.hannibal.env' "$HOME/.zshrc" 2>/dev/null || \
  printf '\n[ -f ~/.hannibal.env ] && source ~/.hannibal.env\n' >> "$HOME/.zshrc"
# shellcheck disable=SC1090
source "$ENVF"

# ── 6. Pre-flight ─────────────────────────────────────────────────────────────
say "Pre-flight check"
./.venv/bin/hannibal doctor || true

cat <<EOF

Done. In a new terminal:
  cd $(pwd) && source .venv/bin/activate
  hannibal doctor                      # model / docker / image all green?
  hannibal run -o "enumerate the box" -s <HTB-IP> --execute --sandbox
  hannibal serve hannibal_run          # dashboard on http://127.0.0.1:8787

If the model check failed: Tailscale signed in on BOTH machines, PC awake,
LM Studio server started with "Serve on Local Network". docs/REMOTE_MODEL.md
EOF
