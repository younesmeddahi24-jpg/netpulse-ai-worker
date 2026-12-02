#!/usr/bin/env bash
set -euo pipefail

echo "======================================================"
echo " NetPulse AI Companion Installer (macOS / Linux)"
echo "======================================================"

OS_TYPE="$(uname -s)"

install_missing() {
  if [ "$OS_TYPE" = "Darwin" ]; then
    if ! command -v brew >/dev/null 2>&1; then
      echo "Error: Homebrew is required on macOS (https://brew.sh)." >&2
      exit 1
    fi
    command -v nmap >/dev/null 2>&1 || brew install nmap
    if ! command -v tshark >/dev/null 2>&1 && [ ! -x "/Applications/Wireshark.app/Contents/MacOS/tshark" ]; then
      brew install --cask wireshark
    fi
  elif command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nmap tshark
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y nmap wireshark-cli
  else
    echo "Error: Unsupported package manager. Please install 'nmap' and 'tshark' manually." >&2
    exit 1
  fi
}

if ! command -v nmap >/dev/null 2>&1 || { ! command -v tshark >/dev/null 2>&1 && [ ! -x "/Applications/Wireshark.app/Contents/MacOS/tshark" ]; }; then
  echo "[1/2] Installing missing Nmap / Wireshark (tshark) binaries..."
  install_missing
else
  echo "[1/2] Nmap and Wireshark (tshark) are already installed."
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js (>=18) is required to run netpulse-agent.js." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "[2/2] Starting NetPulse Companion on http://127.0.0.1:47890 ..."
exec node "$SCRIPT_DIR/netpulse-agent.js"
