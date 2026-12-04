#!/usr/bin/env bash
# Starts a fresh Anvil chain, deploys the registry, serves the repo and runs the browser E2E test.
set -euo pipefail
cd "$(dirname "$0")/.."
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # Anvil account #0 (public test key)
cleanup() { kill "${ANVIL_PID:-}" "${HTTP_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT
anvil --silent & ANVIL_PID=$!
python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 & HTTP_PID=$!
sleep 2
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$KEY" >/dev/null
node e2e/e2e.js
