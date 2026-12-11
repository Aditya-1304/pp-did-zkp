#!/usr/bin/env bash
# One command: builds the demo image (cached), starts a FRESH demo instance in
# Docker (new keys, new issuer/verifier state every run) and, unless
# --no-wallet is given, launches the Tauri holder wallet on the host with a
# fresh throwaway wallet. Ctrl+C tears everything down.
set -euo pipefail

cd "$(dirname "$0")/.."
IMAGE=pp-did-zkp-demo
NAME=pp-did-zkp-demo
WALLET=1
[[ "${1:-}" == "--no-wallet" ]] && WALLET=0

docker build -f docker/demo.Dockerfile -t "$IMAGE" .
docker rm -f "$NAME" >/dev/null 2>&1 || true

WALLET_PID=""
WALLET_DIR=""
cleanup() {
  [[ -n "$WALLET_PID" ]] && kill -- -"$WALLET_PID" 2>/dev/null || true
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  [[ -n "$WALLET_DIR" ]] && rm -rf "$WALLET_DIR"
}
trap cleanup EXIT INT TERM

docker run --rm --name "$NAME" \
  -p 127.0.0.1:5173:5173 -p 127.0.0.1:8101:8101 \
  -p 127.0.0.1:8102:8102 -p 127.0.0.1:8200:8200 \
  "$IMAGE" &
DOCKER_PID=$!

echo "Waiting for services..."
for p in 8101 8102 8200 5173; do
  until curl -fsS "http://127.0.0.1:$p/" >/dev/null 2>&1 || curl -sS -o /dev/null "http://127.0.0.1:$p/health" 2>/dev/null; do
    kill -0 "$DOCKER_PID" 2>/dev/null || { echo "container exited early" >&2; exit 1; }
    sleep 1
  done
done

cat <<MSG

=== Demo is up (fresh instance) ===
 Website : http://127.0.0.1:5173
 Subject : demo-holder-001
 Codes   : university-demo-code / employer-demo-code
 Wallet endpoints: University http://127.0.0.1:8101, Employer http://127.0.0.1:8102, Verifier http://127.0.0.1:8200
 (Create the verification request only AFTER issuing both credentials; it lives 5 min.)
MSG

if [[ $WALLET -eq 1 ]]; then
  WALLET_DIR="$(mktemp -d)"
  echo "Launching holder wallet with fresh data dir $WALLET_DIR"
  (cd apps/holder-wallet && [[ -d node_modules ]] || npm ci --prefix apps/holder-wallet)
  XDG_DATA_HOME="$WALLET_DIR" setsid bash -c 'cd apps/holder-wallet && exec npm run tauri dev' &
  WALLET_PID=$!
fi

wait "$DOCKER_PID"
