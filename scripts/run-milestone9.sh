
#!/usr/bin/env bash

set -euo pipefail

if [[ $# -gt 1 ]]; then
    echo "usage: $0 [output-directory]" >&2
    exit 2
fi

if [[ $# -eq 1 ]]; then
    OUTPUT_DIR="$1"
else
    TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    OUTPUT_DIR="benchmark-results/milestone9/${TIMESTAMP}"
fi

echo "Running Milestone-9 revocation acceptance tests..."

cargo test \
    -p issuer-definition \
    --test revocation_state_authentication \
    --locked \
    -- \
    --nocapture

cargo test \
    -p crypto-adapter \
    --test revocation_stretch \
    --locked \
    -- \
    --nocapture

echo
echo "Running complete workspace regression..."

cargo test \
    --workspace \
    --locked

cargo clippy \
    --workspace \
    --all-targets \
    --locked \
    -- \
    -D warnings

echo
echo "Running final Milestone-9 B7 benchmark..."
echo "Output: ${OUTPUT_DIR}"

cargo run \
    --release \
    --locked \
    -p benchmark-core \
    --bin milestone9-revocation \
    -- \
    --output-dir "${OUTPUT_DIR}" \
    --warmups 5 \
    --samples 100 \
    --repeats 3

echo
echo "Milestone-9 benchmark complete."
echo
echo "Evidence:"
echo "  ${OUTPUT_DIR}/environment.json"
echo "  ${OUTPUT_DIR}/revocation_samples.csv"
echo "  ${OUTPUT_DIR}/revocation_summary.json"
