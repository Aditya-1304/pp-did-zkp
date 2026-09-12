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
    OUTPUT_DIR="benchmark-results/milestone8/${TIMESTAMP}"
fi

echo "Running Milestone-8 preflight tests..."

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
echo "Running final Milestone-8 benchmark..."
echo "Output: ${OUTPUT_DIR}"
echo

cargo run \
    --release \
    --locked \
    -p benchmark-core \
    -- \
    --output-dir "${OUTPUT_DIR}" \
    --warmups 5 \
    --samples 100 \
    --repeats 3 \
    --rss-sample-interval-us 1000

echo
echo "Milestone-8 benchmark completed."
echo "Raw results:"
echo "  ${OUTPUT_DIR}/scenario_samples.csv"
echo "  ${OUTPUT_DIR}/issuance_samples.csv"
echo "  ${OUTPUT_DIR}/did_resolution_samples.csv"
echo "  ${OUTPUT_DIR}/wallet_unlock_samples.csv"
echo "  ${OUTPUT_DIR}/environment.json"
echo "  ${OUTPUT_DIR}/summary.json"

