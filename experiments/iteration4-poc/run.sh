#!/usr/bin/env bash
set -euo pipefail

mkdir -p results

{
  echo '=== Environment ==='
  date --iso-8601=seconds
  rustc -Vv
  cargo -V
  uname -a
  echo
  lscpu | grep -E 'Model name|CPU\(s\)|Thread|Core|Socket|Architecture' || true
  echo
  echo '=== Dependency lock ==='
  cargo tree -p credx || true
  echo
  echo '=== Iteration 4 PoC ==='
  RUST_BACKTRACE=1 cargo run --release
} 2>&1 | tee results/iteration4-output.txt

sha256sum Cargo.lock src/main.rs > results/reproducibility-sha256.txt

echo
echo "Saved: results/iteration4-output.txt"
echo "Saved: results/reproducibility-sha256.txt"
