#!/usr/bin/env bash
set -euo pipefail

: "${TARGET:?TARGET is required}"

builder=cargo
if [[ "$TARGET" == *musl* ]] && command -v cross >/dev/null 2>&1; then
  builder=cross
fi
"$builder" build --locked --release --target "$TARGET"
