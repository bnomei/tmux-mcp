#!/usr/bin/env bash
set -euo pipefail

python=python3
if [[ ${RUNNER_OS:-} == Windows ]]; then
  python=python
fi
version=$("$python" - <<'PY'
import json
import os
import subprocess

package_name = os.environ.get("PACKAGE_NAME", "tmux-mcp-rs")
meta = json.loads(
    subprocess.check_output(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"])
)
for package in meta["packages"]:
    if package["name"] == package_name:
        print(package["version"], end="")
        break
else:
    raise SystemExit(f"package not found in cargo metadata: {package_name}")
PY
)

tag=${RELEASE_TAG:-}
if [[ -z "$tag" && "${GITHUB_REF_NAME:-}" == v* ]]; then
  tag=$GITHUB_REF_NAME
fi
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ${tag:-v$version} != "v$version" ]]; then
  echo "Expected a stable release tag matching Cargo.toml (v$version), got '$tag'" >&2
  exit 1
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "version=${version}" >> "$GITHUB_OUTPUT"
else
  echo "$version"
fi
