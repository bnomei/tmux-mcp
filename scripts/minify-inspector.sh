#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Prefer single quotes inside the JSON-RPC string to avoid escaping each quote.
npx --yes html-minifier-terser@7.2.0 --collapse-whitespace --remove-comments \
  --remove-attribute-quotes --minify-css true \
  --minify-js '{"toplevel":true,"format":{"quote_style":1}}' \
  src/server/inspector.html -o src/server/inspector.min.html
