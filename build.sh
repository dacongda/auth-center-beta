#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname -- "$0")/web"
pnpm install --frozen-lockfile
pnpm run build
test -s dist/index.html
test -s dist/login-config.json
mkdir -p ../wwwroot
cp -R dist/. ../wwwroot/
