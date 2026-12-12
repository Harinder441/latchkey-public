#!/usr/bin/env bash
# Vercel Hobby blocks deploys whose git commit author isn't the account owner, so deploy committed HEAD from a copy without .git.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
git -C "$root" archive HEAD | tar -x -C "$stage"
cp -R "$root/.vercel" "$stage/"
cd "$stage" && npx --yes vercel deploy --prod --yes
