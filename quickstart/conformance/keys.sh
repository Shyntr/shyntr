#!/usr/bin/env sh
# Generates the fixture's secrets into ./keys (gitignored) and renders seed/*.json
# from seed/*.json.tmpl with the test client's public JWKS. Nothing private is
# committed. Re-running replaces every key: run `docker compose down -v` first.
set -eu
cd "$(dirname "$0")"
repo_root="$(cd ../.. && pwd)"
(cd "$repo_root" && go run ./test/conformance/keygen -dir quickstart/conformance)
