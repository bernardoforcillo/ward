#!/bin/sh
# Exercise the packaged entrypoint with a real Ward executable on PATH.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export WARD_HOME="$tmp/cache" GITHUB_OUTPUT="$tmp/outputs" GITHUB_STEP_SUMMARY="$tmp/summary"
export INPUT_TARGET="$tmp/test.cdx.json" INPUT_FORMAT=json INPUT_OUTPUT="$tmp/base.json"
export INPUT_SBOM_OUTPUT="$tmp/inventory.cdx.json" INPUT_REVIEW_OUTPUT="$tmp/review.md"
cat > "$INPUT_TARGET" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
  {"type":"library","name":"demo","version":"1.0.0","licenses":[{"license":{"id":"MIT"}}]}
]}
JSON
status=0
INPUT_LICENSE_DENY=MIT sh scripts/action-entrypoint.sh || status=$?
test "$status" = 1
test -s "$INPUT_SBOM_OUTPUT"
grep -q '^scan-exit-code=1$' "$GITHUB_OUTPUT"
grep -q '^components=1$' "$GITHUB_OUTPUT"
grep -q '^skipped=1$' "$GITHUB_OUTPUT"
grep -q 'Incomplete coverage' "$GITHUB_STEP_SUMMARY"
cmp "$INPUT_REVIEW_OUTPUT" "$GITHUB_STEP_SUMMARY"
export INPUT_BASELINE="$INPUT_OUTPUT" INPUT_OUTPUT="$tmp/current.json"
: > "$GITHUB_STEP_SUMMARY"
INPUT_SUMMARY=false sh scripts/action-entrypoint.sh
test ! -s "$GITHUB_STEP_SUMMARY"
# Nothing could be looked up, so no number is known.
grep -q '^newly-exploited=$' "$GITHUB_OUTPUT"
grep -q '^new-findings=$' "$GITHUB_OUTPUT"
grep -q '^removed-findings=$' "$GITHUB_OUTPUT"
status=0
INPUT_BASELINE="$tmp/missing.json" sh scripts/action-entrypoint.sh || status=$?
test "$status" = 2
# A VEX file at the root of the scanned directory is applied unless `no-vex` is set.
unset INPUT_BASELINE
export INPUT_TARGET="$tmp/source" INPUT_OUTPUT="$tmp/vex.json"
mkdir "$INPUT_TARGET"
printf '%s' '{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}' > "$INPUT_TARGET/ward.openvex.json"
sh scripts/action-entrypoint.sh 2> "$tmp/log"
grep -q '^ward: applied .*ward.openvex.json from the scan root' "$tmp/log"
INPUT_NO_VEX=true sh scripts/action-entrypoint.sh 2> "$tmp/log"
if grep -q 'ward: applied' "$tmp/log"; then exit 1; fi
if grep -q 'fail-on-ignore-dev' "$tmp/log"; then exit 1; fi
INPUT_FAIL_ON_IGNORE_DEV=true sh scripts/action-entrypoint.sh 2> "$tmp/log"
grep -q '^note: --fail-on-ignore-dev leaves out 0 finding' "$tmp/log"
# Actions of the workflows are listed only on request.
mkdir -p "$INPUT_TARGET/.github/workflows"
printf 'jobs:\n  a:\n    steps:\n      - uses: a/b@v1\n' > "$INPUT_TARGET/.github/workflows/ci.yml"
sh scripts/action-entrypoint.sh
if grep -q 'pkg:github' "$INPUT_SBOM_OUTPUT"; then exit 1; fi
INPUT_GITHUB_ACTIONS=true sh scripts/action-entrypoint.sh
grep -q 'pkg:github/a/b@v1' "$INPUT_SBOM_OUTPUT"
# An inventory needs no network, and its outputs do not pass for a clean scan.
export INPUT_TARGET="$tmp/test.cdx.json" INPUT_OUTPUT="$tmp/inventory.json" INPUT_SBOM_ONLY=true
: > "$GITHUB_OUTPUT"
: > "$GITHUB_STEP_SUMMARY"
INPUT_FAIL_ON=kev HTTPS_PROXY=http://127.0.0.1:9 sh scripts/action-entrypoint.sh
grep -q '^scan-exit-code=0$' "$GITHUB_OUTPUT"
grep -q '^looked-up=false$' "$GITHUB_OUTPUT"
grep -q '^findings=$' "$GITHUB_OUTPUT"
grep -q 'ward:vulnerability-lookup' "$INPUT_SBOM_OUTPUT"
grep -q 'Inventory only' "$GITHUB_STEP_SUMMARY"
status=0
INPUT_FAIL_ON=high sh scripts/action-entrypoint.sh || status=$?
test "$status" = 2
status=0
INPUT_FAIL_ON=kev INPUT_FAIL_ON_IGNORE_DEV=true sh scripts/action-entrypoint.sh 2> "$tmp/log" || status=$?
test "$status" = 2
grep -q -e '--fail-on-ignore-dev' "$tmp/log"
