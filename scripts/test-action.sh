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
grep -q '^newly-exploited=0$' "$GITHUB_OUTPUT"
grep -q '^new-findings=0$' "$GITHUB_OUTPUT"
grep -q '^removed-findings=0$' "$GITHUB_OUTPUT"
status=0
INPUT_BASELINE="$tmp/missing.json" sh scripts/action-entrypoint.sh || status=$?
test "$status" = 2
