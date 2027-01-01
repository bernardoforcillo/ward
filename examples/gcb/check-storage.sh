#!/usr/bin/env bash
# Verify Ward storage against an existing, authorized test prefix.
set -euo pipefail

backend=${WARD_CHECKS_GCS:-${WARD_CHECKS_S3:-}}
case "$backend" in
  s3://?*/*|gs://?*/*) ;;
  *) printf 'Use WARD_CHECKS_GCS=gs://bucket/test-prefix or WARD_CHECKS_S3=s3://bucket/test-prefix\n' >&2; exit 2 ;;
esac
destination="${backend%/}/ward-test/$(date -u +%Y%m%dT%H%M%SZ)-$$"
if [[ "$destination" == gs://* ]]; then
  export WARD_CHECKS_GCS="$destination"
else
  export WARD_CHECKS_S3="$destination"
fi
export WARD_CHECK_BASELINE=smoke

ward_bin=${WARD_BIN:-ward}
target=${WARD_TEST_TARGET:-Cargo.lock}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

"$ward_bin" scan "$target" --fail-on none --save-check --output "json=$scratch/base.json"
"$ward_bin" set-baseline "$scratch/base.json"
"$ward_bin" scan "$target" --fail-on none --save-check --quiet
"$ward_bin" review --json | jq -e '.compared and .unverified == 0'
"$ward_bin" history --limit 2 > "$scratch/history.json"
jq -e '.total == 2 and (.items | length) == 2' "$scratch/history.json"
base=$(jq -er '.items[0].check' "$scratch/history.json")
current=$(jq -er '.items[1].check' "$scratch/history.json")
"$ward_bin" compare-checks "$base" "$current" |
  jq -e '.scope_matches and .review.compared and .review.unverified == 0'
printf 'Ward storage verified at %s\n' "$destination"
