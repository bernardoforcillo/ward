#!/bin/sh
# Scan a known vulnerable package against the live OSV and CISA KEV services.
# Needs `ward` on PATH, jq and open network access. The cache is new, so nothing old can answer.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export WARD_HOME="$tmp/home"
unset WARD_CACHE
mkdir "$tmp/app"
echo 'org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath' > "$tmp/app/gradle.lockfile"
status=0
ward scan "$tmp/app" --fail-on kev --output "json=$tmp/result.json" || status=$?
# 0 would be a missed finding, 2 a service that could not be read.
if [ "$status" != 1 ]; then
  echo "expected exit code 1 for a known exploited vulnerability, got $status" >&2
  exit 1
fi
jq -e '
  .unverified_components == [] and .skipped_components == [] and
  any(.matches[]; .cve_id == "CVE-2021-44228" and .in_kev)
' "$tmp/result.json" > /dev/null || {
  echo "CVE-2021-44228 is not reported as exploited, or the scan is incomplete" >&2
  exit 1
}
echo "Log4Shell was found in OSV and in the CISA KEV catalog."
