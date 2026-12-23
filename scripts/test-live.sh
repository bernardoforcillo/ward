#!/bin/sh
# Scan known vulnerable packages against the live OSV, CISA KEV, ENISA EUVD and FIRST EPSS services.
# Needs `ward` on PATH, curl, jq and open network access. The cache is new, so nothing old can answer.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export WARD_HOME="$tmp/home"
unset WARD_CACHE
fail() {
  echo "$1" >&2
  exit 1
}

# Ward falls back to the mirror of CISA without a word, so ask the primary feed itself.
kev_url=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
agent=$(ward --version | tr ' ' /)
curl --fail --silent --show-error --location --max-time 60 --retry 2 --user-agent "$agent" \
  --output "$tmp/kev.json" "$kev_url" ||
  fail "the primary CISA KEV feed cannot be read, so Ward depends on its mirror: $kev_url"
jq -e 'any(.vulnerabilities[]; .cveID == "CVE-2021-44228" and .dateAdded == "2021-12-10")' \
  "$tmp/kev.json" > /dev/null || fail "the primary CISA KEV feed does not list CVE-2021-44228"

mkdir "$tmp/app"
echo 'org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath' > "$tmp/app/gradle.lockfile"
status=0
ward scan "$tmp/app" --fail-on kev --output "json=$tmp/result.json" || status=$?
# 0 would be a missed finding, 2 a service that could not be read.
[ "$status" = 1 ] ||
  fail "expected exit code 1 for a known exploited vulnerability, got $status"
jq -e '
  .unverified_components == [] and .skipped_components == [] and
  any(.matches[]; .cve_id == "CVE-2021-44228" and .in_kev)
' "$tmp/result.json" > /dev/null ||
  fail "CVE-2021-44228 is not reported as exploited, or the scan is incomplete"
echo "Log4Shell was found in OSV and in the CISA KEV catalog."

# EUVD marks CVE-2026-40478 as exploited; CISA KEV did not have it when this check was written.
echo 'org.thymeleaf:thymeleaf:3.1.3.RELEASE=runtimeClasspath' >> "$tmp/app/gradle.lockfile"
for source in euvd epss; do
  ward scan "$tmp/app" --enrich "$source" --fail-on none --output "json=$tmp/$source.json" ||
    fail "the scan with --enrich $source failed"
  jq -e --arg source "$source" \
    'all(.warnings[]; ascii_downcase | contains($source + " lookup failed") | not)' \
    "$tmp/$source.json" > /dev/null || fail "a lookup with --enrich $source failed"
done
for cve in CVE-2021-44228 CVE-2026-40478; do
  jq -e --arg cve "$cve" '
    any(.matches[]; .cve_id == $cve and .in_euvd_kev and .euvd_exploited_since != null)
  ' "$tmp/euvd.json" > /dev/null ||
    fail "$cve is not reported as exploited by ENISA EUVD, or without a date"
  # EUVD states percent and FIRST a fraction. The two agree but for rounding and the day of the data.
  jq -e --arg cve "$cve" --slurpfile first "$tmp/epss.json" '
    def score: first(.matches[] | select(.cve_id == $cve) | .epss | numbers);
    score as $euvd | ($first[0] | score) as $epss | ($euvd - $epss | fabs) < 0.1
  ' "$tmp/euvd.json" > /dev/null ||
    fail "the EPSS score of $cve from ENISA EUVD is missing or differs from the one of FIRST"
done
echo "ENISA EUVD marks both test CVEs as exploited, and its EPSS scores agree with those of FIRST."
