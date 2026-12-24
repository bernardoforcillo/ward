#!/bin/sh
set -efu

# GitHub Actions Docker entrypoint for Ward.
# Builds argv safely without shell evaluation or word-splitting of user inputs.
set -- scan "${INPUT_TARGET:-.}"

# Monorepos are detected automatically; "false" forces a single-project scan.
if [ "${INPUT_WORKSPACE:-auto}" = "false" ]; then
  set -- "$@" --no-workspace
fi

if [ "${INPUT_GITHUB_ACTIONS:-false}" = "true" ]; then
  set -- "$@" --github-actions
fi

if [ "${INPUT_NO_VEX:-false}" = "true" ]; then
  set -- "$@" --no-vex
fi

# Scope: comma-separated lists become repeated flags (items may contain spaces, never commas).
OLD_IFS="$IFS"
IFS=','
for item in ${INPUT_EXCLUDE:-}; do
  item="$(printf '%s' "$item" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  [ -n "$item" ] && set -- "$@" --exclude "$item"
done
for item in ${INPUT_PROJECT:-}; do
  item="$(printf '%s' "$item" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  [ -n "$item" ] && set -- "$@" --project "$item"
done
IFS="$OLD_IFS"

# With both inputs set, the format applies to the file (not to stdout), as before.
if [ -n "${INPUT_OUTPUT:-}" ] && [ -n "${INPUT_FORMAT:-}" ] && [ "$INPUT_FORMAT" != "table" ]; then
  set -- "$@" --output "$INPUT_FORMAT=$INPUT_OUTPUT"
else
  if [ -n "${INPUT_FORMAT:-}" ] && [ -z "${INPUT_OUTPUT:-}" ]; then
    set -- "$@" --format "$INPUT_FORMAT"
  fi
  if [ -n "${INPUT_OUTPUT:-}" ]; then
    set -- "$@" --output "$INPUT_OUTPUT"
  fi
fi

# An inventory has no findings to fail on. `kev` is the default of the input, so it is no request.
if [ "${INPUT_SBOM_ONLY:-false}" = "true" ]; then
  set -- "$@" --sbom-only
  [ "${INPUT_FAIL_ON:-}" != "kev" ] || INPUT_FAIL_ON=""
fi

if [ -n "${INPUT_FAIL_ON:-}" ]; then
  set -- "$@" --fail-on "$INPUT_FAIL_ON"
fi

if [ -n "${INPUT_CDX_VERSION:-}" ]; then
  set -- "$@" --spec-version "$INPUT_CDX_VERSION"
fi

if [ -n "${INPUT_BUNDLE:-}" ]; then
  set -- "$@" --bundle "$INPUT_BUNDLE"
fi

if [ -n "${INPUT_LICENSE_DENY:-}" ]; then
  set -- "$@" --license-deny "$INPUT_LICENSE_DENY"
fi

if [ "${INPUT_FAIL_ON_IGNORE_DEV:-false}" = "true" ]; then
  set -- "$@" --fail-on-ignore-dev
fi

if [ "${INPUT_ALLOW_PARTIAL:-false}" = "true" ]; then
  set -- "$@" --allow-partial
fi

# One --enrich list: the provider input plus the license and hash toggles.
ENRICH="${INPUT_ENRICH:-}"
[ "$ENRICH" = "none" ] && ENRICH=""
if [ "${INPUT_LICENSE_LOOKUP:-false}" = "true" ]; then
  ENRICH="${ENRICH:+$ENRICH,}licenses"
fi
if [ "${INPUT_HASH_DOWNLOAD:-false}" = "true" ]; then
  ENRICH="${ENRICH:+$ENRICH,}hashes"
fi
if [ -n "$ENRICH" ]; then
  set -- "$@" --enrich "$ENRICH"
fi

if [ "${INPUT_QUIET:-false}" = "true" ]; then
  set -- "$@" --quiet
fi

if [ "${INPUT_VERBOSE:-false}" = "true" ]; then
  set -- "$@" --verbose
fi

if [ -n "${INPUT_SBOM_OUTPUT:-}" ]; then
  set -- "$@" --output "cyclonedx=$INPUT_SBOM_OUTPUT"
fi

# Keep the intermediate inventory outside the checkout, including on policy failure.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
status=0
ward "$@" --output "json=$tmp/current.json" || status=$?
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'scan-exit-code=%s\n' "$status" >> "$GITHUB_OUTPUT"
fi
if [ ! -s "$tmp/current.json" ]; then
  [ "$status" -ne 0 ] || status=2
  exit "$status"
fi

set -- review "$tmp/current.json"
if [ -n "${INPUT_BASELINE:-}" ]; then
  set -- "$@" --baseline "$INPUT_BASELINE"
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  set -- "$@" --github-output "$GITHUB_OUTPUT"
fi
ward "$@" > "$tmp/review.md" || exit 2
printf '\nScan exit code **%s** (0 passed, 1 policy failed, 2 error or incomplete).\n' "$status" >> "$tmp/review.md"
if [ "${INPUT_SUMMARY:-true}" = true ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$tmp/review.md" >> "$GITHUB_STEP_SUMMARY"
fi
if [ -n "${INPUT_REVIEW_OUTPUT:-}" ]; then
  cp "$tmp/review.md" -- "$INPUT_REVIEW_OUTPUT"
fi
exit "$status"
