#!/bin/sh
# Trivy plugin for Limbowatch: checks the packages in a Trivy report against the limbo feed (https://limbo.watch),
# for advisories their maintainers published that GitHub hasn't reviewed yet, so Trivy's database doesn't have them.
#
#   trivy fs --format cyclonedx --output plugin=limbowatch [--output-plugin-arg "<scan options>"] .
#   trivy limbowatch scan .        # or any other limbowatch command, run as it is
#
# As an output plugin it reads Trivy's CycloneDX or SPDX JSON report on stdin and runs `limbowatch scan --sbom` on
# it. It reports and exits 0, as Trivy does by default, unless the scan options include --fail-on.
# Limbowatch is LIMBOWATCH_BIN if set, else `limbowatch` on PATH, else limbowatch-cli at VERSION, run by uvx or pipx.
set -eu
VERSION=0.1.0a23

lw() {
  if [ -n "${LIMBOWATCH_BIN:-}" ]; then
    "$LIMBOWATCH_BIN" "$@"
  elif command -v limbowatch >/dev/null 2>&1; then
    limbowatch "$@"
  elif command -v uvx >/dev/null 2>&1; then
    uvx --quiet --from "limbowatch-cli==$VERSION" limbowatch "$@"
  elif command -v pipx >/dev/null 2>&1; then
    pipx run --quiet --spec "limbowatch-cli==$VERSION" limbowatch "$@"
  else
    echo "trivy limbowatch: needs Limbowatch: pipx install limbowatch-cli==$VERSION (or install uv, or set LIMBOWATCH_BIN)" >&2
    return 2
  fi
}

usage() {
  cat <<USAGE
Usage:
  trivy <target> --format cyclonedx --output plugin=limbowatch [--output-plugin-arg "<limbowatch scan options>"] ...
  trivy limbowatch <limbowatch command> ...

Reports the packages in Trivy's report that advisories in limbo affect: published by their maintainers, not yet
reviewed into GitHub's database or OSV. Scan options: limbowatch scan --help. More: https://limbo.watch/scan/
USAGE
}

case "${1:-}" in
  -h | --help) usage; exit 0 ;;
  --version) rc=0; lw --version || rc=$?; exit "$rc" ;;
  "" | -*) ;; # output mode: Trivy passes only --output-plugin-arg, and limbowatch's own commands start with a word
  *) rc=0; lw "$@" || rc=$?; exit "$rc" ;;
esac

if [ -t 0 ]; then
  usage >&2
  exit 2
fi

dir=$(mktemp -d "${TMPDIR:-/tmp}/trivy-limbowatch.XXXXXX")
trap 'rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
report="$dir/trivy-report.json"
cat >"$report"
if [ ! -s "$report" ]; then
  echo "trivy limbowatch: no report on stdin" >&2
  exit 2
fi
if ! head -c 4096 "$report" | grep -qE '"(bomFormat|spdxVersion)"'; then
  echo "trivy limbowatch: the report isn't CycloneDX or SPDX JSON: run Trivy with --format cyclonedx (or spdx-json)" >&2
  exit 2
fi

fail=--fail-on=none
for arg in "$@"; do
  case "$arg" in --fail-on | --fail-on=*) fail= ;; esac
done
rc=0
lw scan "$dir" --sbom "$report" ${fail:+"$fail"} "$@" || rc=$?
exit "$rc"
