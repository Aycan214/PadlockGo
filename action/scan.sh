#!/usr/bin/env bash
# Runs certgate and saves its exit code; the action's last step applies it, so
# the comment and the code-scanning upload happen even when the gate fails.
set -uo pipefail

out="$RUNNER_TEMP/certgate-report"
rm -rf "$out"
mkdir -p "$out"

args=(check)
# Without a target, certgate uses the ones in .certgate.yml.
read -r -a targets <<< "${INPUT_TARGET:-}"
[ -n "${INPUT_HOSTS_FILE:-}" ] && args+=(--hosts-file "$INPUT_HOSTS_FILE")
[ -n "${INPUT_MIN_DAYS:-}" ] && args+=(--min-days "$INPUT_MIN_DAYS")
[ -n "${INPUT_LANG:-}" ] && args+=(--lang "$INPUT_LANG")
case "${INPUT_FAIL_ON:-}" in
  "" | none) ;;
  *) args+=(--fail-on "$INPUT_FAIL_ON") ;;
esac
formats=json,markdown
[ "${INPUT_SARIF:-}" = true ] && formats=json,markdown,sarif
annotate="${INPUT_ANNOTATIONS:-false}"
if [ "$annotate" = auto ]; then
  # Public repositories get the same from code scanning.
  annotate=$(jq -r '.repository.private // false' "${GITHUB_EVENT_PATH:-/dev/null}" 2>/dev/null || echo false)
  [ "${INPUT_SARIF:-}" = true ] || annotate=true
fi
[ "$annotate" = true ] && formats="$formats,github"
read -r -a extra <<< "${INPUT_ARGS:-}"

cd "${GITHUB_WORKSPACE:-.}" || exit 2
certgate "${args[@]}" ${targets[@]+"${targets[@]}"} --output-format "$formats" --output-dir "$out" ${extra[@]+"${extra[@]}"}
code=$?

{
  echo "exit-code=$code"
  echo "report-dir=$out"
  if [ -f "$out/certgate-report.json" ]; then
    echo "score=$(jq -r '.readiness.score' "$out/certgate-report.json")"
    echo "verdict=$(jq -r '.readiness.verdict' "$out/certgate-report.json")"
  fi
  [ -f "$out/certgate-report.md" ] && echo "markdown=$out/certgate-report.md"
  [ -f "$out/certgate-report.sarif" ] && echo "sarif=$out/certgate-report.sarif"
} >> "$GITHUB_OUTPUT"
exit 0
