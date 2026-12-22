#!/usr/bin/env bash
# Posts the Markdown report as one pull request comment and updates that same
# comment on later runs instead of adding new ones.
set -euo pipefail

pr=$(jq -r '.pull_request.number // empty' "$GITHUB_EVENT_PATH")
[ -n "$pr" ] || exit 0 # not a pull request event

marker='<!-- padlockgo-report -->'
body="$RUNNER_TEMP/padlockgo-comment.md"
limit=60000 # GitHub allows 65536 characters per comment
{
  echo "$marker"
  head -c "$limit" "$REPORT_MD"
  if [ "$(wc -c < "$REPORT_MD")" -gt "$limit" ]; then
    printf '\n\n_Truncated: the full report is in the job summary._\n'
  fi
} > "$body"

id=$(gh api "repos/$GITHUB_REPOSITORY/issues/$pr/comments" --paginate \
  --jq ".[] | select(.body | startswith(\"$marker\")) | .id" | head -n 1)
if [ -n "$id" ]; then
  gh api -X PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$id" -F "body=@$body" > /dev/null
else
  gh api -X POST "repos/$GITHUB_REPOSITORY/issues/$pr/comments" -F "body=@$body" > /dev/null
fi
echo "Commented on pull request #$pr"
