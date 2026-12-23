#!/usr/bin/env bash
# Blocks direct pushes to main on GitLab: only MRs with a green pipeline merge.
# Usage: GITLAB_TOKEN=<owner/maintainer PAT, api scope> [GITLAB_URL=https://gitlab.example.com] \
#        ./applyGitlabProtection.sh group/project [branch]
set -euo pipefail

project="${1:?usage: GITLAB_TOKEN=... $0 group/project [branch]}"
branch="${2:-main}"
base="${GITLAB_URL:-https://gitlab.com}/api/v4"
pid=$(python3 -c 'import sys,urllib.parse as u;print(u.quote(sys.argv[1],safe=""))' "$project")

api() {  # api METHOD PATH [curl args...]
  local method="$1" path="$2"; shift 2
  curl -fsS -X "$method" -H "PRIVATE-TOKEN: ${GITLAB_TOKEN:?set GITLAB_TOKEN}" \
       "$@" "${base}/projects/${pid}${path}"
}

echo "1/3 MRs need a green pipeline (validate + guard) and resolved threads"
api PUT "" \
  --data only_allow_merge_if_pipeline_succeeds=true \
  --data only_allow_merge_if_all_discussions_are_resolved=true \
  --data remove_source_branch_after_merge=true >/dev/null

echo "2/3 Protect '${branch}': nobody pushes, maintainers merge"
api DELETE "/protected_branches/${branch}" >/dev/null 2>&1 || true
api POST "/protected_branches" \
  --data "name=${branch}" --data push_access_level=0 \
  --data "merge_access_level=${MERGE_LEVEL:-40}" --data allow_force_push=false >/dev/null

echo "3/3 Require 1 approval (Premium/Ultimate only)"
if api POST "/approval_rules" --data "name=Rule review" \
     --data approvals_required=1 >/dev/null 2>&1; then
  echo "    approval rule created"
else
  echo "    skipped: required approvals need Premium/Ultimate (or the rule exists)."
  echo "    On Free, approvals are optional; the 'guard' job still enforces 2 for deletions."
fi
echo "Done: ${project}:${branch}"
