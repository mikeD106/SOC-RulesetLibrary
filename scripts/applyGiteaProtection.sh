#!/usr/bin/env bash
# Blocks direct pushes to main on Gitea: changes only via PR, with checks + 1 approval.
# Usage: GITEA_TOKEN=<repo admin token> GITEA_URL=https://gitea.example.com \
#        ./applyGiteaProtection.sh owner/repo [branch]
# Check names must match what Gitea shows in a PR's checks list,
# usually "<workflow name> / <job name> (<event>)". Override with env if different.
set -euo pipefail

repo="${1:?usage: GITEA_TOKEN=... GITEA_URL=... $0 owner/repo [branch]}"
branch="${2:-main}"
url="${GITEA_URL:?set GITEA_URL}/api/v1/repos/${repo}/branch_protections"
validateCtx="${VALIDATE_CONTEXT:-Validate Rules / validate (pull_request)}"
guardCtx="${GUARD_CONTEXT:-Delete Guard / guard (pull_request_review)}"

payload=$(python3 - "$branch" "$validateCtx" "$guardCtx" <<'PY'
import json, sys
branch, validate, guard = sys.argv[1:4]
print(json.dumps({
    "branch_name": branch, "rule_name": branch,
    "enable_push": False,
    "enable_status_check": True,
    "status_check_contexts": [validate, guard],
    "required_approvals": 1,
    "block_on_rejected_reviews": True,
    "dismiss_stale_approvals": True,
    "block_on_outdated_branch": True,
}))
PY
)

call() {  # call METHOD URL
  curl -fsS -X "$1" -H "Authorization: token ${GITEA_TOKEN:?set GITEA_TOKEN}" \
       -H "Content-Type: application/json" -d "$payload" "$2" >/dev/null
}

if call POST "$url" 2>/dev/null; then
  echo "Protection created for ${repo}:${branch}"
else
  call PATCH "${url}/${branch}"
  echo "Protection updated for ${repo}:${branch}"
fi
