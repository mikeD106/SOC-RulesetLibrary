#!/usr/bin/env python3
"""
deleteGuard.py - dual approval gate for rule deletions (GitLab and Gitea).

If the merge/pull request deletes any rules/**/*.yml file, it needs at least
N distinct approvers who are not the author (default 2). Otherwise it passes.
Fails closed: a missing token or API error fails the check.

Token: env API_TOKEN (or GITLAB_API_TOKEN / GITEA_TOKEN). Needs read access
to the project/repo (GitLab: read_api scope; Gitea: read:repository).
Standard library only, no pip install needed.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

PAGE_SIZE = 50


def _fail(message):
    print(f"ERROR: {message}")
    sys.exit(1)


def _get(url, headers):
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read() or b"null")
    except urllib.error.HTTPError as exc:
        _fail(f"GET {url} -> HTTP {exc.code}: {exc.read()[:200]!r}")
    except urllib.error.URLError as exc:
        _fail(f"GET {url} failed: {exc.reason}")


def _getAll(url, headers):
    items, page = [], 1
    joiner = "&" if "?" in url else "?"
    while True:
        batch = _get(f"{url}{joiner}per_page={PAGE_SIZE}&limit={PAGE_SIZE}&page={page}",
                     headers)
        if not batch:
            break
        items.extend(batch)
        if len(batch) < PAGE_SIZE:
            break
        page += 1
    return items


def _gitlabData(args, token):
    api = args.api_url or os.environ.get("CI_API_V4_URL")
    project = args.repo or os.environ.get("CI_PROJECT_ID")
    iid = args.pr or os.environ.get("CI_MERGE_REQUEST_IID")
    if not iid:
        print("Not a merge request pipeline - nothing to guard.")
        sys.exit(0)
    if not (api and project):
        _fail("GitLab API URL / project id missing")
    headers = {"PRIVATE-TOKEN": token}
    base = f"{api}/projects/{project}/merge_requests/{iid}"
    author = _get(base, headers)["author"]["username"]
    diffs = _getAll(base + "/diffs", headers)
    removed = [d["old_path"] for d in diffs if d.get("deleted_file")]
    approved = _get(base + "/approvals", headers).get("approved_by", [])
    approvers = {a["user"]["username"] for a in approved}
    return author, removed, approvers


def _giteaData(args, token):
    if not (args.api_url and args.repo and args.pr):
        _fail("Gitea needs --api-url, --repo and --pr")
    headers = {"Authorization": f"token {token}"}
    base = f"{args.api_url}/repos/{args.repo}/pulls/{args.pr}"
    author = _get(base, headers)["user"]["login"]
    files = _getAll(base + "/files", headers)
    removed = [f["filename"] for f in files if f.get("status") == "removed"]
    reviews = sorted(_getAll(base + "/reviews", headers), key=lambda r: r["id"])
    latest = {}
    for review in reviews:  # only approve / request-changes decide a reviewer's stance
        if review["state"] in ("APPROVED", "REQUEST_CHANGES") and review.get("user"):
            latest[review["user"]["login"]] = review
    approvers = {
        user for user, r in latest.items()
        if r["state"] == "APPROVED" and not r.get("dismissed") and not r.get("stale")
    }
    return author, removed, approvers


def _main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", choices=["gitlab", "gitea"])
    parser.add_argument("--api-url", help="API base, e.g. https://gitea.example/api/v1")
    parser.add_argument("--repo", help="GitLab project id, or Gitea owner/repo")
    parser.add_argument("--pr", help="merge/pull request number")
    parser.add_argument("--rules-prefix", default="rules/")
    parser.add_argument("--required", type=int, default=2)
    args = parser.parse_args()

    provider = args.provider or ("gitlab" if os.environ.get("GITLAB_CI") else "gitea")
    token = (os.environ.get("API_TOKEN") or os.environ.get("GITLAB_API_TOKEN")
             or os.environ.get("GITEA_TOKEN"))
    if not token:
        _fail("no API token (set API_TOKEN / GITLAB_API_TOKEN / GITEA_TOKEN)")

    fetch = _gitlabData if provider == "gitlab" else _giteaData
    author, removed, approvers = fetch(args, token)

    deleted = [p for p in removed if p.startswith(args.rules_prefix) and p.endswith(".yml")]
    if not deleted:
        print("No rule deletions in this change - guard passes.")
        return
    valid = sorted(approvers - {author})
    print(f"Rule deletions: {', '.join(deleted)}")
    print(f"Author: {author} | valid approvers ({len(valid)}): {', '.join(valid) or '-'}")
    if len(valid) < args.required:
        _fail(f"deleting rules needs {args.required} distinct approvals "
              f"(excluding the author); found {len(valid)}")
    print("Dual approval satisfied.")


if __name__ == "__main__":
    _main()
