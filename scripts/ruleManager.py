#!/usr/bin/env python3
"""
ruleManager.py - interactive manager for the Elastic detection rule YAML repo.

Menu:
  1) Create a new rule  (prompts fill the YAML baseline)
  2) Edit an existing rule (pick a rule, change fields, see a diff)
  3) Delete a rule (opens a PR that needs 2 distinct approvals)

Every change goes to a new branch + Pull Request. Nothing is ever pushed to
main directly, so your branch protection / CODEOWNERS gate stays in charge.

Works with GitLab (merge request via git push options, no token needed),
Gitea (pull request via API, needs env GITEA_TOKEN) and GitHub (gh CLI).

Requirements: python3, pyyaml, git.
Usage:
  python3 ruleManager.py                      # provider auto-detected from remote
  python3 ruleManager.py --provider gitea     # force provider (self-hosted domains)
  python3 ruleManager.py --local              # only write files, skip all git steps

Settings can live in a git-ignored `.env` file at the repo root (see
.env.example); real environment variables take priority over it.
Env: GITEA_TOKEN (Gitea PRs), RULE_BASE_URL (override web/API base URL,
e.g. https://git.example.com:3000), RULE_PROVIDER (same as --provider),
RULE_INSECURE=1 (skip TLS certificate verification for the Gitea API; use only
on a trusted internal network, or set SSL_CERT_FILE to your CA bundle instead).
"""

import argparse
import datetime
import difflib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import yaml

RULES_DIR = "rules"
BASE_BRANCH = "main"
REMOTE = "origin"
DELETE_LABEL = "dual-approval"

_STATE = {"root": None, "local": False, "provider": "unknown"}

TACTICS = {
    "Reconnaissance": "TA0043",
    "Resource Development": "TA0042",
    "Initial Access": "TA0001",
    "Execution": "TA0002",
    "Persistence": "TA0003",
    "Privilege Escalation": "TA0004",
    "Defense Evasion": "TA0005",
    "Credential Access": "TA0006",
    "Discovery": "TA0007",
    "Lateral Movement": "TA0008",
    "Collection": "TA0009",
    "Command and Control": "TA0011",
    "Exfiltration": "TA0010",
    "Impact": "TA0040",
}
SEVERITIES = ["low", "medium", "high", "critical"]
RISK_DEFAULT = {"low": 21, "medium": 47, "high": 73, "critical": 99}
LANGUAGES = ["esql", "lucene", "kuery"]
PLATFORMS = ["Windows", "Linux", "macOS", "Cloud", "Network", "Other"]
DOMAINS = ["Endpoint", "Network", "Cloud", "Identity", "Application"]
STATUSES = ["experimental", "test", "stable", "deprecated"]


# --------------------------------------------------------------------------
# YAML helpers
# --------------------------------------------------------------------------
class _RuleDumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def _strRepresenter(dumper, value):
    if "\n" in value:
        return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", value)


_RuleDumper.add_representer(str, _strRepresenter)


def _dumpYaml(data):
    return yaml.dump(
        data, Dumper=_RuleDumper, sort_keys=False, allow_unicode=True, width=100
    )


def _writeRule(path, rule):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_dumpYaml(rule), encoding="utf-8")


# --------------------------------------------------------------------------
# Input helpers
# --------------------------------------------------------------------------
def _ask(prompt, default=None, required=True, pattern=None, patternHint=""):
    suffix = f" [{default}]" if default not in (None, "") else ""
    while True:
        value = input(f"{prompt}{suffix}: ").strip()
        if not value and default is not None:
            value = str(default)
        if not value:
            if required:
                print("  ! this field is required")
                continue
            return ""
        if pattern and not re.fullmatch(pattern, value):
            print(f"  ! invalid format {patternHint}")
            continue
        return value


def _askChoice(prompt, options, default=None):
    for i, option in enumerate(options, 1):
        print(f"  {i}. {option}")
    while True:
        raw = input(f"{prompt} [{default or ''}]: ").strip()
        if not raw and default:
            return default
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1]
        if raw in options:
            return raw
        print("  ! pick a number from the list")


def _askYesNo(prompt, default=False):
    hint = "Y/n" if default else "y/N"
    raw = input(f"{prompt} [{hint}]: ").strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes")


def _askCsv(prompt, default=None):
    shown = ", ".join(default) if default else None
    raw = _ask(prompt + " (comma separated)", default=shown, required=False)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _askLines(prompt):
    print(f"{prompt} (one per line, blank line to finish)")
    lines = []
    while True:
        line = input("  > ").strip()
        if not line:
            return lines
        lines.append(line)


def _askMultiline(prompt):
    print(f"{prompt} (finish with a line containing only END)")
    lines = []
    while True:
        line = input()
        if line.strip() == "END":
            break
        lines.append(line.rstrip())
    return "\n".join(lines).strip()


def _editLines(label, current):
    print(f"Current {label}:")
    for item in current:
        print(f"  - {item}")
    mode = _askChoice("Action", ["keep", "replace", "append"], default="keep")
    if mode == "keep":
        return current
    new = _askLines(f"New {label}")
    return new if mode == "replace" else current + new


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------
def _validateQuery(language, query):
    errors, warnings = [], []
    if not query.strip():
        errors.append("query is empty")
        return errors, warnings
    stripped = re.sub(r'\\"', "", query)
    if stripped.count('"') % 2:
        errors.append('unbalanced double quotes (")')
    if query.count("(") != query.count(")"):
        errors.append("unbalanced parentheses")
    if language == "esql":
        if not re.match(r"\s*FROM\s", query, re.IGNORECASE):
            errors.append("ES|QL query must start with FROM <index-pattern>")
        upper = query.upper()
        if "METADATA" not in upper and "STATS" not in upper:
            warnings.append(
                "non-aggregating ES|QL rules need METADATA _id, _version, _index "
                "after FROM"
            )
    return errors, warnings


def _askQuery(language, current=None):
    while True:
        query = _askMultiline(f"Enter the {language.upper()} query")
        errors, warnings = _validateQuery(language, query)
        for message in warnings:
            print(f"  ~ warning: {message}")
        if errors:
            for message in errors:
                print(f"  ! {message}")
            print("  Please re-enter the query.")
            continue
        return query


# --------------------------------------------------------------------------
# MITRE helper
# --------------------------------------------------------------------------
def _askThreat():
    tactic = _askChoice("MITRE tactic", list(TACTICS))
    techId = _ask(
        "Technique ID (e.g. T1059)", pattern=r"[Tt]\d{4}", patternHint="(T1234)"
    ).upper()
    techName = _ask("Technique name (e.g. Command and Scripting Interpreter)")
    technique = {
        "id": techId,
        "name": techName,
        "reference": f"https://attack.mitre.org/techniques/{techId}/",
    }
    subId = _ask(
        "Sub-technique ID (blank for none)",
        required=False,
        pattern=r"[Tt]\d{4}\.\d{3}",
        patternHint="(T1234.001)",
    ).upper()
    if subId:
        if not subId.startswith(techId + "."):
            print(f"  ! sub-technique must start with {techId}. - skipping it")
        else:
            subName = _ask("Sub-technique name")
            technique["subtechnique"] = [
                {
                    "id": subId,
                    "name": subName,
                    "reference": "https://attack.mitre.org/techniques/"
                    + subId.replace(".", "/")
                    + "/",
                }
            ]
    threat = [
        {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": TACTICS[tactic],
                "name": tactic,
                "reference": f"https://attack.mitre.org/tactics/{TACTICS[tactic]}/",
            },
            "technique": [technique],
        }
    ]
    return tactic, threat


# --------------------------------------------------------------------------
# Misc helpers
# --------------------------------------------------------------------------
def _today():
    return datetime.date.today().isoformat()


def _slugify(text):
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "rule"


def _gitUser():
    result = subprocess.run(
        ["git", "config", "user.name"], capture_output=True, text=True
    )
    return result.stdout.strip() or "unknown"


def _rulesRoot():
    return Path(_STATE["root"]) / RULES_DIR


def _relPath(path):
    return Path(path).resolve().relative_to(Path(_STATE["root"]).resolve()).as_posix()


def _loadRules():
    found = []
    for path in sorted(_rulesRoot().rglob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            print(f"  ! skipping unreadable {path.name}: {exc}")
            continue
        if isinstance(data, dict) and "rule_id" in data:
            found.append((path, data))
    return found


def _pickRule():
    rules = _loadRules()
    if not rules:
        raise RuntimeError(f"no rule files found under {RULES_DIR}/")
    view = rules
    while True:
        for i, (path, data) in enumerate(view, 1):
            status = (data.get("meta") or {}).get("status", "?")
            print(f"  {i:>3}. {_relPath(path)}  -  {data.get('name', '?')} [{status}]")
        raw = input("Number to select, or keyword to filter (blank = all): ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(view):
            return view[int(raw) - 1]
        if raw:
            needle = raw.lower()
            view = [
                r for r in rules
                if needle in (str(r[0]) + str(r[1].get("name", ""))).lower()
            ]
            if not view:
                print("  ! no match, showing all")
                view = rules
        else:
            view = rules


# --------------------------------------------------------------------------
# Git / PR helpers
# --------------------------------------------------------------------------
def _git(*args, check=True):
    result = subprocess.run(
        ["git", *args], cwd=_STATE["root"], capture_output=True, text=True
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed:\n{result.stderr.strip()}")
    return result.stdout.strip()


def _syncBase():
    if _STATE["local"]:
        return
    if _git("status", "--porcelain", "--untracked-files=no"):
        raise RuntimeError("working tree is not clean - commit or stash first")
    _git("fetch", REMOTE)
    _git("checkout", BASE_BRANCH)
    _git("pull", "--ff-only", REMOTE, BASE_BRANCH)


def _parseRemote(url):
    """Split a git remote URL (https, ssh://, scp-style) into its parts."""
    url = url.strip()
    if "://" in url:
        parsed = urllib.parse.urlparse(url)
        host, port, scheme, path = parsed.hostname, parsed.port, parsed.scheme, parsed.path
    else:
        match = re.match(r"^(?:[^@]+@)?([^:]+):(.+)$", url)
        if not match:  # plain filesystem path (local/bare remote)
            return {"scheme": "file", "host": "", "port": None, "path": url.strip("/")}
        host, path = match.groups()
        port, scheme = None, "ssh"
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return {"scheme": scheme, "host": host, "port": port, "path": path}


def _baseUrl(remote):
    override = os.environ.get("RULE_BASE_URL")
    if override:
        return override.rstrip("/")
    if remote["scheme"] in ("http", "https"):
        port = f":{remote['port']}" if remote["port"] else ""
        return f"{remote['scheme']}://{remote['host']}{port}"
    return f"https://{remote['host']}"


def _detectProvider(remote, requested):
    requested = requested or os.environ.get("RULE_PROVIDER") or "auto"
    if requested != "auto":
        return requested
    host = remote["host"].lower()
    if "gitlab" in host:
        return "gitlab"
    if "github" in host:
        return "github"
    if any(word in host for word in ("gitea", "forgejo", "codeberg")):
        return "gitea"
    return "unknown"


def _remoteInfo():
    return _parseRemote(_git("remote", "get-url", REMOTE))


def _loadDotenv(root):
    """Load KEY=VALUE pairs from <root>/.env into os.environ (real env vars win)."""
    path = Path(root) / ".env"
    if not path.is_file():
        return
    if path.stat().st_mode & 0o077:
        print("  ~ .env is readable by other users - run: chmod 600 .env")
    ignored = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=root,
                             capture_output=True)
    if ignored.returncode == 1:
        print("  ~ .env is NOT git-ignored - add '.env' to .gitignore before committing")
    for rawLine in path.read_text(encoding="utf-8").splitlines():
        line = rawLine.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if value.startswith("~/"):
            value = os.path.expanduser(value)
        if key and value and key not in os.environ:
            os.environ[key] = value


def _sslContext():
    if os.environ.get("RULE_INSECURE") != "1":
        return None
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _httpJson(method, url, token, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", f"token {token}")
    try:
        with urllib.request.urlopen(request, timeout=30,
                                    context=_sslContext()) as response:
            return json.loads(response.read() or b"null")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{method} {url} -> HTTP {exc.code}: {exc.read()[:300]!r}")


def _pushBranch(branch, title, body, labels):
    """Push the branch. On GitLab this also opens the MR via push options.
    Returns True when the review request was already created by the push."""
    if _STATE["provider"] != "gitlab":
        _git("push", "-u", REMOTE, branch)
        return False
    options = [
        "merge_request.create", f"merge_request.target={BASE_BRANCH}",
        f"merge_request.title={title}",
        f"merge_request.description={' '.join(body.split())}",  # no newlines allowed
        "merge_request.remove_source_branch",
    ] + [f"merge_request.label={label}" for label in labels]
    cmd = ["git", "push", "-u", REMOTE, branch]
    for option in options:
        cmd += ["-o", option]
    result = subprocess.run(cmd, cwd=_STATE["root"], capture_output=True, text=True)
    if result.returncode != 0:
        if "push option" in result.stderr.lower():
            print("  ~ server rejected push options - pushing plain, open the MR manually")
            _git("push", "-u", REMOTE, branch)
            return False
        raise RuntimeError(f"git push failed:\n{result.stderr.strip()}")
    for line in result.stderr.splitlines():
        if line.startswith("remote:") and line[7:].strip():
            print(f"  {line}")
    return True


def _openGiteaPr(branch, title, body, labels):
    token = os.environ.get("GITEA_TOKEN")
    remote = _remoteInfo()
    if not token:
        print(f"  GITEA_TOKEN not set. Branch '{branch}' is pushed - open the PR manually "
              f"at {_baseUrl(remote)}/{remote['path']}/compare/{BASE_BRANCH}...{branch}")
        return
    api = f"{_baseUrl(remote)}/api/v1/repos/{remote['path']}"
    payload = {"head": branch, "base": BASE_BRANCH, "title": title, "body": body}
    if labels:
        try:
            known = {l["name"]: l["id"]
                     for l in _httpJson("GET", f"{api}/labels?limit=50", token)}
        except RuntimeError:
            known = {}
            print("  ~ could not list labels (token may need 'issue: Read') - "
                  "PR created without labels")
            labels = []
        ids = [known[name] for name in labels if name in known]
        missing = [name for name in labels if name not in known]
        if missing:
            print(f"  ~ label(s) {missing} do not exist in the repo - PR created without them")
        if ids:
            payload["labels"] = ids
    pr = _httpJson("POST", f"{api}/pulls", token, payload)
    print(f"  PR created: {pr.get('html_url')}")


def _openGithubPr(branch, title, body, labels):
    if shutil.which("gh") is None:
        print(f"  gh CLI not found. Branch '{branch}' is pushed - open the PR manually.")
        return
    base = ["gh", "pr", "create", "--base", BASE_BRANCH, "--head", branch,
            "--title", title, "--body", body]
    labelArgs = [arg for label in labels for arg in ("--label", label)]
    result = subprocess.run(base + labelArgs, cwd=_STATE["root"],
                            capture_output=True, text=True)
    if result.returncode != 0 and labels:
        result = subprocess.run(base, cwd=_STATE["root"], capture_output=True, text=True)
        if result.returncode == 0:
            print(f"  ~ label(s) {labels} do not exist yet - PR created without them")
    if result.returncode != 0:
        print(f"  ! could not create PR: {result.stderr.strip()}")
        return
    print(f"  PR created: {result.stdout.strip()}")


def _openPr(branch, title, body, labels):
    provider = _STATE["provider"]
    if provider == "gitea":
        _openGiteaPr(branch, title, body, labels)
    elif provider == "github":
        _openGithubPr(branch, title, body, labels)
    else:
        print(f"  Branch '{branch}' is pushed - open the merge/pull request manually "
              f"(use --provider gitlab|gitea|github to automate).")


def _submitChange(action, slug, applyFn, paths, commitMsg, prTitle, prBody, labels):
    if _STATE["local"]:
        applyFn()
        print("  (local mode) file(s) written, git skipped")
        return
    stamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    branch = f"rule/{action}-{slug}-{stamp}"
    _git("checkout", "-b", branch)
    try:
        applyFn()
        if action != "delete":  # git rm already staged the removal
            _git("add", "-A", "--", *paths)
        _git("commit", "-m", commitMsg)
        alreadyOpened = _pushBranch(branch, prTitle, prBody, labels)
    except Exception:
        print(f"  ! failed while on branch '{branch}' - fix manually or "
              f"'git checkout {BASE_BRANCH}' and delete the branch")
        raise
    if not alreadyOpened:
        _openPr(branch, prTitle, prBody, labels)
    _git("checkout", BASE_BRANCH)


# --------------------------------------------------------------------------
# 1) Create
# --------------------------------------------------------------------------
def _createRule():
    print("\n=== Create new rule ===")
    _syncBase()
    name = _ask("Rule name")
    description = _ask("Description (what it detects and why)")
    authors = _askCsv("Author(s)", default=[_gitUser()])
    platform = _askChoice("Platform", PLATFORMS, default="Windows")
    domain = _askChoice("Domain", DOMAINS, default="Endpoint")
    language = _askChoice("Query language", LANGUAGES, default="esql")

    ruleType = "esql" if language == "esql" else "query"
    index = []
    if language != "esql":
        index = _askCsv("Index patterns (e.g. logs-*, winlogbeat-*)")
        while not index:
            print("  ! at least one index pattern is required for lucene/kuery")
            index = _askCsv("Index patterns")
    query = _askQuery(language)

    interval = _ask("Run interval", default="5m", pattern=r"\d+[smhd]",
                    patternHint="(e.g. 5m)")
    lookback = _ask("Lookback (from)", default="now-6m", pattern=r"now-\d+[smhd]",
                    patternHint="(e.g. now-6m)")
    severity = _askChoice("Severity", SEVERITIES, default="medium")
    risk = int(_ask("Risk score 0-100", default=RISK_DEFAULT[severity],
                    pattern=r"\d{1,3}"))
    risk = min(risk, 100)

    tactic, threat = _askThreat()
    extraTags = _askCsv("Extra tags", default=None)
    tags = [f"Domain:{domain}", f"OS:{platform}", "Use Case:Threat Detection",
            f"Tactic:{tactic}"] + extraTags
    falsePositives = _askLines("False positives") or ["Unknown"]
    references = _askLines("References (URLs)")
    note = _askMultiline("Triage notes (optional, END alone to skip)")
    environment = _ask("Environment/client (optional)", required=False)
    dataSources = _askCsv("Data sources (e.g. winlogbeat, elastic-defend)")
    testing = _ask("How was it tested? (optional)", required=False)

    rule = {
        "rule_id": str(uuid.uuid4()),
        "name": name,
        "description": description,
        "author": authors,
        "type": ruleType,
        "language": language,
    }
    if index:
        rule["index"] = index
    rule.update({
        "query": query,
        "interval": interval,
        "from": lookback,
        "to": "now",
        "max_signals": 100,
        "enabled": False,
        "severity": severity,
        "risk_score": risk,
        "tags": tags,
        "false_positives": falsePositives,
        "references": references,
        "note": note,
        "threat": threat,
        "meta": {
            "status": "experimental",
            "version": 1,
            "created": _today(),
            "modified": _today(),
            "team": "detection-engineering",
            "environment": environment,
            "reviewed_by": "",
            "data_sources": dataSources,
            "testing": testing,
        },
    })

    relative = Path(RULES_DIR) / _slugify(tactic) / (
        f"{_slugify(platform)}_{_slugify(name)}.yml"
    )
    target = Path(_STATE["root"]) / relative
    if target.exists():
        print(f"  ! {relative} already exists - use Edit instead")
        return

    print("\n--- Preview ---")
    print(_dumpYaml(rule))
    print(f"File: {relative.as_posix()}")
    if not _askYesNo("Save and submit?", default=True):
        print("  cancelled")
        return

    body = (f"New rule: **{name}**\n\n- rule_id: `{rule['rule_id']}`\n"
            f"- severity: {severity}\n- language: {language}\n"
            f"- status: experimental (disabled until reviewed)\n")
    _submitChange(
        "create", _slugify(name),
        lambda: _writeRule(target, rule),
        [relative.as_posix()],
        f"rule: add {name}",
        f"[NEW] {name}", body, [],
    )


# --------------------------------------------------------------------------
# 2) Edit
# --------------------------------------------------------------------------
EDIT_FIELDS = ["name", "description", "query", "schedule", "severity", "tags",
               "false_positives", "references", "threat", "note", "status",
               "testing"]


def _applyEdit(rule, field):
    meta = rule.setdefault("meta", {})
    if field == "name":
        rule["name"] = _ask("Name", default=rule["name"])
    elif field == "description":
        rule["description"] = _ask("Description", default=rule["description"])
    elif field == "query":
        print("Current query:\n" + rule["query"])
        rule["query"] = _askQuery(rule["language"])
    elif field == "schedule":
        rule["interval"] = _ask("Run interval", default=rule["interval"],
                                pattern=r"\d+[smhd]")
        rule["from"] = _ask("Lookback (from)", default=rule["from"],
                            pattern=r"now-\d+[smhd]")
    elif field == "severity":
        rule["severity"] = _askChoice("Severity", SEVERITIES, default=rule["severity"])
        rule["risk_score"] = min(int(_ask(
            "Risk score 0-100",
            default=RISK_DEFAULT[rule["severity"]], pattern=r"\d{1,3}")), 100)
    elif field == "tags":
        rule["tags"] = _askCsv("Tags", default=rule.get("tags", []))
    elif field == "false_positives":
        rule["false_positives"] = _editLines(
            "false positives", rule.get("false_positives", [])) or ["Unknown"]
    elif field == "references":
        rule["references"] = _editLines("references", rule.get("references", []))
    elif field == "threat":
        _, rule["threat"] = _askThreat()
    elif field == "note":
        print("Current note:\n" + (rule.get("note") or "(empty)"))
        if _askYesNo("Replace note?"):
            rule["note"] = _askMultiline("New triage notes")
    elif field == "status":
        meta["status"] = _askChoice("Status", STATUSES,
                                    default=meta.get("status", "experimental"))
    elif field == "testing":
        meta["testing"] = _ask("Testing notes", default=meta.get("testing", ""),
                               required=False)


def _editRule():
    print("\n=== Edit existing rule ===")
    _syncBase()
    path, original = _pickRule()
    rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    before = _dumpYaml(original)
    changed = []

    while True:
        print(f"\nEditing: {rule['name']}  ({_relPath(path)})")
        choice = _askChoice("Field to edit (or 'done')", EDIT_FIELDS + ["done"],
                            default="done")
        if choice == "done":
            break
        _applyEdit(rule, choice)
        if choice not in changed:
            changed.append(choice)

    if not changed:
        print("  nothing changed")
        return

    meta = rule.setdefault("meta", {})
    meta["version"] = int(meta.get("version", 1)) + 1
    meta["modified"] = _today()
    meta["reviewed_by"] = ""

    after = _dumpYaml(rule)
    print("\n--- Diff ---")
    sys.stdout.writelines(difflib.unified_diff(
        before.splitlines(True), after.splitlines(True),
        fromfile="current", tofile="edited"))
    if not _askYesNo("\nSave and submit?", default=True):
        print("  cancelled")
        return

    relative = _relPath(path)
    reason = _ask("Short reason for the change")
    body = (f"Edit rule: **{rule['name']}**\n\n- fields changed: "
            f"{', '.join(changed)}\n- new meta.version: {meta['version']}\n"
            f"- reason: {reason}\n")
    _submitChange(
        "edit", _slugify(rule["name"]),
        lambda: _writeRule(path, rule),
        [relative],
        f"rule: update {rule['name']} ({', '.join(changed)})",
        f"[EDIT] {rule['name']}", body, [],
    )


# --------------------------------------------------------------------------
# 3) Delete (dual approval)
# --------------------------------------------------------------------------
def _deleteRule():
    print("\n=== Delete rule (requires 2 approvals) ===")
    _syncBase()
    path, rule = _pickRule()
    relative = _relPath(path)
    print(f"\nYou are about to request deletion of:\n  {rule['name']}\n  {relative}")
    typed = _ask("Type the exact rule name to confirm")
    if typed != rule["name"]:
        print("  name does not match - cancelled")
        return
    reason = _ask("Reason for deletion")
    requester = _gitUser()
    body = (
        f"## Rule deletion request\n\n"
        f"- rule: **{rule['name']}**\n- rule_id: `{rule['rule_id']}`\n"
        f"- file: `{relative}`\n- requested by: {requester}\n"
        f"- reason: {reason}\n\n"
        f"**Dual approval required:** 2 distinct reviewers (not the author) "
        f"must approve before this can be merged.\n"
    )
    _submitChange(
        "delete", _slugify(rule["name"]),
        lambda: _git("rm", "-q", "--", relative) if not _STATE["local"]
        else path.unlink(),
        [relative],
        f"rule: delete {rule['name']}",
        f"[DELETE] {rule['name']}", body, [DELETE_LABEL],
    )
    print("  Deletion is NOT effective until the PR gets 2 approvals and is merged.")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def _main():
    parser = argparse.ArgumentParser(description="Detection rule YAML manager")
    parser.add_argument("--local", action="store_true",
                        help="only write files, skip git/PR steps")
    parser.add_argument("--repo", default=".", help="path inside the rules repo")
    parser.add_argument("--provider", choices=["auto", "github", "gitlab", "gitea"],
                        default=None, help="git host (default: auto-detect from remote)")
    args = parser.parse_args()

    _STATE["local"] = args.local
    if args.local:
        _STATE["root"] = str(Path(args.repo).resolve())
        _loadDotenv(_STATE["root"])
    else:
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=args.repo,
                             capture_output=True, text=True)
        if top.returncode != 0:
            sys.exit("Not inside a git repository (use --local to skip git).")
        _STATE["root"] = top.stdout.strip()
        _loadDotenv(_STATE["root"])
        _STATE["provider"] = _detectProvider(_remoteInfo(), args.provider)
        print(f"Git host: {_STATE['provider']}")

    menu = {"1": _createRule, "2": _editRule, "3": _deleteRule}
    while True:
        print("\n==== Detection Rule Manager ====")
        print("  1) Create new rule")
        print("  2) Edit existing rule")
        print("  3) Delete rule (dual approval)")
        print("  q) Quit")
        choice = input("Select: ").strip().lower()
        if choice == "q":
            return
        action = menu.get(choice)
        if not action:
            print("  ! invalid choice")
            continue
        try:
            action()
        except RuntimeError as exc:
            print(f"\nERROR: {exc}")


if __name__ == "__main__":
    try:
        _main()
    except (KeyboardInterrupt, EOFError):
        print("\nAborted.")
