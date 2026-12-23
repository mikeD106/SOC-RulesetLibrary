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

SEVERITIES = ["low", "medium", "high", "critical"]
RISK_DEFAULT = {"low": 21, "medium": 47, "high": 73, "critical": 99}
LANGUAGES = ["esql", "lucene", "kuery"]
DATA_FILE = "data/mitre_attack.json"      # built by scripts/updateMitre.py
OPTIONS_FILE = "config/options.yml"       # selectable values, editable via PR
_CACHE = {}
_PENDING = {}                             # new option values typed via "other"
_FALLBACK_OPTIONS = {
    "platforms": ["Windows", "Linux", "macOS", "Network", "Email", "Cloud"],
    "domains": ["Endpoint", "Network", "Email", "Cloud", "Identity", "Application"],
    "data_sources": ["Elastic Defend", "Winlogbeat", "FortiGate", "FortiMail"],
    "use_cases": ["Threat Detection"],
    "teams": ["detection-engineering"],
    "environments": [],
    "index_patterns": ["logs-*", "winlogbeat-*", "filebeat-*"],
}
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
# Selection helpers: numbered, filterable, multi-select, "other"
# --------------------------------------------------------------------------
def _printColumns(rows):
    if not rows:
        print("  (empty)")
        return
    width = shutil.get_terminal_size((100, 20)).columns
    colWidth = max(len(row) for row in rows) + 3
    cols = max(1, min(3, width // colWidth))
    perCol = -(-len(rows) // cols)
    for i in range(perCol):
        line = "".join(rows[i + j * perCol].ljust(colWidth)
                       for j in range(cols) if i + j * perCol < len(rows))
        print("  " + line.rstrip())


def _parseSelection(raw, size):
    """'1,3,5-7,o' -> ([0, 2, 4, 5, 6], True) or None if invalid (numbers are 1-based)."""
    picks, wantOther = [], False
    for token in raw.replace(" ", "").split(","):
        if not token:
            continue
        if token.lower() == "o":
            wantOther = True
        elif re.fullmatch(r"\d+", token) and 1 <= int(token) <= size:
            picks.append(int(token) - 1)
        elif re.fullmatch(r"\d+-\d+", token):
            start, end = (int(part) for part in token.split("-"))
            if not 1 <= start <= end <= size:
                return None
            picks.extend(range(start - 1, end))
        else:
            return None
    return list(dict.fromkeys(picks)), wantOther


def _askOther(existing):
    """Ask for a value that is not in the list. Returns the canonical value or None."""
    while True:
        value = " ".join(input("  New value: ").split())
        if not value:
            return None
        if "," in value:
            print("  ! no commas - add one value at a time")
            continue
        for item in existing:
            if item.lower() == value.lower():
                return item
        return value


def _pickFromList(label, items, multi=False, allowOther=True, required=True, default=None):
    """Numbered picker. Type text to filter, 'o' for other. Returns (selected, newValues)."""
    items = list(items)
    view = list(items)
    while True:
        _printColumns([f"{i:>3}. {value}" for i, value in enumerate(view, 1)])
        notes = ["numbers like 1,3,5-7" if multi else "a number", "text = filter"]
        if allowOther:
            notes.append("o = other")
        if view != items:
            notes.append("* = show all")
        if default:
            notes.append("Enter = " + ", ".join(default))
        elif not required:
            notes.append("Enter = skip")
        raw = input(f"{label} ({'; '.join(notes)}): ").strip()

        if not raw:
            if default:
                return list(default), []
            if not required:
                return [], []
            print("  ! this field is required")
            continue
        if raw == "*":
            view = list(items)
            continue

        parsed = _parseSelection(raw, len(view)) if re.fullmatch(r"[0-9,\-\soO]+", raw) else None
        if parsed is not None:
            picks, wantOther = parsed
            if wantOther and not allowOther:
                print("  ! 'o' is not available here")
                continue
            if not multi and len(picks) + int(wantOther) > 1:
                print("  ! pick only one")
                continue
            selected, newValues = [view[i] for i in picks], []
            if wantOther:
                value = _askOther(items)
                if value is None:
                    continue
                if value not in selected:
                    selected.append(value)
                if value not in items:
                    newValues.append(value)
            if not selected:
                print("  ! nothing selected")
                continue
            return selected, newValues

        view = [value for value in items if raw.lower() in value.lower()]
        if not view:
            print(f"  ! no match for '{raw}'")
            view = list(items)


# --------------------------------------------------------------------------
# Option lists (config/options.yml): new values typed via "other" are saved
# into the same pull request so the whole team gets them.
# --------------------------------------------------------------------------
def _loadOptions():
    if "options" not in _CACHE:
        path = Path(_STATE["root"]) / OPTIONS_FILE
        data = {}
        if path.is_file():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        merged = {key: [str(v) for v in (values or [])] for key, values in data.items()}
        for key, values in _FALLBACK_OPTIONS.items():
            merged.setdefault(key, list(values))
        _CACHE["options"] = merged
    return _CACHE["options"]


def _askOption(key, label, multi=False, required=True, default=None):
    items = _loadOptions().setdefault(key, [])
    selected, newValues = _pickFromList(label, items, multi=multi,
                                        required=required, default=default)
    for value in newValues:
        _PENDING.setdefault(key, []).append(value)
        items.append(value)          # visible in later prompts of this session
    return selected


def _pendingOptionPaths():
    return [OPTIONS_FILE] if _PENDING else []


def _writeOptions():
    if not _PENDING:
        return
    path = Path(_STATE["root"]) / OPTIONS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    header = ("# Selectable values for the ruleManager.py prompts.\n"
              "# New values typed via 'o = other' are added here automatically (in the PR).\n"
              "# You can also edit this file by hand in a PR.\n")
    body = yaml.dump(_loadOptions(), Dumper=_RuleDumper, sort_keys=False,
                     allow_unicode=True)
    path.write_text(header + body, encoding="utf-8")


def _describePending():
    return "; ".join(f"{key}: {', '.join(values)}" for key, values in _PENDING.items())


def _resetSession():
    _CACHE.clear()
    _PENDING.clear()


def _prefixValues(tags, prefix):
    return [tag.split(":", 1)[1] for tag in tags if tag.startswith(prefix + ":")]


def _syncPrefixTags(tags, prefix, values):
    kept = [tag for tag in tags if not tag.startswith(prefix + ":")]
    return kept + [f"{prefix}:{value}" for value in values]


# --------------------------------------------------------------------------
# MITRE ATT&CK picker (search, browse by tactic, multi-select)
# --------------------------------------------------------------------------
def _loadMitre():
    if "mitre" not in _CACHE:
        path = Path(_STATE["root"]) / DATA_FILE
        if not path.is_file():
            raise RuntimeError(f"{DATA_FILE} not found - run scripts/updateMitre.py first")
        data = json.loads(path.read_text(encoding="utf-8"))
        data["techById"] = {t["id"]: t for t in data["techniques"]}
        data["tacticById"] = {t["id"]: t for t in data["tactics"]}
        data["tacticByName"] = {t["name"]: t for t in data["tactics"]}
        _CACHE["mitre"] = data
    return _CACHE["mitre"]


def _tacticNames(mitre, ids):
    return [mitre["tacticById"][i]["name"] for i in ids if i in mitre["tacticById"]]


def _rankMatch(needle, itemId, name):
    idLow, nameLow = itemId.lower(), name.lower()
    if needle == idLow:
        return 0
    if idLow.startswith(needle):
        return 1
    if nameLow.startswith(needle):
        return 2
    words = needle.split()
    if words and all(word in nameLow or word in idLow for word in words):
        return 3
    return None


def _searchMitre(mitre, query, limit=40):
    needle = query.lower().strip()
    hits = []
    for tech in mitre["techniques"]:
        rank = _rankMatch(needle, tech["id"], tech["name"])
        if rank is not None:
            hits.append((rank, tech["id"], tech, None))
        for sub in tech["subs"]:
            rank = _rankMatch(needle, sub["id"], sub["name"])
            if rank is not None:
                hits.append((rank, sub["id"], tech, sub))
    hits.sort(key=lambda hit: (hit[0], hit[1]))
    return hits[:limit]


def _techRow(mitre, tech, sub=None):
    tactics = ", ".join(_tacticNames(mitre, tech["tactics"]))
    if sub:
        return f"{sub['id']:<10} {sub['name']}  ({tech['name']}) [{tactics}]"
    return f"{tech['id']:<10} {tech['name']}  [{tactics}]"


def _addTechnique(state, mitre, tech, sub=None, tactics=None):
    entry = state.setdefault(tech["id"], {"tactics": [], "subs": []})
    if tactics is None:
        if entry["tactics"]:
            tactics = []                       # keep what was chosen before
        elif len(tech["tactics"]) == 1:
            tactics = list(tech["tactics"])
        else:
            names = _tacticNames(mitre, tech["tactics"])
            print(f"  {tech['id']} {tech['name']} belongs to {len(names)} tactics.")
            chosen, _ = _pickFromList("  Attach to which tactics", names, multi=True,
                                      allowOther=False, default=names)
            tactics = [mitre["tacticByName"][name]["id"] for name in chosen]
    for tacticId in tactics:
        if tacticId not in entry["tactics"]:
            entry["tactics"].append(tacticId)
    if sub and sub["id"] not in entry["subs"]:
        entry["subs"].append(sub["id"])


def _mitreSearch(state, mitre, query):
    hits = _searchMitre(mitre, query)
    if not hits:
        print(f"  ! nothing matches '{query}'")
        return
    lookup = {}
    for _, _, tech, sub in hits:
        lookup[_techRow(mitre, tech, sub)] = (tech, sub)
    if len(hits) == 40:
        print("  (showing the first 40 matches - refine the search for more)")
    chosen, _ = _pickFromList("Add", list(lookup), multi=True, allowOther=False,
                              required=False)
    for row in chosen:
        tech, sub = lookup[row]
        _addTechnique(state, mitre, tech, sub)


def _mitreBrowse(state, mitre):
    names = [tactic["name"] for tactic in mitre["tactics"]]
    picked, _ = _pickFromList("Tactic(s)", names, multi=True, allowOther=False,
                              required=False)
    for name in picked:
        tactic = mitre["tacticByName"][name]
        techs = [t for t in mitre["techniques"] if tactic["id"] in t["tactics"]]
        rows = {}
        for tech in techs:
            suffix = f"  [{len(tech['subs'])} sub]" if tech["subs"] else ""
            rows[f"{tech['id']:<7} {tech['name']}{suffix}"] = tech
        print(f"\n  {name}: {len(techs)} techniques")
        chosen, _ = _pickFromList(f"{name} - technique(s)", list(rows), multi=True,
                                  allowOther=False, required=False)
        for row in chosen:
            tech = rows[row]
            _addTechnique(state, mitre, tech, None, tactics=[tactic["id"]])
            if tech["subs"]:
                subRows = {f"{s['id']:<10} {s['name']}": s for s in tech["subs"]}
                subs, _ = _pickFromList(f"{tech['id']} sub-technique(s)", list(subRows),
                                        multi=True, allowOther=False, required=False)
                for subRow in subs:
                    _addTechnique(state, mitre, tech, subRows[subRow],
                                  tactics=[tactic["id"]])


def _mitreReview(state, mitre):
    entries = {}
    for techId in sorted(state):
        tech = mitre["techById"][techId]
        names = ", ".join(_tacticNames(mitre, state[techId]["tactics"] or tech["tactics"]))
        entries[f"{techId:<10} {tech['name']}  [{names}]"] = ("tech", techId, None)
        subNames = {s["id"]: s["name"] for s in tech["subs"]}
        for subId in sorted(state[techId]["subs"]):
            entries[f"    {subId:<10} {subNames.get(subId, '?')}"] = ("sub", techId, subId)
    if not entries:
        print("  nothing selected yet")
        return
    removed, _ = _pickFromList("Remove", list(entries), multi=True, allowOther=False,
                               required=False)
    for row in removed:
        kind, techId, subId = entries[row]
        if kind == "tech":
            state.pop(techId, None)
        elif techId in state and subId in state[techId]["subs"]:
            state[techId]["subs"].remove(subId)


def _summarize(state):
    if not state:
        return "nothing yet"
    parts = []
    for techId in sorted(state):
        subs = ", ".join(sub.split(".")[1] for sub in sorted(state[techId]["subs"]))
        parts.append(f"{techId}" + (f" (.{subs})" if subs else ""))
    return f"{len(state)} technique(s): " + ", ".join(parts)


def _threatToState(threat, mitre):
    state = {}
    for entry in threat or []:
        tacticId = (entry.get("tactic") or {}).get("id")
        for tech in entry.get("technique") or []:
            techId = tech.get("id")
            if techId not in mitre["techById"]:
                print(f"  ~ {techId} is not in the ATT&CK dataset - dropped")
                continue
            slot = state.setdefault(techId, {"tactics": [], "subs": []})
            if tacticId in mitre["tacticById"] and tacticId not in slot["tactics"]:
                slot["tactics"].append(tacticId)
            for sub in tech.get("subtechnique") or []:
                if sub.get("id") and sub["id"] not in slot["subs"]:
                    slot["subs"].append(sub["id"])
    return state


def _stateToThreat(state, mitre):
    byTactic = {}
    for techId, slot in state.items():
        for tacticId in (slot["tactics"] or mitre["techById"][techId]["tactics"]):
            byTactic.setdefault(tacticId, []).append(techId)
    threat, names = [], []
    for tactic in mitre["tactics"]:
        techIds = sorted(byTactic.get(tactic["id"], []))
        if not techIds:
            continue
        techniques = []
        for techId in techIds:
            tech = mitre["techById"][techId]
            item = {"id": techId, "name": tech["name"],
                    "reference": f"https://attack.mitre.org/techniques/{techId}/"}
            subs = [s for s in tech["subs"] if s["id"] in state[techId]["subs"]]
            if subs:
                item["subtechnique"] = [
                    {"id": s["id"], "name": s["name"],
                     "reference": "https://attack.mitre.org/techniques/"
                                  + s["id"].replace(".", "/") + "/"}
                    for s in subs]
            techniques.append(item)
        threat.append({
            "framework": "MITRE ATT&CK",
            "tactic": {"id": tactic["id"], "name": tactic["name"],
                       "reference": f"https://attack.mitre.org/tactics/{tactic['id']}/"},
            "technique": techniques,
        })
        names.append(tactic["name"])
    return threat, names


def _askThreat(current=None):
    """Interactive ATT&CK picker. Returns (threat list, tactic names in matrix order)."""
    mitre = _loadMitre()
    state = _threatToState(current, mitre)
    print(f"\nMITRE ATT&CK v{mitre['version']} picker "
          f"(type a name or ID at the prompt to search, e.g. 'phishing' or 'T1059')")
    while True:
        print(f"\n  Selected: {_summarize(state)}")
        print("  s) search    b) browse by tactic    l) review/remove    d) done")
        choice = input("MITRE> ").strip()
        key = choice.lower()
        if key == "d":
            if not state:
                print("  ! select at least one technique")
                continue
            return _stateToThreat(state, mitre)
        if key == "b":
            _mitreBrowse(state, mitre)
        elif key == "l":
            _mitreReview(state, mitre)
        elif key == "s" or not choice:
            query = input("  Search (name or ID): ").strip()
            if query:
                _mitreSearch(state, mitre, query)
        else:
            _mitreSearch(state, mitre, choice)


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
    _resetSession()
    name = _ask("Rule name")
    description = _ask("Description (what it detects and why)")
    authors = _askCsv("Author(s)", default=[_gitUser()])
    platforms = _askOption("platforms", "Platform / OS", multi=True)
    domains = _askOption("domains", "Domain", multi=True)
    dataSources = _askOption("data_sources", "Data source(s)", multi=True)
    useCases = _askOption("use_cases", "Use case", multi=True,
                          default=["Threat Detection"])
    language = _askChoice("Query language", LANGUAGES, default="esql")

    ruleType = "esql" if language == "esql" else "query"
    index = []
    if language != "esql":
        index = _askOption("index_patterns", "Index pattern(s)", multi=True)
    query = _askQuery(language)

    interval = _ask("Run interval", default="5m", pattern=r"\d+[smhd]",
                    patternHint="(e.g. 5m)")
    lookback = _ask("Lookback (from)", default="now-6m", pattern=r"now-\d+[smhd]",
                    patternHint="(e.g. now-6m)")
    severity = _askChoice("Severity", SEVERITIES, default="medium")
    risk = int(_ask("Risk score 0-100", default=RISK_DEFAULT[severity],
                    pattern=r"\d{1,3}"))
    risk = min(risk, 100)

    threat, tacticNames = _askThreat()
    if len(tacticNames) > 1:
        print("\nThis rule maps to several tactics.")
        primary = _pickFromList("Primary tactic (decides the rules/ sub-folder)",
                                tacticNames, allowOther=False,
                                default=[tacticNames[0]])[0][0]
    else:
        primary = tacticNames[0]

    extraTags = _askCsv("Extra tags", default=None)
    tags = list(dict.fromkeys(
        [f"Domain:{v}" for v in domains] + [f"OS:{v}" for v in platforms]
        + [f"Data Source:{v}" for v in dataSources]
        + [f"Use Case:{v}" for v in useCases]
        + [f"Tactic:{v}" for v in tacticNames] + extraTags))
    falsePositives = _askLines("False positives") or ["Unknown"]
    references = _askLines("References (URLs)")
    note = _askMultiline("Triage notes (optional, END alone to skip)")
    environment = (_askOption("environments", "Environment / client", required=False)
                   or [""])[0]
    team = _askOption("teams", "Team", default=["detection-engineering"])[0]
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
            "team": team,
            "environment": environment,
            "reviewed_by": "",
            "data_sources": dataSources,
            "testing": testing,
        },
    })

    relative = Path(RULES_DIR) / _slugify(primary) / (
        f"{_slugify(platforms[0])}_{_slugify(name)}.yml"
    )
    target = Path(_STATE["root"]) / relative
    if target.exists():
        print(f"  ! {relative} already exists - use Edit instead")
        return

    print("\n--- Preview ---")
    print(_dumpYaml(rule))
    print(f"File: {relative.as_posix()}")
    if _PENDING:
        print(f"New option values (saved to {OPTIONS_FILE} in the same PR): "
              f"{_describePending()}")
    if not _askYesNo("Save and submit?", default=True):
        print("  cancelled")
        return

    body = (f"New rule: **{name}**\n\n- rule_id: `{rule['rule_id']}`\n"
            f"- severity: {severity}\n- language: {language}\n"
            f"- tactics: {', '.join(tacticNames)}\n"
            f"- status: experimental (disabled until reviewed)\n")
    if _PENDING:
        body += f"- new option values: {_describePending()}\n"

    def _apply():
        _writeRule(target, rule)
        _writeOptions()

    _submitChange(
        "create", _slugify(name), _apply,
        [relative.as_posix()] + _pendingOptionPaths(),
        f"rule: add {name}",
        f"[NEW] {name}", body, [],
    )
    _PENDING.clear()


# --------------------------------------------------------------------------
# 2) Edit
# --------------------------------------------------------------------------
EDIT_FIELDS = ["name", "description", "query", "schedule", "severity",
               "classification", "environment", "tags", "false_positives",
               "references", "threat", "note", "status", "testing"]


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
    elif field == "classification":
        tags = rule.get("tags", [])
        for key, prefix, label in (("domains", "Domain", "Domain(s)"),
                                   ("platforms", "OS", "Platform(s)"),
                                   ("data_sources", "Data Source", "Data source(s)"),
                                   ("use_cases", "Use Case", "Use case(s)")):
            current = _prefixValues(tags, prefix)
            if prefix == "Data Source" and not current:
                current = meta.get("data_sources", [])
            chosen = _askOption(key, label, multi=True, default=current or None)
            tags = _syncPrefixTags(tags, prefix, chosen)
            if prefix == "Data Source":
                meta["data_sources"] = chosen
        rule["tags"] = tags
    elif field == "environment":
        current = meta.get("environment", "")
        chosen = _askOption("environments", "Environment / client", required=False,
                            default=[current] if current else None)
        meta["environment"] = chosen[0] if chosen else ""
    elif field == "threat":
        rule["threat"], names = _askThreat(rule.get("threat"))
        rule["tags"] = _syncPrefixTags(rule.get("tags", []), "Tactic", names)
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
    _resetSession()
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

    # the rules/<tactic>/ folder must match one of the rule's tactics
    newPath = path
    tacticNames = [t["tactic"]["name"] for t in rule["threat"]]
    if path.parent.name not in [_slugify(n) for n in tacticNames]:
        if len(tacticNames) > 1:
            primary = _pickFromList("Primary tactic (new rules/ sub-folder)", tacticNames,
                                    allowOther=False, default=[tacticNames[0]])[0][0]
        else:
            primary = tacticNames[0]
        newPath = _rulesRoot() / _slugify(primary) / path.name
        print(f"  File moves: {_relPath(path)} -> {_relPath(newPath)}")
    if _PENDING:
        print(f"New option values (saved to {OPTIONS_FILE} in the same PR): "
              f"{_describePending()}")

    reason = _ask("Short reason for the change")
    body = (f"Edit rule: **{rule['name']}**\n\n- fields changed: "
            f"{', '.join(changed)}\n- new meta.version: {meta['version']}\n"
            f"- reason: {reason}\n")
    if newPath != path:
        body += f"- moved to `{_relPath(newPath)}`\n"
    if _PENDING:
        body += f"- new option values: {_describePending()}\n"

    def _apply():
        _writeRule(newPath, rule)
        if newPath != path:
            path.unlink()
        _writeOptions()

    paths = [_relPath(path)] + ([_relPath(newPath)] if newPath != path else [])
    _submitChange(
        "edit", _slugify(rule["name"]), _apply,
        paths + _pendingOptionPaths(),
        f"rule: update {rule['name']} ({', '.join(changed)})",
        f"[EDIT] {rule['name']}", body, [],
    )
    _PENDING.clear()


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
