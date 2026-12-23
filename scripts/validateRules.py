#!/usr/bin/env python3
"""
validateRules.py - CI validator for the detection rule YAML baseline.

Checks every rules/**/*.yml for:
  1. YAML syntax and duplicate keys
  2. JSON Schema (required fields, types, enums, esql/lucene conditionals)
  3. Semantic rules (unique rule_id, query sanity, MITRE/tag/path consistency)

Prints GitHub Actions annotations and exits 1 if anything fails.
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import yaml
from jsonschema import Draft7Validator

PATH_PATTERN = re.compile(r"^rules/([a-z_]+)/[a-z0-9_]+\.yml$")


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that keeps dates as strings and rejects duplicate keys."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for keyNode, _ in node.value:
            key = self.construct_object(keyNode, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key '{key}'", keyNode.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


_StrictLoader.yaml_implicit_resolvers = {
    char: [(tag, rx) for tag, rx in resolvers
           if tag != "tag:yaml.org,2002:timestamp"]
    for char, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


_FORMAT = {"mode": "plain"}


def _annotate(path, message):
    # "github" mode emits ::error annotations (Gitea Actions understands them);
    # "plain" is readable in any CI log, e.g. GitLab.
    if _FORMAT["mode"] == "github":
        print(f"::error file={path}::{message}")
    else:
        print(f"ERROR {path}: {message}")


def _slugify(text):
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _formatSchemaError(error):
    location = ".".join(str(part) for part in error.absolute_path) or "(root)"
    if error.validator == "required":
        return f"missing required field: {error.message.split(' ')[0]} at {location}"
    return f"{location}: {error.message[:200]}"


def _loadMitre(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    data["techById"] = {t["id"]: t for t in data["techniques"]}
    data["tacticById"] = {t["id"]: t for t in data["tactics"]}
    return data


def _mitreChecks(rule, mitre):
    """Technique/tactic IDs, names and tactic membership must match ATT&CK."""
    problems = []
    for entry in rule.get("threat") or []:
        tactic = (entry or {}).get("tactic") or {}
        known = mitre["tacticById"].get(tactic.get("id"))
        if not known:
            problems.append(f"unknown MITRE tactic id {tactic.get('id')}")
            continue
        if tactic.get("name") != known["name"]:
            problems.append(f"tactic {tactic['id']} is '{known['name']}', "
                            f"not '{tactic.get('name')}'")
        for tech in (entry or {}).get("technique") or []:
            ref = mitre["techById"].get(tech.get("id"))
            if not ref:
                problems.append(f"unknown MITRE technique {tech.get('id')}")
                continue
            if tech.get("name") != ref["name"]:
                problems.append(f"technique {ref['id']} is '{ref['name']}', "
                                f"not '{tech.get('name')}'")
            if tactic["id"] not in ref["tactics"]:
                problems.append(f"technique {ref['id']} does not belong to tactic "
                                f"{known['name']} ({tactic['id']})")
            subNames = {sub["id"]: sub["name"] for sub in ref["subs"]}
            for sub in tech.get("subtechnique") or []:
                if sub.get("id") not in subNames:
                    problems.append(f"unknown sub-technique {sub.get('id')} "
                                    f"under {ref['id']}")
                elif sub.get("name") != subNames[sub["id"]]:
                    problems.append(f"sub-technique {sub['id']} is "
                                    f"'{subNames[sub['id']]}', not '{sub.get('name')}'")
    return problems


def _semanticChecks(relPath, rule, mitre=None):
    problems = []
    if mitre:
        problems += _mitreChecks(rule, mitre)

    if not PATH_PATTERN.match(relPath):
        problems.append(
            "file path must match rules/<tactic>/<name>.yml "
            "(lowercase letters, digits, underscores)"
        )

    query = rule.get("query", "")
    if isinstance(query, str) and query.strip():
        unescaped = query.replace('\\"', "")
        if unescaped.count('"') % 2:
            problems.append('query has unbalanced double quotes (")')
        if query.count("(") != query.count(")"):
            problems.append("query has unbalanced parentheses")
        if rule.get("language") == "esql":
            if not re.match(r"\s*FROM\s", query, re.IGNORECASE):
                problems.append("ES|QL query must start with FROM <index-pattern>")
            upper = query.upper()
            if "METADATA" not in upper and "STATS" not in upper:
                problems.append(
                    "non-aggregating ES|QL rule must use "
                    "METADATA _id, _version, _index after FROM"
                )

    threat = rule.get("threat") or []
    tacticNames = []
    for entry in threat:
        tactic = (entry or {}).get("tactic") or {}
        if tactic.get("name"):
            tacticNames.append(tactic["name"])
        for technique in (entry or {}).get("technique") or []:
            techId = technique.get("id", "")
            for sub in technique.get("subtechnique") or []:
                if not str(sub.get("id", "")).startswith(techId + "."):
                    problems.append(
                        f"sub-technique {sub.get('id')} does not belong to {techId}"
                    )

    tags = rule.get("tags") or []
    for name in tacticNames:
        if f"Tactic:{name}" not in tags:
            problems.append(f"tags must include 'Tactic:{name}' to match threat block")

    match = PATH_PATTERN.match(relPath)
    if match and tacticNames and match.group(1) not in map(_slugify, tacticNames):
        problems.append(
            f"folder '{match.group(1)}' does not match tactic(s) "
            f"{', '.join(tacticNames)}"
        )

    meta = rule.get("meta") or {}
    created, modified = meta.get("created"), meta.get("modified")
    if created and modified and str(modified) < str(created):
        problems.append("meta.modified is earlier than meta.created")

    return problems


def _main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules-dir", default="rules")
    parser.add_argument("--schema", default="schema/rule.schema.json")
    parser.add_argument("--mitre", default="data/mitre_attack.json",
                        help="bundled ATT&CK dataset (skipped if the file is missing)")
    parser.add_argument("--format", choices=["plain", "github"], default="plain")
    args = parser.parse_args()
    _FORMAT["mode"] = args.format

    schema = json.loads(Path(args.schema).read_text(encoding="utf-8"))
    validator = Draft7Validator(schema)
    mitre = _loadMitre(args.mitre)
    if mitre is None:
        print(f"NOTE: {args.mitre} not found - MITRE ID/name checks skipped")
    files = sorted(Path(args.rules_dir).rglob("*.yml"))
    failures = 0
    ruleIds = defaultdict(list)

    for path in files:
        relPath = path.as_posix()
        try:
            rule = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)
        except yaml.YAMLError as exc:
            _annotate(relPath, f"YAML syntax error: {exc}")
            failures += 1
            continue
        if not isinstance(rule, dict):
            _annotate(relPath, "file must contain a YAML mapping")
            failures += 1
            continue

        problems = [_formatSchemaError(e)
                    for e in sorted(validator.iter_errors(rule),
                                    key=lambda e: list(map(str, e.absolute_path)))]
        problems += _semanticChecks(relPath, rule, mitre)
        if isinstance(rule.get("rule_id"), str):
            ruleIds[rule["rule_id"]].append(relPath)

        for message in problems:
            _annotate(relPath, message)
        if problems:
            failures += 1
        else:
            print(f"OK   {relPath}")

    for ruleId, owners in ruleIds.items():
        if len(owners) > 1:
            failures += 1
            for owner in owners:
                _annotate(owner, f"duplicate rule_id {ruleId} also in "
                                 f"{', '.join(o for o in owners if o != owner)}")

    print(f"\nChecked {len(files)} rule file(s): {failures} failing")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    _main()
