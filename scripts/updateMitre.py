#!/usr/bin/env python3
"""
updateMitre.py - build data/mitre_attack.json from the official MITRE ATT&CK
Enterprise STIX bundle. Run occasionally (a few times a year) when ATT&CK
releases a new version, then commit the result via a PR.

  python3 scripts/updateMitre.py                      # download from GitHub
  python3 scripts/updateMitre.py --file enterprise-attack.json   # offline copy

Env: SSL_CERT_FILE / RULE_INSECURE=1 are honoured for the download.
Standard library only.
"""

import argparse
import json
import os
import ssl
import sys
import urllib.request
from pathlib import Path

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
            "master/enterprise-attack/enterprise-attack.json")
OUTPUT = Path(__file__).resolve().parent.parent / "data" / "mitre_attack.json"


def _download(url):
    context = None
    if os.environ.get("RULE_INSECURE") == "1":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    print(f"Downloading {url} ...")
    with urllib.request.urlopen(url, timeout=120, context=context) as response:
        return json.loads(response.read())


def _externalId(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _isActive(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def _build(bundle):
    objects = bundle["objects"]
    version = next((o.get("x_mitre_version") for o in objects
                    if o.get("type") == "x-mitre-collection"), "unknown")

    tacticsById = {o["id"]: o for o in objects
                   if o.get("type") == "x-mitre-tactic" and _isActive(o)}
    matrix = next(o for o in objects if o.get("type") == "x-mitre-matrix")
    ordered = [tacticsById[ref] for ref in matrix["tactic_refs"] if ref in tacticsById]
    tactics = [{"id": _externalId(t), "name": t["name"], "short": t["x_mitre_shortname"]}
               for t in ordered]
    shortToId = {t["short"]: t["id"] for t in tactics}

    techniques, subs = {}, {}
    for obj in objects:
        if obj.get("type") != "attack-pattern" or not _isActive(obj):
            continue
        techId = _externalId(obj)
        if not techId:
            continue
        if obj.get("x_mitre_is_subtechnique"):
            subs.setdefault(techId.split(".")[0], []).append(
                {"id": techId, "name": obj["name"]})
        else:
            phases = [shortToId[p["phase_name"]] for p in obj.get("kill_chain_phases", [])
                      if p.get("kill_chain_name") == "mitre-attack"
                      and p["phase_name"] in shortToId]
            techniques[techId] = {"id": techId, "name": obj["name"], "tactics": phases}

    order = [t["id"] for t in tactics]
    result = []
    for techId in sorted(techniques):
        tech = techniques[techId]
        tech["tactics"] = sorted(tech["tactics"], key=order.index)
        tech["subs"] = sorted(subs.get(techId, []), key=lambda s: s["id"])
        result.append(tech)
    return {"version": version, "tactics": tactics, "techniques": result}


def _write(data, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ['{', f'"version": {json.dumps(data["version"])},',
             '"tactics": [']
    lines.append(",\n".join(json.dumps(t, ensure_ascii=False) for t in data["tactics"]))
    lines.append('],\n"techniques": [')
    lines.append(",\n".join(json.dumps(t, ensure_ascii=False) for t in data["techniques"]))
    lines.append(']\n}\n')
    path.write_text("\n".join(lines), encoding="utf-8")
    json.loads(path.read_text(encoding="utf-8"))  # sanity: must parse


def _main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", help="local enterprise-attack.json instead of downloading")
    parser.add_argument("--output", default=str(OUTPUT))
    args = parser.parse_args()
    bundle = (json.loads(Path(args.file).read_text(encoding="utf-8"))
              if args.file else _download(STIX_URL))
    data = _build(bundle)
    _write(data, Path(args.output))
    subCount = sum(len(t["subs"]) for t in data["techniques"])
    print(f"ATT&CK v{data['version']}: {len(data['tactics'])} tactics, "
          f"{len(data['techniques'])} techniques, {subCount} sub-techniques")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    try:
        _main()
    except (urllib.error.URLError, OSError) as exc:
        sys.exit(f"ERROR: {exc}")
