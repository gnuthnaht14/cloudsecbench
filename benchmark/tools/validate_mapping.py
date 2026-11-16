#!/usr/bin/env python3
"""Validate benchmark/mappings/sadcloud_groundtruth.yaml against the repo and Prowler.

Checks:
  - every entry points at a module variable that exists and is wired in sadcloud/main.tf
  - every wired sadcloud flag has exactly one entry
  - enum fields hold allowed values
  - every Prowler check ID exists in the installed Prowler

Optional:
  --cis 6.0       attach CIS AWS Foundations IDs derived from Prowler's compliance file
  --csv out.csv   export a flat table (one row per entry)

Usage:
  python3 benchmark/tools/validate_mapping.py [--cis 6.0] [--csv out.csv] [--prowler-dir PATH]
"""
import argparse
import csv
import glob
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAPPING = os.path.join(ROOT, "benchmark", "mappings", "sadcloud_groundtruth.yaml")

ENUMS = {
    "scope": {"resource", "account"},
    "category": {
        "public_access", "network_exposure", "encryption_at_rest", "encryption_in_transit",
        "logging_monitoring", "versioning_backup", "iam_overprivilege", "identity_auth",
        "key_management", "patching_versioning", "resilience", "secrets_exposure",
        "inventory_hygiene", "vulnerability_scanning",
    },
    "prowler_mapping": {"sheet", "corrected", "added", "no_check", "not_implemented"},
    "deploy_status": {"reported_ok", "failed", "untested", "verified", "verify_failed"},
    "reproducible": {"yes", "no", "unknown"},
}


def find_prowler(path):
    if path:
        return path
    try:
        import prowler  # noqa: PLC0415
        return os.path.dirname(prowler.__file__)
    except ImportError:
        hits = glob.glob(os.path.expanduser(
            "~/.local/pipx/venvs/prowler/lib/python3*/site-packages/prowler"))
        return hits[0] if hits else None


def prowler_check_ids(prowler_dir):
    pattern = os.path.join(prowler_dir, "providers", "aws", "services", "*", "*", "*.metadata.json")
    return {os.path.basename(p)[: -len(".metadata.json")] for p in glob.glob(pattern)}


def cis_index(prowler_dir, version):
    path = os.path.join(prowler_dir, "compliance", "aws", f"cis_{version}_aws.json")
    with open(path, encoding="utf-8") as f:
        reqs = json.load(f)["Requirements"]
    idx = {}
    for r in reqs:
        for c in r.get("Checks", []):
            idx.setdefault(c, []).append(r["Id"])
    return idx


def wired_flags():
    flags, module = set(), None
    with open(os.path.join(ROOT, "sadcloud", "main.tf"), encoding="utf-8") as f:
        for line in f:
            m = re.match(r'\s*module\s+"([^"]+)"', line)
            if m:
                module = m.group(1)
            m = re.match(r"\s*(\w+)\s*=\s*false\s*\|\|\s*var\.", line)
            if m and module != "network":
                flags.add(f"{module}.{m.group(1)}")
    return flags


def module_vars(module_dir):
    path = os.path.join(ROOT, module_dir, "variables.tf")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return set(re.findall(r'variable\s+"([^"]+)"', f.read()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mapping", default=MAPPING)
    ap.add_argument("--prowler-dir")
    ap.add_argument("--cis", help="CIS AWS Foundations version as named in Prowler, e.g. 6.0")
    ap.add_argument("--csv", help="write a flat CSV export")
    args = ap.parse_args()

    with open(args.mapping, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    entries = doc["findings"]
    errors, warnings = [], []

    ids = [e["id"] for e in entries]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        errors.append(f"duplicate id: {dup}")

    wired = wired_flags()
    for missing in sorted(wired - set(ids)):
        errors.append(f"wired flag without mapping entry: {missing}")
    for extra in sorted(set(ids) - wired):
        errors.append(f"entry is not a wired sadcloud flag: {extra}")

    for e in entries:
        variables = module_vars(e["module"])
        if variables is None:
            errors.append(f"{e['id']}: module not found: {e['module']}")
        elif e["variable"] not in variables:
            errors.append(f"{e['id']}: variable '{e['variable']}' not declared in {e['module']}")
        for field, allowed in ENUMS.items():
            if str(e.get(field)) not in allowed:
                errors.append(f"{e['id']}: {field}={e.get(field)!r} not in {sorted(allowed)}")
        if e["prowler_mapping"] in ("no_check",) and e["prowler"]:
            errors.append(f"{e['id']}: prowler_mapping=no_check but prowler list is not empty")

    prowler_dir = find_prowler(args.prowler_dir)
    cis = {}
    if not prowler_dir:
        warnings.append("Prowler not found: skipped check-ID validation (use --prowler-dir)")
    else:
        known = prowler_check_ids(prowler_dir)
        for e in entries:
            for c in e["prowler"]:
                if c not in known:
                    errors.append(f"{e['id']}: unknown Prowler check '{c}'")
        if args.cis:
            cis = cis_index(prowler_dir, args.cis)

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            cols = ["id", "scope", "category", "prowler", "prowler_mapping", "ccm_v4",
                    "csa_top_threats_2024", "deploy_status", "reproducible"]
            w.writerow(cols + ([f"cis_{args.cis}"] if args.cis else []) + ["note"])
            for e in entries:
                row = [";".join(map(str, e[c])) if isinstance(e[c], list) else e[c] for c in cols]
                if args.cis:
                    row.append(";".join(sorted({r for c in e["prowler"] for r in cis.get(c, [])})))
                w.writerow(row + [e.get("note", "")])

    by = lambda k: {v: sum(1 for e in entries if e[k] == v) for v in sorted({e[k] for e in entries})}
    print(f"{len(entries)} entries | prowler_mapping {by('prowler_mapping')} | reproducible {by('reproducible')}")
    for w in warnings:
        print("WARN ", w)
    for err in errors:
        print("ERROR", err)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
