#!/usr/bin/env python3
"""Validate benchmark/mappings/sadcloud_groundtruth.yaml against the repo and Prowler.

Checks:
  - schema_version is 2 and entries are valid mappings
  - every entry points at a module variable that exists and is wired in sadcloud/main.tf
  - every wired sadcloud flag has exactly one entry with id == <module>.<variable>
  - enum fields hold allowed values (without coercing YAML booleans to strings)
  - prowler_mapping, basis, and conditional corpus fields follow the ground-truth schema
  - every Prowler check ID exists in the installed Prowler (and basis matches CIS 7.0 / FSBP)

Optional:
  --cis 7.0       attach CIS AWS Foundations IDs derived from Prowler's compliance file
  --csv out.csv   export a flat table (one row per entry)

Usage:
  python3 benchmark/tools/validate_mapping.py [--cis 7.0] [--csv out.csv] [--prowler-dir PATH]
"""
import argparse
import csv
import glob
import importlib.util
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
MAPPING = os.path.join(ROOT, "benchmark", "mappings", "sadcloud_groundtruth.yaml")
SCHEMA_VERSION = 2
PINNED_CIS_VERSION = "7.0"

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
    "basis": {"cis", "fsbp", "vendor", "opinion"},
}

CORPUS_VALUES = {"mvp", "target", "excluded"}
VARIANT_VALUES = {"A1", "A2"}
RESOURCE_TYPE_RE = re.compile(r"^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$")
VERIFY_REF_RE = re.compile(r"^([a-z0-9_]+)\.([a-z0-9_]+)$")
TWIN_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+(\[[^\]]+\])?$")


def find_prowler(path=None):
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


def compliance_checks(prowler_dir, filename):
    path = os.path.join(prowler_dir, "compliance", "aws", filename)
    with open(path, encoding="utf-8") as f:
        reqs = json.load(f)["Requirements"]
    idx = {}
    for r in reqs:
        for c in r.get("Checks", []):
            idx.setdefault(c, []).append(r["Id"])
    return idx


def cis_index(prowler_dir, version):
    return compliance_checks(prowler_dir, f"cis_{version}_aws.json")


WIRED_FLAG_RE = re.compile(
    r'\s*(\w+)\s*=\s*contains\(\s*local\.enabled\s*,\s*"([^"]+)"\s*\)'
    r'\s*\|\|\s*var\.all_\w+_findings\s*\|\|\s*var\.all_findings\b'
)


def _scan_wired_flags(root=None):
    base = root or ROOT
    flags, mismatches, module = set(), [], None
    with open(os.path.join(base, "sadcloud", "main.tf"), encoding="utf-8") as f:
        for line in f:
            m = re.match(r'\s*module\s+"([^"]+)"', line)
            if m:
                module = m.group(1)
            m = WIRED_FLAG_RE.match(line)
            if m and module != "network":
                var_name, arg_id = m.groups()
                expected = f"{module}.{var_name}"
                flags.add(expected)
                if arg_id != expected:
                    mismatches.append((expected, arg_id))
    return flags, mismatches


def wired_flags(root=None):
    flags, _ = _scan_wired_flags(root)
    return flags


def module_vars(module_dir, root=None):
    base = root or ROOT
    path = os.path.join(base, module_dir, "variables.tf")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return set(re.findall(r'variable\s+"([^"]+)"', f.read()))


def load(path=None):
    with open(path or MAPPING, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _resolve_verify(verify_ref, root):
    verify_dir = os.path.join(root, "benchmark", "verify")
    if not os.path.isdir(verify_dir):
        return True
    m = VERIFY_REF_RE.match(verify_ref)
    if not m:
        return False
    mod_name, fn_name = m.groups()
    mod_path = os.path.join(verify_dir, f"{mod_name}.py")
    if not os.path.isfile(mod_path):
        return False
    spec = importlib.util.spec_from_file_location(f"_verify_check_{mod_name}", mod_path)
    if spec is None or spec.loader is None:
        return False
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception:
        return False
    return callable(getattr(mod, fn_name, None))


def validate(doc, *, root=None, prowler_dir=None, warnings=None):
    base = root or ROOT
    errors = []

    if not isinstance(doc, dict):
        return ["mapping root must be a YAML mapping"]

    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv != SCHEMA_VERSION:
        errors.append(f"schema_version={sv!r}, expected {SCHEMA_VERSION}")

    findings = doc.get("findings")
    if not isinstance(findings, list):
        errors.append("findings must be a list")
        return errors

    main_tf = os.path.join(base, "sadcloud", "main.tf")
    if not os.path.isfile(main_tf):
        errors.append(f"sadcloud/main.tf not found under {base}")
        wired = set()
    else:
        wired, wiring_mismatches = _scan_wired_flags(base)
        for expected, actual in wiring_mismatches:
            errors.append(
                f"sadcloud/main.tf wiring mismatch for {expected}: contains(local.enabled, {actual!r})"
            )

    dict_entries = []
    ids = []
    for idx, e in enumerate(findings):
        if not isinstance(e, dict):
            errors.append(f"findings[{idx}]: entry must be a mapping")
            continue
        eid = e.get("id")
        if isinstance(eid, str) and eid.strip():
            ids.append(eid)
            label = eid
        else:
            errors.append(f"findings[{idx}]: missing or invalid id {eid!r}")
            label = f"findings[{idx}]"
        dict_entries.append((label, e))

    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        errors.append(f"duplicate id: {dup}")

    if os.path.isfile(main_tf):
        for missing in sorted(wired - set(ids)):
            errors.append(f"wired flag without mapping entry: {missing}")
        for extra in sorted(set(ids) - wired):
            errors.append(f"entry is not a wired sadcloud flag: {extra}")

    for label, e in dict_entries:
        module = e.get("module")
        variable = e.get("variable")
        if not isinstance(module, str) or not module.strip():
            errors.append(f"{label}: missing or invalid module {module!r}")
        else:
            variables = module_vars(module, root=base)
            if variables is None:
                errors.append(f"{label}: module not found: {module}")
            elif not isinstance(variable, str) or not variable.strip():
                errors.append(f"{label}: missing or invalid variable {variable!r}")
            elif variable not in variables:
                errors.append(f"{label}: variable '{variable}' not declared in {module}")

        if not isinstance(variable, str) or not variable.strip():
            if not isinstance(module, str) or not module.strip():
                errors.append(f"{label}: missing or invalid variable {variable!r}")
        elif isinstance(module, str) and module.strip():
            eid = e.get("id")
            if isinstance(eid, str) and eid.strip():
                expected_id = f"{os.path.basename(module.rstrip('/'))}.{variable}"
                if eid != expected_id:
                    errors.append(f"{label}: id {eid!r} does not match module.variable {expected_id!r}")

        for field, allowed in ENUMS.items():
            val = e.get(field)
            if not isinstance(val, str) or val not in allowed:
                errors.append(f"{label}: {field}={val!r} not in {sorted(allowed)}")

        prowler = e.get("prowler")
        prowler_valid = isinstance(prowler, list) and all(
            isinstance(c, str) and bool(c.strip()) for c in prowler
        )
        if not prowler_valid:
            errors.append(f"{label}: prowler must be a list of non-empty strings, got {prowler!r}")

        pm = e.get("prowler_mapping")
        if isinstance(pm, str) and prowler_valid:
            if pm in ("sheet", "added") and not prowler:
                errors.append(f"{label}: prowler_mapping={pm} requires non-empty prowler list")
            elif pm == "no_check" and prowler:
                errors.append(f"{label}: prowler_mapping=no_check but prowler list is not empty")
            elif pm == "not_implemented" and "corpus" in e and e.get("corpus") != "excluded":
                errors.append(
                    f"{label}: prowler_mapping=not_implemented requires corpus='excluded', got {e.get('corpus')!r}"
                )

        basis = e.get("basis")
        if basis in ("vendor", "opinion"):
            note = e.get("note")
            if not isinstance(note, str) or not note.strip():
                errors.append(f"{label}: basis={basis} requires a non-empty note")
        elif basis in ("cis", "fsbp") and prowler_valid and not prowler:
            errors.append(f"{label}: basis={basis} requires non-empty prowler list")

        corpus = e.get("corpus")
        if "corpus" in e:
            if not isinstance(corpus, str) or corpus not in CORPUS_VALUES:
                errors.append(f"{label}: corpus={corpus!r} not in {sorted(CORPUS_VALUES)}")

        if corpus == "excluded":
            reason = e.get("corpus_reason")
            if not isinstance(reason, str) or not reason.strip():
                errors.append(f"{label}: corpus='excluded' requires a non-empty corpus_reason")

        if "env_a_variant" in e:
            var_a = e.get("env_a_variant")
            if not isinstance(var_a, str) or var_a not in VARIANT_VALUES:
                errors.append(f"{label}: env_a_variant={var_a!r} not in {sorted(VARIANT_VALUES)}")

        if corpus in ("mvp", "target"):
            var_a = e.get("env_a_variant")
            if not isinstance(var_a, str) or var_a not in VARIANT_VALUES:
                errors.append(
                    f"{label}: corpus={corpus!r} requires env_a_variant in {sorted(VARIANT_VALUES)}"
                )

            res = e.get("resource")
            if not isinstance(res, dict):
                errors.append(f"{label}: corpus={corpus!r} requires a resource mapping")
            else:
                rtype = res.get("type")
                if not isinstance(rtype, str) or not RESOURCE_TYPE_RE.match(rtype):
                    errors.append(
                        f"{label}: resource.type={rtype!r} must match AWS::<Service>::<Type>"
                    )
                if "tf_address" not in res:
                    errors.append(f"{label}: resource.tf_address is required (string or null)")
                else:
                    tf_addr = res["tf_address"]
                    if tf_addr is not None and (not isinstance(tf_addr, str) or not tf_addr.strip()):
                        errors.append(
                            f"{label}: resource.tf_address={tf_addr!r} must be a non-empty string or null"
                        )

            verify = e.get("verify")
            if not isinstance(verify, str) or not VERIFY_REF_RE.match(verify):
                errors.append(f"{label}: verify={verify!r} must match <module>.<function>")
            elif not _resolve_verify(verify, base):
                errors.append(f"{label}: verify function '{verify}' not found or not callable")

            twin = e.get("twin")
            if not isinstance(twin, str) or not TWIN_RE.match(twin):
                errors.append(f"{label}: twin={twin!r} must match <resource_type>.<name>")

    if not prowler_dir:
        if warnings is not None:
            warnings.append("Prowler not found: skipped check-ID validation (use --prowler-dir)")
    else:
        known = prowler_check_ids(prowler_dir)
        cis_path = os.path.join(prowler_dir, "compliance", "aws", f"cis_{PINNED_CIS_VERSION}_aws.json")
        fsbp_path = os.path.join(
            prowler_dir, "compliance", "aws", "aws_foundational_security_best_practices_aws.json"
        )
        check_basis = os.path.isfile(cis_path) and os.path.isfile(fsbp_path)
        cis_checks = set(cis_index(prowler_dir, PINNED_CIS_VERSION)) if check_basis else set()
        fsbp_checks = (
            set(compliance_checks(prowler_dir, "aws_foundational_security_best_practices_aws.json"))
            if check_basis
            else set()
        )

        for label, e in dict_entries:
            prowler = e.get("prowler")
            if not (isinstance(prowler, list) and all(isinstance(c, str) and c.strip() for c in prowler)):
                continue
            for c in prowler:
                if c not in known:
                    errors.append(f"{label}: unknown Prowler check '{c}'")
            if check_basis:
                basis = e.get("basis")
                if not isinstance(basis, str) or basis not in ENUMS["basis"]:
                    continue
                if any(c in cis_checks for c in prowler):
                    expected = "cis"
                    if basis != expected:
                        errors.append(
                            f"{label}: basis={basis!r} does not match CIS {PINNED_CIS_VERSION} derivation (expected {expected!r})"
                        )
                elif any(c in fsbp_checks for c in prowler):
                    expected = "fsbp"
                    if basis != expected:
                        errors.append(
                            f"{label}: basis={basis!r} does not match FSBP derivation (expected {expected!r})"
                        )
                elif basis in ("cis", "fsbp"):
                    errors.append(
                        f"{label}: basis={basis!r} is not in CIS {PINNED_CIS_VERSION} or FSBP (expected 'vendor' or 'opinion')"
                    )

    return errors


def _count_by(entries, key):
    vals = [e.get(key) for e in entries if isinstance(e, dict)]
    return {str(v): sum(1 for x in vals if x == v) for v in sorted(set(vals), key=str)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mapping", default=MAPPING)
    ap.add_argument("--prowler-dir")
    ap.add_argument("--cis", help="CIS AWS Foundations version as named in Prowler, e.g. 7.0")
    ap.add_argument("--csv", help="write a flat CSV export")
    args = ap.parse_args()

    try:
        doc = load(args.mapping)
    except (OSError, yaml.YAMLError) as exc:
        print(f"ERROR failed to load mapping: {exc}")
        return 1

    prowler_dir = find_prowler(args.prowler_dir)
    warnings = []
    errors = validate(doc, root=ROOT, prowler_dir=prowler_dir, warnings=warnings)

    cis = {}
    if args.cis and prowler_dir:
        cis = cis_index(prowler_dir, args.cis)

    entries = doc.get("findings", []) if isinstance(doc, dict) and isinstance(doc.get("findings"), list) else []

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            cols = ["id", "scope", "category", "basis", "prowler", "prowler_mapping", "ccm_v4",
                    "csa_top_threats_2024", "deploy_status", "reproducible"]
            w.writerow(cols + ([f"cis_{args.cis}"] if args.cis else []) + ["note"])
            for e in entries:
                if not isinstance(e, dict):
                    continue
                row = [
                    ";".join(map(str, e.get(c, []))) if isinstance(e.get(c), list) else e.get(c, "")
                    for c in cols
                ]
                if args.cis:
                    prowler_list = e.get("prowler") if isinstance(e.get("prowler"), list) else []
                    row.append(";".join(sorted({r for c in prowler_list for r in cis.get(c, [])})))
                w.writerow(row + [e.get("note", "")])

    print(
        f"{len(entries)} entries | prowler_mapping {_count_by(entries, 'prowler_mapping')} "
        f"| reproducible {_count_by(entries, 'reproducible')} | basis {_count_by(entries, 'basis')}"
    )
    for w in warnings:
        print("WARN ", w)
    for err in errors:
        print("ERROR", err)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
