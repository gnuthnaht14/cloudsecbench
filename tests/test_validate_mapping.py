"""Tests for benchmark/tools/validate_mapping.py (ground-truth validation, REQ-GT-01, REQ-GT-02, REQ-GT-03).

Most tests run the validator against a small fake repo (two wired S3 flags and a
fake Prowler install) so each failure mode is checked in isolation. One test runs
it against the real repo and mapping.
"""
import copy
import csv
import json
import sys

import pytest
import yaml

S3_MODULE = "modules/aws/s3"

MAIN_TF = """\
module "network" {
  source        = "../modules/aws/network"
  needs_network = local.enabled_needs_network || var.all_findings
}

module "s3" {
  source = "../modules/aws/s3"

  s3_public  = contains(local.enabled, "s3.s3_public") || var.all_s3_findings || var.all_findings
  no_logging = contains(local.enabled, "s3.no_logging") || var.all_s3_findings || var.all_findings
}
"""

VALID_ENTRIES = [
    {
        "id": "s3.s3_public",
        "module": S3_MODULE,
        "variable": "s3_public",
        "scope": "resource",
        "category": "public_access",
        "basis": "cis",
        "prowler": ["s3_bucket_public_access"],
        "prowler_mapping": "sheet",
        "ccm_v4": [],
        "csa_top_threats_2024": [],
        "deploy_status": "reported_ok",
        "reproducible": "yes",
    },
    {
        "id": "s3.no_logging",
        "module": S3_MODULE,
        "variable": "no_logging",
        "scope": "resource",
        "category": "logging_monitoring",
        "basis": "fsbp",
        "prowler": ["s3_bucket_server_access_logging_enabled"],
        "prowler_mapping": "added",
        "ccm_v4": [],
        "csa_top_threats_2024": [],
        "deploy_status": "untested",
        "reproducible": "unknown",
    },
]

CORPUS_FIELDS = {
    "corpus": "mvp",
    "env_a_variant": "A1",
    "resource": {
        "type": "AWS::S3::Bucket",
        "tf_address": "module.s3.aws_s3_bucket.public[0]",
    },
    "verify": "s3.bucket_policy_is_public",
    "twin": "aws_s3_bucket.s3_public_twin",
}

PROWLER_CHECKS = ["s3_bucket_public_access", "s3_bucket_server_access_logging_enabled"]


@pytest.fixture
def vm(load_script):
    return load_script("benchmark/tools/validate_mapping.py", "validate_mapping")


@pytest.fixture
def fake_repo(tmp_path):
    (tmp_path / "sadcloud").mkdir()
    (tmp_path / "sadcloud" / "main.tf").write_text(MAIN_TF)
    (tmp_path / S3_MODULE).mkdir(parents=True)
    (tmp_path / S3_MODULE / "variables.tf").write_text(
        'variable "s3_public" {}\nvariable "no_logging" {}\n'
    )
    for check in PROWLER_CHECKS:
        d = tmp_path / "prowler" / "providers" / "aws" / "services" / "s3" / check
        d.mkdir(parents=True)
        (d / f"{check}.metadata.json").write_text("{}")
    return tmp_path


def write_mapping(repo, entries, schema_version=2):
    path = repo / "mapping.yaml"
    path.write_text(yaml.safe_dump({"schema_version": schema_version, "findings": entries}))
    return path


def run(vm, monkeypatch, capsys, repo, entries, *extra_args, schema_version=2):
    """Run main() against the fake repo; return (exit code, ERROR lines, full stdout)."""
    mapping = write_mapping(repo, entries, schema_version=schema_version)
    monkeypatch.setattr(vm, "ROOT", str(repo))
    monkeypatch.setattr(sys, "argv", [
        "validate_mapping.py", "--mapping", str(mapping),
        "--prowler-dir", str(repo / "prowler"), *extra_args,
    ])
    rc = vm.main()
    out = capsys.readouterr().out
    errors = [line[len("ERROR "):] for line in out.splitlines() if line.startswith("ERROR ")]
    return rc, errors, out


def test_valid_mapping_passes(vm, monkeypatch, capsys, fake_repo):
    rc, errors, out = run(vm, monkeypatch, capsys, fake_repo, VALID_ENTRIES)
    assert errors == []
    assert rc == 0
    # The network module is plumbing, not a finding, so it needs no entry.
    assert "network" not in out


def _dup(entries):
    entries.append(copy.deepcopy(entries[0]))


def _drop_second(entries):
    del entries[1]


def _unwired(entries):
    # Variable exists in the module but is not wired in sadcloud/main.tf.
    entries.append(dict(copy.deepcopy(entries[0]), id="s3.ghost", variable="s3_public"))


def _set(field, value, index=0):
    def mutate(entries):
        entries[index][field] = value
    return mutate


def _delete(field, index=0):
    def mutate(entries):
        del entries[index][field]
    return mutate


def _update(fields, index=0):
    def mutate(entries):
        entries[index].update(copy.deepcopy(fields))
    return mutate


@pytest.mark.parametrize("mutate, expected", [
    (_dup, "duplicate id: s3.s3_public"),
    (_drop_second, "wired flag without mapping entry: s3.no_logging"),
    (_unwired, "entry is not a wired sadcloud flag: s3.ghost"),
    (_set("variable", "nope"), "variable 'nope' not declared in modules/aws/s3"),
    (_set("module", "modules/aws/missing"), "module not found: modules/aws/missing"),
    (_set("scope", "region"), "scope='region' not in"),
    (_set("deploy_status", "ok"), "deploy_status='ok' not in"),
    (_delete("category"), "category=None not in"),
    (_delete("basis"), "basis=None not in"),
    (_set("basis", "custom"), "basis='custom' not in"),
    (_set("basis", "vendor"), "basis=vendor requires a non-empty note"),
    (_set("basis", "opinion"), "basis=opinion requires a non-empty note"),
    (_update({"prowler_mapping": "corrected", "prowler": [], "basis": "cis"}), "basis=cis requires non-empty prowler list"),
    (_update({"prowler_mapping": "corrected", "prowler": [], "basis": "fsbp"}), "basis=fsbp requires non-empty prowler list"),
    (_set("prowler", []), "prowler_mapping=sheet requires non-empty prowler list"),
    (_set("prowler", [], index=1), "prowler_mapping=added requires non-empty prowler list"),
    (_set("prowler_mapping", "no_check"), "prowler_mapping=no_check but prowler list is not empty"),
    (_update({"prowler_mapping": "not_implemented", "prowler": [], "corpus": "mvp"}), "prowler_mapping=not_implemented requires corpus='excluded'"),
    (_set("prowler", ["made_up_check"]), "unknown Prowler check 'made_up_check'"),
    (_set("corpus", "unknown"), "corpus='unknown' not in"),
    (_set("corpus", "excluded"), "corpus='excluded' requires a non-empty corpus_reason"),
    (_set("env_a_variant", "A3"), "env_a_variant='A3' not in"),
    (_update(CORPUS_FIELDS) if False else _update({"corpus": "mvp"}), "requires env_a_variant"),
    (_update({**CORPUS_FIELDS, "resource": {"type": "S3Bucket", "tf_address": "x"}}), "must match AWS::<Service>::<Type>"),
    (_update({**CORPUS_FIELDS, "resource": {"type": "AWS::S3::Bucket"}}), "resource.tf_address is required"),
    (_update({**CORPUS_FIELDS, "verify": "badref"}), "verify='badref' must match <module>.<function>"),
    (_update({**CORPUS_FIELDS, "twin": "badtwin"}), "twin='badtwin' must match <resource_type>.<name>"),
])
def test_invalid_mapping_is_reported(vm, monkeypatch, capsys, fake_repo, mutate, expected):
    entries = copy.deepcopy(VALID_ENTRIES)
    mutate(entries)
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, entries)
    assert rc == 1
    assert any(expected in e for e in errors), errors


def test_schema_version_must_be_2(vm, monkeypatch, capsys, fake_repo):
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, copy.deepcopy(VALID_ENTRIES), schema_version=1)
    assert rc == 1
    assert any("schema_version=1" in e for e in errors), errors


def test_corrected_allows_empty_and_non_empty_prowler(vm, fake_repo):
    entries = copy.deepcopy(VALID_ENTRIES)
    entries[0].update({"prowler_mapping": "corrected", "prowler": [], "basis": "vendor", "note": "No check"})
    entries[1].update({"prowler_mapping": "corrected"})
    errors = vm.validate(
        {"schema_version": 2, "findings": entries},
        root=str(fake_repo),
        prowler_dir=str(fake_repo / "prowler"),
    )
    assert errors == []


def test_valid_corpus_entries_pass_including_null_tf_address(vm, fake_repo):
    verify_dir = fake_repo / "benchmark" / "verify"
    verify_dir.mkdir(parents=True)
    (verify_dir / "s3.py").write_text(
        "def bucket_policy_is_public(session, target):\n    return True\n"
    )
    entries = copy.deepcopy(VALID_ENTRIES)
    entries[0].update(copy.deepcopy(CORPUS_FIELDS))
    entries[1].update({
        "corpus": "target",
        "env_a_variant": "A2",
        "resource": {"type": "AWS::S3::Bucket", "tf_address": None},
        "verify": "s3.bucket_policy_is_public",
        "twin": "aws_s3_bucket.no_logging_twin",
    })
    errors = vm.validate(
        {"schema_version": 2, "findings": entries},
        root=str(fake_repo),
        prowler_dir=str(fake_repo / "prowler"),
    )
    assert errors == []


def test_verify_callable_resolution_failure_reported(vm, fake_repo):
    verify_dir = fake_repo / "benchmark" / "verify"
    verify_dir.mkdir(parents=True)
    (verify_dir / "s3.py").write_text("# missing function\n")
    entries = copy.deepcopy(VALID_ENTRIES)
    entries[0].update(copy.deepcopy(CORPUS_FIELDS))
    errors = vm.validate(
        {"schema_version": 2, "findings": entries},
        root=str(fake_repo),
        prowler_dir=str(fake_repo / "prowler"),
    )
    assert any("verify function 's3.bucket_policy_is_public' not found or not callable" in e for e in errors)


def test_basis_derivation_checked_against_cis_7_and_fsbp(vm, fake_repo):
    compliance = fake_repo / "prowler" / "compliance" / "aws"
    compliance.mkdir(parents=True)
    (compliance / "cis_7.0_aws.json").write_text(json.dumps({"Requirements": [
        {"Id": "2.1.1", "Checks": ["s3_bucket_public_access"]},
    ]}))
    (compliance / "aws_foundational_security_best_practices_aws.json").write_text(json.dumps({"Requirements": [
        {"Id": "S3.9", "Checks": ["s3_bucket_server_access_logging_enabled"]},
    ]}))

    valid_doc = {"schema_version": 2, "findings": copy.deepcopy(VALID_ENTRIES)}
    assert vm.validate(valid_doc, root=str(fake_repo), prowler_dir=str(fake_repo / "prowler")) == []

    bad_doc = copy.deepcopy(valid_doc)
    bad_doc["findings"][0]["basis"] = "fsbp"
    bad_doc["findings"][1]["basis"] = "vendor"
    bad_doc["findings"][1]["note"] = "wrongly marked vendor"
    errors = vm.validate(bad_doc, root=str(fake_repo), prowler_dir=str(fake_repo / "prowler"))
    assert any("does not match CIS 7.0 derivation" in e for e in errors), errors
    assert any("does not match FSBP derivation" in e for e in errors), errors


def test_load_and_validate_importable_api(vm, fake_repo):
    mapping = write_mapping(fake_repo, VALID_ENTRIES)
    doc = vm.load(mapping)
    assert doc["schema_version"] == 2
    assert vm.validate(doc, root=str(fake_repo), prowler_dir=str(fake_repo / "prowler")) == []


def test_empty_findings_reports_every_wired_flag(vm, monkeypatch, capsys, fake_repo):
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, [])
    assert rc == 1
    assert sorted(errors) == [
        "wired flag without mapping entry: s3.no_logging",
        "wired flag without mapping entry: s3.s3_public",
    ]


@pytest.mark.parametrize("mutate", [
    _delete("prowler"),
    _delete("variable"),
    # Unquoted `reproducible: yes` in YAML loads as the bool True.
    _set("reproducible", True),
], ids=["missing-prowler", "missing-variable", "unquoted-yes"])
def test_malformed_entry_is_reported_not_crashed(vm, monkeypatch, capsys, fake_repo, mutate):
    entries = copy.deepcopy(VALID_ENTRIES)
    mutate(entries)
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, entries)
    assert rc == 1 and errors


def test_missing_prowler_skips_check_ids_with_warning(vm, monkeypatch, capsys, fake_repo):
    """Without a Prowler install, unknown check IDs pass. The output must say so."""
    entries = copy.deepcopy(VALID_ENTRIES)
    entries[0]["prowler"] = ["made_up_check"]
    monkeypatch.setattr(vm, "find_prowler", lambda _path: None)
    rc, errors, out = run(vm, monkeypatch, capsys, fake_repo, entries)
    assert rc == 0 and errors == []
    assert "WARN  Prowler not found" in out


def test_cis_export(vm, monkeypatch, capsys, fake_repo):
    compliance = fake_repo / "prowler" / "compliance" / "aws"
    compliance.mkdir(parents=True)
    (compliance / "cis_7.0_aws.json").write_text(json.dumps({"Requirements": [
        {"Id": "2.1.4", "Checks": ["s3_bucket_public_access"]},
        {"Id": "2.1.1", "Checks": ["s3_bucket_public_access", "unrelated_check"]},
        {"Id": "3.1", "Checks": []},
    ]}))
    out_csv = fake_repo / "out.csv"
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, VALID_ENTRIES,
                        "--cis", "7.0", "--csv", str(out_csv))
    assert rc == 0 and errors == []
    rows = {r["id"]: r for r in csv.DictReader(out_csv.open())}
    assert rows["s3.s3_public"]["cis_7.0"] == "2.1.1;2.1.4"
    assert rows["s3.no_logging"]["cis_7.0"] == ""
    assert rows["s3.s3_public"]["prowler"] == "s3_bucket_public_access"
    assert rows["s3.s3_public"]["basis"] == "cis"


def test_wired_flag_string_mismatch_is_reported(vm, monkeypatch, capsys, fake_repo):
    (fake_repo / "sadcloud" / "main.tf").write_text(
        'module "s3" {\n'
        '  source = "../modules/aws/s3"\n'
        '  s3_public  = contains(local.enabled, "s3.wrong_name") || var.all_s3_findings || var.all_findings\n'
        '  no_logging = contains(local.enabled, "s3.no_logging") || var.all_s3_findings || var.all_findings\n'
        '}\n'
    )
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, copy.deepcopy(VALID_ENTRIES))
    assert rc == 1
    assert any("wiring mismatch for s3.s3_public" in e for e in errors), errors


def test_real_mapping_matches_repo(vm, monkeypatch, capsys):
    """The committed mapping must validate against the committed sadcloud wiring.
    Fails if sadcloud/main.tf changes its flag syntax without
    updating wired_flags(). Prowler check IDs are checked only if Prowler is installed."""
    monkeypatch.setattr(sys, "argv", ["validate_mapping.py"])
    rc = vm.main()
    out = capsys.readouterr().out
    assert rc == 0, out
    assert out.startswith("84 entries"), out
