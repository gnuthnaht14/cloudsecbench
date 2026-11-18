"""Tests for benchmark/tools/validate_mapping.py (ground-truth validation, REQ-GT-01, REQ-GT-02).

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
  needs_network = false || var.all_findings
}

module "s3" {
  source = "../modules/aws/s3"

  s3_public  = false || var.all_s3_findings || var.all_findings
  no_logging = false || var.all_s3_findings || var.all_findings
}
"""

VALID_ENTRIES = [
    {
        "id": "s3.s3_public",
        "module": S3_MODULE,
        "variable": "s3_public",
        "scope": "resource",
        "category": "public_access",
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
        "prowler": ["s3_bucket_server_access_logging_enabled"],
        "prowler_mapping": "added",
        "ccm_v4": [],
        "csa_top_threats_2024": [],
        "deploy_status": "untested",
        "reproducible": "unknown",
    },
]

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


def write_mapping(repo, entries):
    path = repo / "mapping.yaml"
    path.write_text(yaml.safe_dump({"schema_version": 1, "findings": entries}))
    return path


def run(vm, monkeypatch, capsys, repo, entries, *extra_args):
    """Run main() against the fake repo; return (exit code, ERROR lines, full stdout)."""
    mapping = write_mapping(repo, entries)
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


@pytest.mark.parametrize("mutate, expected", [
    (_dup, "duplicate id: s3.s3_public"),
    (_drop_second, "wired flag without mapping entry: s3.no_logging"),
    (_unwired, "entry is not a wired sadcloud flag: s3.ghost"),
    (_set("variable", "nope"), "variable 'nope' not declared in modules/aws/s3"),
    (_set("module", "modules/aws/missing"), "module not found: modules/aws/missing"),
    (_set("scope", "region"), "scope='region' not in"),
    (_set("deploy_status", "ok"), "deploy_status='ok' not in"),
    (_delete("category"), "category=None not in"),
    (_set("prowler_mapping", "no_check"), "prowler_mapping=no_check but prowler list is not empty"),
    (_set("prowler", ["made_up_check"]), "unknown Prowler check 'made_up_check'"),
])
def test_invalid_mapping_is_reported(vm, monkeypatch, capsys, fake_repo, mutate, expected):
    entries = copy.deepcopy(VALID_ENTRIES)
    mutate(entries)
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, entries)
    assert rc == 1
    assert any(expected in e for e in errors), errors


def test_empty_findings_reports_every_wired_flag(vm, monkeypatch, capsys, fake_repo):
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, [])
    assert rc == 1
    assert sorted(errors) == [
        "wired flag without mapping entry: s3.no_logging",
        "wired flag without mapping entry: s3.s3_public",
    ]


@pytest.mark.xfail(
    strict=True, raises=(KeyError, TypeError),
    reason="Known issue: malformed entries crash the validator (it still fails closed) "
           "instead of being reported as ERROR lines. See docs/review/open-questions.md (I-1).",
)
@pytest.mark.parametrize("mutate", [
    _delete("prowler"),
    _delete("variable"),
    # Unquoted `reproducible: yes` in YAML loads as the bool True.
    _set("reproducible", True),
], ids=["missing-prowler", "missing-variable", "unquoted-yes"])
def test_malformed_entry_is_reported_not_crashed(vm, monkeypatch, capsys, fake_repo, mutate):
    """If this starts passing, remove the xfail marker. A failure with any other
    exception, or rc == 0, means the validator now fails open: a real bug."""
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
    (compliance / "cis_6.0_aws.json").write_text(json.dumps({"Requirements": [
        {"Id": "2.1.4", "Checks": ["s3_bucket_public_access"]},
        {"Id": "2.1.1", "Checks": ["s3_bucket_public_access", "unrelated_check"]},
        {"Id": "3.1", "Checks": []},
    ]}))
    out_csv = fake_repo / "out.csv"
    rc, errors, _ = run(vm, monkeypatch, capsys, fake_repo, VALID_ENTRIES,
                        "--cis", "6.0", "--csv", str(out_csv))
    assert rc == 0 and errors == []
    rows = {r["id"]: r for r in csv.DictReader(out_csv.open())}
    assert rows["s3.s3_public"]["cis_6.0"] == "2.1.1;2.1.4"
    assert rows["s3.no_logging"]["cis_6.0"] == ""
    assert rows["s3.s3_public"]["prowler"] == "s3_bucket_public_access"


def test_real_mapping_matches_repo(vm, monkeypatch, capsys):
    """The committed mapping must validate against the committed sadcloud wiring.
    Fails if sadcloud/main.tf changes its flag syntax without
    updating wired_flags(). Prowler check IDs are checked only if Prowler is installed."""
    monkeypatch.setattr(sys, "argv", ["validate_mapping.py"])
    rc = vm.main()
    out = capsys.readouterr().out
    assert rc == 0, out
    assert out.startswith("84 entries"), out
