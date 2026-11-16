"""Safety tests for scenarios/threat-11-scenario-log-wiper/simulate_apt_behavior.py (REQ-CASE-02).

The script stops and deletes CloudTrail trails. These tests use fake boto3
clients and check that mutating calls happen only with --execute, and only on
the scenario trail unless --all-trails is given. No AWS calls are made.
"""
import sys

import pytest

SCRIPT = "scenarios/threat-11-scenario-log-wiper/simulate_apt_behavior.py"
MUTATING = {"put_object", "stop_logging", "delete_trail"}
OTHER_TRAIL = "protected-trail"


class FakeClient:
    def __init__(self, calls, trails=()):
        self.calls = calls
        self.trails = list(trails)

    def list_objects_v2(self, **kw):
        self.calls.append(("list_objects_v2", kw))
        return {"Contents": [{"Key": "data.csv"}]}

    def put_object(self, **kw):
        self.calls.append(("put_object", kw))

    def describe_trails(self, **kw):
        self.calls.append(("describe_trails", kw))
        return {"trailList": self.trails}

    def stop_logging(self, **kw):
        self.calls.append(("stop_logging", kw))

    def delete_trail(self, **kw):
        self.calls.append(("delete_trail", kw))


@pytest.fixture
def run_script(load_script, monkeypatch, capsys):
    def _run(*args):
        mod = load_script(SCRIPT, "simulate_apt_behavior")
        trails = [
            {"Name": mod.SCENARIO_TRAIL, "TrailARN": f"arn:aws:cloudtrail:us-east-1:111111111111:trail/{mod.SCENARIO_TRAIL}"},
            {"Name": OTHER_TRAIL, "TrailARN": f"arn:aws:cloudtrail:us-east-1:111111111111:trail/{OTHER_TRAIL}"},
        ]
        calls = []

        class FakeSession:
            def __init__(self, region_name=None):
                pass

            def client(self, name):
                return FakeClient(calls, trails if name == "cloudtrail" else ())

        monkeypatch.setattr(mod.boto3, "Session", FakeSession)
        monkeypatch.setattr(sys, "argv", ["simulate_apt_behavior.py", "--bucket", "lab-bucket", *args])
        assert mod.main() == 0
        capsys.readouterr()
        return mod, calls

    return _run


def mutating(calls):
    return [(name, kw) for name, kw in calls if name in MUTATING]


@pytest.mark.parametrize("args", [(), ("--all-trails",)])
def test_dry_run_makes_no_changes(run_script, args):
    _, calls = run_script(*args)
    assert mutating(calls) == []
    # Dry-run still reads, so the run is realistic up to the change.
    assert {"list_objects_v2", "describe_trails"} <= {name for name, _ in calls}


def test_execute_touches_only_the_scenario_trail(run_script):
    mod, calls = run_script("--execute")
    touched = {kw["Name"].rsplit("/", 1)[-1] for name, kw in mutating(calls) if name != "put_object"}
    assert touched == {mod.SCENARIO_TRAIL}
    assert [n for n, _ in mutating(calls)] == ["put_object", "stop_logging", "delete_trail"]


def test_all_trails_is_required_to_touch_other_trails(run_script):
    _, calls = run_script("--execute", "--all-trails")
    touched = {kw["Name"].rsplit("/", 1)[-1] for name, kw in mutating(calls) if name != "put_object"}
    assert OTHER_TRAIL in touched
