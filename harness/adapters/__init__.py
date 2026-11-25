"""Tool adapter registry."""
from __future__ import annotations

from typing import Any

from harness.adapters import checkov, cloudsploit, prowler, scoutsuite, steampipe, trivy

REGISTRY: dict[str, Any] = {
    prowler.NAME: prowler,
    scoutsuite.NAME: scoutsuite,
    steampipe.NAME: steampipe,
    cloudsploit.NAME: cloudsploit,
    checkov.NAME: checkov,
    trivy.NAME: trivy,
}

for _name, _mod in REGISTRY.items():
    assert _name == _mod.NAME, f"Registry key {_name!r} != module NAME {_mod.NAME!r}"
