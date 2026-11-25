"""Tool adapter registry."""
from __future__ import annotations

from typing import Any

from harness.adapters import prowler, scoutsuite

REGISTRY: dict[str, Any] = {
    prowler.NAME: prowler,
    scoutsuite.NAME: scoutsuite,
}

for _name, _mod in REGISTRY.items():
    assert _name == _mod.NAME, f"Registry key {_name!r} != module NAME {_mod.NAME!r}"
