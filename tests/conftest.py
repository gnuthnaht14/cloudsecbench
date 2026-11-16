"""Shared helpers. The scripts under test are standalone files, not a package,
so they are loaded by path."""
import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def load_script():
    """Return a function that imports a repo script by relative path as a fresh module."""

    def _load(relpath, name):
        spec = importlib.util.spec_from_file_location(name, REPO_ROOT / relpath)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    return _load
