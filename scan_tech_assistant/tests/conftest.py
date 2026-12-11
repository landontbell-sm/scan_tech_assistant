"""Shared test setup: a fake API key, and a plugin index of the fixture plugins."""

# pylint: disable=missing-function-docstring

import os
from pathlib import Path
import pytest
from scan_tech_assistant import plugins

FIXTURES = Path(__file__).parent / "fixtures"

os.environ.setdefault("ANTHROPIC_API_KEY", "test")


@pytest.fixture
def index(monkeypatch) -> dict:
    """A plugin index of the two fixture plugins, which both check CVE-2008-5161."""
    data = {
        "plugins": {
            "70658": str(FIXTURES / "ssh_cbc.nasl"),
            "10001": str(FIXTURES / "local_check.nasl"),
        },
        "cves": {"CVE-2008-5161": ["10001", "70658"]},
    }
    monkeypatch.setattr(plugins, "load_index", lambda: data)
    return data
