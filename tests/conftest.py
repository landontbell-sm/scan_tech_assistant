"""Shared fixtures. The app reads its prompts relative to scan_tech_assistant/ at import."""

import os
from pathlib import Path
import pytest

APP_DIR = Path(__file__).parents[1] / "scan_tech_assistant"
FIXTURE = Path(__file__).parent / "fixtures" / "ssh_cbc.nasl"

os.environ.setdefault("ANTHROPIC_API_KEY", "test")
os.chdir(APP_DIR)


@pytest.fixture
def nasl() -> str:
    return FIXTURE.read_text(encoding="utf-8")


@pytest.fixture
def app(monkeypatch):
    """The app module, with plugin 70658 resolving to the fixture."""
    from scan_tech_assistant import app as module

    plugins = {"70658": str(FIXTURE)}
    monkeypatch.setattr(module, "find_plugin", plugins.get)
    return module
