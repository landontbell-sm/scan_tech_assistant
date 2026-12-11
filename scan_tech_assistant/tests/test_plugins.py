"""Unit tests for NASL parsing and the plugin index."""

# pylint: disable=missing-function-docstring,redefined-outer-name

import json
import shutil
from pathlib import Path
import pytest
from scan_tech_assistant import plugins
from scan_tech_assistant.plugins import (
    CVE_RE,
    index_plugins,
    parse,
    parse_name,
    plugin_of,
    plugins_for_cve,
    read_plugin,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def nasl() -> str:
    return (FIXTURES / "ssh_cbc.nasl").read_text(encoding="utf-8")


def test_parse(nasl):
    details = parse(nasl)
    assert details.name == "SSH Server CBC Mode Ciphers Enabled"
    assert details.risk_factor == "Low"
    assert details.cvss == "3.7"
    assert details.family == "Misc."
    assert details.plugin_type == "remote"
    assert details.cves == ["CVE-2008-5161"]
    assert details.see_also == [
        "https://www.openssh.com/txt/cbc.adv",
        "https://nvd.nist.gov/vuln/detail/CVE-2008-5161",
    ]
    assert details.dependencies == ["ssh_detect.nasl", "ssh_supported_algorithms.nasl"]


def test_parse_empty():
    details = parse("")
    assert details.name is details.family is details.cvss is None
    assert details.cves == details.see_also == []


def test_parse_name_fallbacks():
    assert parse_name('name["english"] = "Old style"; script_name(english:name["english"]);') == "Old style"
    assert parse_name('script_name(francais:"Bonjour");') == "Bonjour"


@pytest.mark.parametrize(
    "text",
    ["70658", " Plugin ID: 70658 ", "nessus plugin #70658", "https://www.tenable.com/plugins/nessus/70658/"],
)
@pytest.mark.usefixtures("index")
def test_plugin_of(text):
    assert plugin_of(text) == "70658"


@pytest.mark.parametrize("text", ["99999", "70658 and more", "hello"])
@pytest.mark.usefixtures("index")
def test_plugin_of_no_plugin(text):
    assert plugin_of(text) is None


def test_cve_re():
    assert CVE_RE.match(" cve-2021-44228 ").group(1) == "cve-2021-44228"
    assert not CVE_RE.match("CVE-2021-44228 is bad")


@pytest.mark.usefixtures("index")
def test_read_plugin(nasl):
    assert read_plugin("70658") == (str(FIXTURES / "ssh_cbc.nasl"), nasl)


@pytest.mark.usefixtures("index")
def test_plugins_for_cve_puts_local_checks_last():
    assert plugins_for_cve("cve-2008-5161") == [
        ("70658", "SSH Server CBC Mode Ciphers Enabled", "remote"),
        ("10001", "OpenSSH Local Check", "local"),
    ]
    assert not plugins_for_cve("CVE-1999-0001")


def test_index_plugins(tmp_path):
    shutil.copy(FIXTURES / "ssh_cbc.nasl", tmp_path)
    (tmp_path / "family").mkdir()
    shutil.copy(FIXTURES / "local_check.nasl", tmp_path / "family")
    shutil.copy(FIXTURES / "local_check.nasl", tmp_path / "family" / "local_check_copy.nasl")
    (tmp_path / "helper.nasl").write_text("include('compat.inc');", encoding="utf-8")
    index = index_plugins(str(tmp_path))
    assert index["plugins"].keys() == {"70658", "10001"}
    assert index["plugins"]["70658"] == str(tmp_path / "ssh_cbc.nasl")
    assert sorted(index["cves"]["CVE-2008-5161"]) == ["10001", "70658"]  # the copy isn't listed again


def test_load_index(tmp_path, monkeypatch):
    path = tmp_path / "plugin_index.json"
    path.write_text(json.dumps({"plugins": {"1": "a.nasl"}, "cves": {}}), encoding="utf-8")
    monkeypatch.setattr(plugins, "INDEX_PATH", path)
    plugins.load_index.cache_clear()
    assert plugins.load_index() == {"plugins": {"1": "a.nasl"}, "cves": {}}
    plugins.load_index.cache_clear()
