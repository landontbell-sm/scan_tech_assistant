from scan_tech_assistant.nasl_regex import parse


def test_parse_reads_summary_fields(nasl):
    plugin = parse(nasl)
    assert plugin.name == "SSH Server CBC Mode Ciphers Enabled"
    assert plugin.risk_factor == "Low"
    assert plugin.cvss == "3.7"
    assert plugin.family == "Misc."
    assert plugin.plugin_type == "remote"


def test_parse_reads_lists(nasl):
    plugin = parse(nasl)
    assert plugin.cves == ["CVE-2008-5161"]
    assert plugin.see_also == [
        "https://www.openssh.com/txt/cbc.adv",
        "https://nvd.nist.gov/vuln/detail/CVE-2008-5161",
    ]
    assert plugin.dependencies == ["ssh_detect.nasl", "ssh_supported_algorithms.nasl"]


def test_parse_dedupes_cves_across_calls():
    source = 'script_cve_id("CVE-2020-0001", "CVE-2020-0002");\nscript_cve_id("CVE-2020-0001");'
    assert parse(source).cves == ["CVE-2020-0001", "CVE-2020-0002"]


def test_parse_missing_fields_are_empty():
    plugin = parse("script_id(1);")
    assert plugin.name is None and plugin.cvss is None
    assert plugin.cves == [] and plugin.see_also == [] and plugin.dependencies == []
