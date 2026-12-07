"""Regular expressions and parsing helpers for Nessus NASL scripts."""

import re
from dataclasses import dataclass, field

# NASL double-quoted strings are pure: no escape sequences, so they can't contain a '"'
SCRIPT_ID_REGEX = re.compile(r"script_id\(\s*(\d+)\s*\)")
SCRIPT_NAME_REGEX = re.compile(
    r"""script_name\(\s*(\w+)\s*:\s*(?:"([^"]*)"|'((?:[^'\\]|\\.)*)')"""
)
# Older plugins assign the name first: name["english"] = "..."; script_name(english:name["english"]);
NAME_VAR_REGEX = re.compile(r'\bname\[\s*["\']english["\']\s*\]\s*=\s*"([^"]*)"')
ATTRIBUTE_TEMPLATE = r'script_set_attribute\(\s*attribute\s*:\s*"{name}"\s*,\s*value\s*:\s*"([^"]*)"\s*\)\s*;'
PLUGIN_ID_RE = re.compile(r"^\s*(\d+)\s*$")
SCRIPT_FAMILY_REGEX = re.compile(r'script_family\(\s*(?:\w+\s*:\s*)?"([^"]*)"')
SCRIPT_CVE_REGEX = re.compile(r"script_cve_id\(([^)]*)\)")
SCRIPT_DEPENDENCIES_REGEX = re.compile(r"script_dependencies\(([^)]*)\)")
CVE_REGEX = re.compile(r"CVE-\d{4}-\d{4,}")
QUOTED_REGEX = re.compile(r'"([^"]+)"')


@dataclass
class PluginDetails:
    """The plugin metadata shown in the UI summary."""

    name: str | None = None
    risk_factor: str | None = None
    synopsis: str | None = None
    description: str | None = None
    solution: str | None = None
    family: str | None = None
    plugin_type: str | None = None
    cvss: str | None = None
    cves: list[str] = field(default_factory=list)
    see_also: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)


def parse_name(content: str) -> str | None:
    """Parses the script_name from the given NASL content, preferring the English one."""
    names = [
        (lang, double or single)
        for lang, double, single in SCRIPT_NAME_REGEX.findall(content)
    ]
    for lang, text in names:
        if lang.lower() == "english":
            return text
    if match := NAME_VAR_REGEX.search(content):
        return match.group(1)
    return names[0][1] if names else None


def parse_attributes(content: str, name: str) -> list[str]:
    """Parses every value of the named script_set_attribute from the given NASL content."""
    pattern = re.compile(ATTRIBUTE_TEMPLATE.format(name=re.escape(name)))
    return pattern.findall(content)


def parse_attribute(content: str, name: str) -> str | None:
    """Parses the first value of the named script_set_attribute, or None."""
    values = parse_attributes(content, name)
    return values[0] if values else None


def parse_family(content: str) -> str | None:
    """Parses the script_family, such as "Misc." or "Web Servers"."""
    match = SCRIPT_FAMILY_REGEX.search(content)
    return match.group(1) if match else None


def parse_calls(regex: re.Pattern, item: re.Pattern, content: str) -> list[str]:
    """Returns every `item` match inside the arguments of every call `regex` finds."""
    return [x for args in regex.findall(content) for x in item.findall(args)]


def parse(content: str) -> PluginDetails:
    """Parses the given NASL content and returns a PluginDetails object."""
    return PluginDetails(
        name=parse_name(content),
        risk_factor=parse_attribute(content, "risk_factor"),
        synopsis=parse_attribute(content, "synopsis"),
        description=parse_attribute(content, "description"),
        solution=parse_attribute(content, "solution"),
        family=parse_family(content),
        plugin_type=parse_attribute(content, "plugin_type"),
        cvss=parse_attribute(content, "cvss3_base_score")
        or parse_attribute(content, "cvss_base_score"),
        cves=list(dict.fromkeys(parse_calls(SCRIPT_CVE_REGEX, CVE_REGEX, content))),
        see_also=[
            url
            for value in parse_attributes(content, "see_also")
            for url in value.split()
        ],
        dependencies=parse_calls(SCRIPT_DEPENDENCIES_REGEX, QUOTED_REGEX, content),
    )
