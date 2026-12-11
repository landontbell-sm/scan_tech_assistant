"""
Nessus plugins: parsing their NASL source, and finding them by ID or CVE in the index built
with the image. Run this file to build the index.
"""

import json
import re
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

INDEX_PATH = Path(__file__).parent / "plugin_index.json"

# A plugin ID on its own, as typed or pasted: "70658", "Plugin ID: 70658", "#70658" or its tenable.com URL
PLUGIN_ID_RE = re.compile(
    r"^\s*(?:https?://\S*/plugins/nessus/|(?:nessus\s+)?(?:plugin(?:\s+id)?)?[\s:#]*)(\d+)/?\s*$",
    re.IGNORECASE,
)
CVE_RE = re.compile(r"^\s*(CVE-\d{4}-\d{4,})\s*$", re.IGNORECASE)

# NASL double-quoted strings are pure: no escape sequences, so they can't contain a '"'
SCRIPT_ID_REGEX = re.compile(r"script_id\(\s*(\d+)\s*\)")
SCRIPT_NAME_REGEX = re.compile(
    r"""script_name\(\s*(\w+)\s*:\s*(?:"([^"]*)"|'((?:[^'\\]|\\.)*)')"""
)
# Older plugins assign the name first: name["english"] = "..."; script_name(english:name["english"]);
NAME_VAR_REGEX = re.compile(r'\bname\[\s*["\']english["\']\s*\]\s*=\s*"([^"]*)"')
ATTRIBUTE_TEMPLATE = r'script_set_attribute\(\s*attribute\s*:\s*"{name}"\s*,\s*value\s*:\s*"([^"]*)"\s*\)\s*;'
SCRIPT_FAMILY_REGEX = re.compile(r'script_family\(\s*(?:\w+\s*:\s*)?"([^"]*)"')
SCRIPT_CVE_REGEX = re.compile(r"script_cve_id\(([^)]*)\)")
SCRIPT_DEPENDENCIES_REGEX = re.compile(r"script_dependencies\(([^)]*)\)")
CVE_REGEX = re.compile(r"CVE-\d{4}-\d{4,}")
QUOTED_REGEX = re.compile(r'"([^"]+)"')


@dataclass
class PluginDetails:  # pylint: disable=too-many-instance-attributes
    """The plugin metadata shown in the side panel."""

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


def parse_cves(content: str) -> list[str]:
    """Parses the CVEs the plugin checks, in order, without repeats."""
    return list(dict.fromkeys(parse_calls(SCRIPT_CVE_REGEX, CVE_REGEX, content)))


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
        cves=parse_cves(content),
        see_also=[
            url
            for value in parse_attributes(content, "see_also")
            for url in value.split()
        ],
        dependencies=parse_calls(SCRIPT_DEPENDENCIES_REGEX, QUOTED_REGEX, content),
    )


def index_plugins(plugin_dir: str) -> dict:
    """Maps each plugin ID to its file, and each CVE to the IDs of the plugins that check it."""
    plugins, cves = {}, {}
    for path in Path(plugin_dir).rglob("*.nasl"):
        source = path.read_text(encoding="utf-8", errors="replace")
        # The first file with an ID wins, so a copy elsewhere doesn't list it twice for a CVE
        if (match := SCRIPT_ID_REGEX.search(source)) and match.group(1) not in plugins:
            plugins[match.group(1)] = str(path)
            for cve in parse_cves(source):
                cves.setdefault(cve, []).append(match.group(1))
    return {"plugins": plugins, "cves": cves}


@lru_cache(maxsize=1)
def load_index() -> dict:
    """The index plugins.py built with the image."""
    with open(INDEX_PATH, encoding="utf-8") as f:
        return json.load(f)


def find_plugin(plugin_id: str) -> str | None:
    """The path to the plugin's file, or None if there's no such plugin."""
    return load_index()["plugins"].get(plugin_id)


def plugin_of(text: str) -> str | None:
    """Returns the plugin ID if the text is just the ID of a known plugin."""
    match = PLUGIN_ID_RE.match(text)
    return match.group(1) if match and find_plugin(match.group(1)) else None


def read_plugin(plugin_id: str) -> tuple[str, str]:
    """Returns the plugin's path and NASL source."""
    path = find_plugin(plugin_id)
    with open(path, encoding="utf-8", errors="replace") as f:
        return path, f.read()


def plugins_for_cve(cve: str) -> list[tuple[str, str, str]]:
    """The plugins that check a CVE, as (ID, name, plugin type), with local checks last."""
    found = []
    for plugin_id in load_index()["cves"].get(cve.upper(), []):
        source = read_plugin(plugin_id)[1]
        name = parse_name(source) or f"Plugin {plugin_id}"
        found.append((plugin_id, name, parse_attribute(source, "plugin_type")))
    return sorted(found, key=lambda plugin: plugin[2] == "local")


if __name__ == "__main__":  # pragma: no cover
    plugins_dir = sys.argv[1] if len(sys.argv) > 1 else "/opt/nessus/lib/nessus/plugins/"
    INDEX_PATH.write_text(json.dumps(index_plugins(plugins_dir)), encoding="utf-8")
