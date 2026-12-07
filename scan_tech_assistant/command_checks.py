"""Static checks on the bash commands in Claude's answers."""

import re
import shutil
import subprocess

BASH_BLOCK_REGEX = re.compile(r"```(?:bash|sh|shell|zsh)\n(.*?)```", re.DOTALL)
# Stand-ins so the placeholders parse as words rather than as redirections
PLACEHOLDERS = {
    "<HOST>": "target.example",
    "<PORT>": "8443",
    "<URL>": "https://target.example:8443",
}


def bash_blocks(markdown: str) -> list[str]:
    """Returns the code of every bash block in the markdown."""
    return BASH_BLOCK_REGEX.findall(markdown)


def problems(command: str) -> list[str]:
    """Returns bash syntax errors, or else shellcheck warnings, for one command block."""
    for placeholder, value in PLACEHOLDERS.items():
        command = command.replace(placeholder, value)
    syntax = subprocess.run(
        ["bash", "-n"], input=command, capture_output=True, text=True, check=False
    )
    if syntax.returncode:
        return [line.removeprefix("bash: ") for line in syntax.stderr.splitlines()]
    if not shutil.which("shellcheck"):
        return []
    lint = subprocess.run(
        ["shellcheck", "--shell=bash", "--severity=warning", "--format=gcc", "-"],
        input=command,
        capture_output=True,
        text=True,
        check=False,
    )
    return [line.removeprefix("-:") for line in lint.stdout.splitlines()]


def check_commands(markdown: str) -> tuple[str, str] | None:
    """Checks every bash block in an answer. Returns a title and details, or None."""
    blocks = bash_blocks(markdown)
    if not blocks:
        return None
    found = {i: problems(block) for i, block in enumerate(blocks, 1)}
    found = {i: p for i, p in found.items() if p}
    if not found:
        return f"Checks: all {len(blocks)} commands passed", ""
    details = "\n".join(
        f"- Command {i}: `{p}`"
        for i, block_problems in found.items()
        for p in block_problems
    )
    return f"Checks: {len(found)} of {len(blocks)} commands have issues", details
