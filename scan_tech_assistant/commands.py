"""Static checks of the bash commands in Claude's answers."""

import re
import shutil
import subprocess

BASH_BLOCK_REGEX = re.compile(r"```(?:bash|sh|shell|zsh)\n(.*?)```", re.DOTALL)
# <HOST>, <PORT>, <URL> or any other placeholder the tech fills in, like <USER>
PLACEHOLDER_REGEX = re.compile(r"<[A-Z][A-Z0-9_]*>")


def bash_blocks(markdown: str) -> list[str]:
    """Returns the code of every bash block in the markdown."""
    return BASH_BLOCK_REGEX.findall(markdown)


def problems(command: str) -> list[str]:
    """Returns bash syntax errors, or else shellcheck warnings, for one command block."""
    # A word, so a placeholder doesn't parse as a redirection
    command = PLACEHOLDER_REGEX.sub("placeholder", command)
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


def first_line(command: str, width: int = 60) -> str:
    """The command's first line, shortened to fit a list item and safe in a code span."""
    line = (command.strip().splitlines() or [""])[0].replace("`", "'")
    return line if len(line) <= width else line[: width - 3] + "..."


def check_commands(markdown: str) -> tuple[str, str, bool] | None:
    """Checks every bash block in an answer. Returns a title, details and whether all passed."""
    blocks = bash_blocks(markdown)
    if not blocks:
        return None
    tools = "`bash -n` and shellcheck" if shutil.which("shellcheck") else "`bash -n`"
    lines = [f"Checked with {tools}:"]
    failed = 0
    for i, block in enumerate(blocks, 1):
        # bash quotes `like this', which would end the code span early
        found = [p.replace("`", "'") for p in problems(block)]
        failed += bool(found)
        lines.append(f"- {'✗' if found else '✓'} Command {i}: `{first_line(block)}`")
        lines += [f"  - `{p}`" for p in found]
    if not failed:
        return f"Checks: all {len(blocks)} commands passed", "\n".join(lines), True
    title = f"Checks: {failed} of {len(blocks)} commands have issues"
    return title, "\n".join(lines), False
