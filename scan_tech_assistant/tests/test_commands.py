"""Unit tests for the static checks of Claude's bash commands."""

# pylint: disable=missing-function-docstring

import subprocess
from scan_tech_assistant import commands
from scan_tech_assistant.commands import bash_blocks, check_commands, problems


def block(code: str) -> str:
    return f"```bash\n{code}\n```"


def test_bash_blocks_skips_other_languages():
    markdown = block("echo one") + "\n```python\nprint(2)\n```\n" + block("echo three")
    assert bash_blocks(markdown) == ["echo one\n", "echo three\n"]


def test_placeholders_are_not_read_as_redirections():
    assert problems("curl -sk '<URL>/login' -o /dev/null -w '%{http_code}'") == []
    assert problems("nc -zv <HOST> <PORT>") == []
    assert problems("openssl s_client -connect <HOST>:<PORT> </dev/null") == []
    assert problems("ssh <USER>@<HOST> 'rpm -q openssl'") == []


def test_syntax_error_is_reported():
    assert any("syntax error" in p for p in problems("if true; then echo hi"))


def test_shellcheck_warnings_are_reported(monkeypatch):
    """Fakes shellcheck, which CI may not have; bash still runs for real."""
    run = subprocess.run
    warning = "1:10: warning: Since you double quoted this, it will not word split. [SC2066]"

    def fake_run(args, **kwargs):
        if args[0] == "shellcheck":
            return subprocess.CompletedProcess(args, 1, stdout=f"-:{warning}\n")
        return run(args, **kwargs)  # pylint: disable=subprocess-run-check  # check is in kwargs

    monkeypatch.setattr(commands.shutil, "which", lambda _: "/usr/bin/shellcheck")
    monkeypatch.setattr(commands.subprocess, "run", fake_run)
    assert problems('for f in "$(ls)"; do echo "$f"; done') == [warning]


def test_without_shellcheck(monkeypatch):
    monkeypatch.setattr(commands.shutil, "which", lambda _: None)
    assert problems('for f in "$(ls)"; do echo "$f"; done') == []
    assert check_commands(block("echo ok"))[1].startswith("Checked with `bash -n`:")


def test_check_commands_summary():
    assert check_commands("no commands here") is None
    title, details, passed = check_commands(block("echo ok"))
    assert (title, passed) == ("Checks: all 1 commands passed", True)
    assert "- ✓ Command 1: `echo ok`" in details
    title, details, passed = check_commands(block("echo ok") + block("if true; then"))
    assert (title, passed) == ("Checks: 1 of 2 commands have issues", False)
    assert "- ✗ Command 2: `if true; then`" in details
    assert "\n  - `" in details  # the problem, under its command
    _, details, _ = check_commands(block("echo ok; fi"))
    assert "unexpected token 'fi'`" in details  # bash's `fi' quote doesn't end the code span


def test_check_details_shorten_long_commands():
    _, details, _ = check_commands(block("echo " + "a" * 100))
    assert "`echo aaa" in details and "...`" in details
    assert check_commands("```bash\n```")[2]  # an empty block doesn't break the list
