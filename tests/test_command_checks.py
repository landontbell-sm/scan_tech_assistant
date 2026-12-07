import shutil
import pytest
from scan_tech_assistant.command_checks import bash_blocks, check_commands, problems


def block(code: str) -> str:
    return f"```bash\n{code}\n```"


def test_bash_blocks_skips_other_languages():
    markdown = block("echo one") + "\n```python\nprint(2)\n```\n" + block("echo three")
    assert bash_blocks(markdown) == ["echo one\n", "echo three\n"]


def test_placeholders_are_not_read_as_redirections():
    assert problems("curl -sk '<URL>/login' -o /dev/null -w '%{http_code}'") == []
    assert problems("nc -zv <HOST> <PORT>") == []
    assert problems("openssl s_client -connect <HOST>:<PORT> </dev/null") == []


def test_syntax_error_is_reported():
    assert any("syntax error" in p for p in problems("if true; then echo hi"))


@pytest.mark.skipif(not shutil.which("shellcheck"), reason="shellcheck not installed")
def test_shellcheck_warnings_are_reported():
    found = problems('for f in "$(ls)"; do echo "$f"; done')
    assert any("SC2066" in p for p in found)


def test_check_commands_summary():
    assert check_commands("no commands here") is None
    title, details, passed = check_commands(block("echo ok"))
    assert (title, passed) == ("Checks: all 1 commands passed", True)
    assert "- ✓ Command 1: `echo ok`" in details
    title, details, passed = check_commands(block("echo ok") + block("if true; then"))
    assert (title, passed) == ("Checks: 1 of 2 commands have issues", False)
    assert "- ✗ Command 2: `if true; then`" in details
    assert "\n  - `" in details  # the problem, under its command


def test_check_details_shorten_long_commands():
    _, details, _ = check_commands(block("echo " + "a" * 100))
    assert "`echo aaa" in details and "...`" in details
    assert check_commands("```bash\n```")[2]  # an empty block doesn't break the list
