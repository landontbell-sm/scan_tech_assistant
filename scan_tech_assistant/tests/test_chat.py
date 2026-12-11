"""Unit tests for the page and answering chat messages, with Claude's turn faked."""

# pylint: disable=missing-function-docstring,redefined-outer-name

import gradio as gr
import pytest
from scan_tech_assistant import app, chat
from scan_tech_assistant.chat import (
    KEEP_PANEL,
    PANEL_PLACEHOLDER,
    QUICK_REPLIES,
    cve_choice,
    plugin_panel,
    plugin_prompt,
    replay,
    respond,
    text_of,
)

pytestmark = pytest.mark.usefixtures("index")
ANSWER = "Run this:\n```bash\nnc -zv <HOST> <PORT>\n```"


@pytest.fixture
def turns(monkeypatch) -> list:
    """Fakes Claude's turn with a Thinking step and ANSWER; returns the messages each turn got."""
    sent = []

    async def stream_turn(messages):
        sent.append(messages)
        step = gr.ChatMessage(content="", metadata={"title": "Thought", "status": "done"})
        yield [step]
        yield [step, gr.ChatMessage(content=ANSWER)]

    monkeypatch.setattr(chat, "stream_turn", stream_turn)
    return sent


def user(text: str) -> dict:
    return {"role": "user", "content": text}


def bot(text: str, title: str | None = None, options: list | None = None) -> dict:
    """An assistant message as Gradio sends it back, with its content as a list of parts."""
    return {
        "role": "assistant",
        "content": [{"type": "text", "text": text}],
        "metadata": {"title": title} if title else None,
        "options": options,
    }


async def collect(message: str, history: list) -> list:
    return [output async for output in respond(message, history)]


def test_page_builds():
    assert app.demo.title == "Scan Tech Assistant"
    assert app.chat.chatbot.placeholder.startswith("## Verify a Nessus finding")


def test_settle_chat_keeps_the_panel_only_with_a_plugin():
    panel, _, _, textbox = app.settle_chat([])
    assert panel == PANEL_PLACEHOLDER
    assert (textbox.placeholder, textbox.submit_btn, textbox.stop_btn) == (
        app.MESSAGE_PLACEHOLDER, True, False
    )
    assert app.settle_chat([user("70658"), bot("", title="Error: overloaded")])[0] == PANEL_PLACEHOLDER
    assert app.settle_chat([user("70658"), bot(ANSWER, options=QUICK_REPLIES)])[:3] == KEEP_PANEL


def test_stop_cancels_every_reply():
    """Typed, retried, reply-button and edited replies."""
    replies = [fn for fn in app.demo.fns.values() if fn.name == "_submit_fn"]
    stop = [fn for fn in app.demo.fns.values() if fn.cancels and fn.targets[0][1] == "stop"]
    assert len(replies) == 4
    assert {fn._id for fn in replies} <= {i for fn in stop for i in fn.cancels}  # pylint: disable=protected-access


def test_plugin_panel():
    assert plugin_panel(None)[0] == PANEL_PLACEHOLDER
    panel, source_box, source = plugin_panel("70658")
    assert panel.startswith("### SSH Server CBC Mode Ciphers Enabled")
    assert source_box.label == "ssh_cbc.nasl" and source_box.visible
    assert "script_id(70658);" in source


def test_plugin_prompt():
    [content] = plugin_prompt("70658")["content"]
    assert "script_id(70658);" in content["text"]
    assert content["cache_control"] == {"type": "ephemeral"}


def test_text_of():
    assert text_of(user("plain")) == "plain"
    assert text_of({"content": [{"text": "a"}, {"type": "file"}, {"text": "b"}]}) == "ab"


def test_replay_keeps_only_finished_turns_about_the_plugin():
    history = [
        bot("A stray message before any user turn"),
        user("CVE-2008-5161"),
        bot("Pick one", options=[{"value": "70658"}]),
        user("70658"),
        bot("", title="Thought"),
        bot("First answer"),
        bot("checks", title="Checks", options=QUICK_REPLIES),
        user("10001"),
        bot("This chat is about plugin 70658.", options=QUICK_REPLIES),
        user("stopped"),
        bot("Half an answer"),
        user("failed"),
        bot("", title="Error: overloaded", options=QUICK_REPLIES),
        user("Why?"),
        bot("Second answer", options=QUICK_REPLIES),
    ]
    assert replay(history) == (
        "70658",
        [
            plugin_prompt("70658"),
            {"role": "assistant", "content": "First answer"},
            {"role": "user", "content": "Why?"},
            {"role": "assistant", "content": "Second answer"},
        ],
    )
    assert replay([]) == (None, [])


def test_cve_choice(monkeypatch):
    assert cve_choice("CVE-1999-0001") == "No plugin checks CVE-1999-0001."
    choice = cve_choice("CVE-2008-5161")
    assert choice.content == "2 plugins check CVE-2008-5161. Pick the one from the scan report."
    assert choice.options == [
        {"label": "70658: SSH Server CBC Mode Ciphers Enabled", "value": "70658"},
        {"label": "10001: OpenSSH Local Check (local)", "value": "10001"},
    ]
    monkeypatch.setattr(chat, "plugins_for_cve", lambda _: [("1", "One", "remote")])
    assert cve_choice("CVE-2000-0001").content.startswith("1 plugin checks")
    monkeypatch.setattr(chat, "plugins_for_cve", lambda _: [(str(i), "P", "remote") for i in range(12)])
    choice = cve_choice("CVE-2000-0002")
    assert "Here are the first 10" in choice.content
    assert len(choice.options) == 10


@pytest.mark.asyncio
async def test_first_plugin_id_starts_the_chat(turns):
    outputs = await collect("Plugin 70658", [])
    assert outputs[0][1].startswith("### SSH Server CBC Mode Ciphers Enabled")
    assert all(output[1:] == KEEP_PANEL for output in outputs[1:])
    view = outputs[-1][0]
    assert view[1].content == ANSWER
    assert view[-1].metadata == {"title": "Checks: all 1 commands passed", "status": "done"}
    assert view[-1].options == QUICK_REPLIES
    assert turns == [[plugin_prompt("70658")]]


@pytest.mark.asyncio
@pytest.mark.usefixtures("turns")
async def test_failed_checks_stay_open(monkeypatch):
    monkeypatch.setattr(chat, "check_commands", lambda _: ("Checks: 1 of 1 commands have issues", "", False))
    view = (await collect("70658", []))[-1][0]
    assert view[-1].metadata == {"title": "Checks: 1 of 1 commands have issues"}


@pytest.mark.asyncio
async def test_follow_up_replays_the_chat(turns):
    outputs = await collect("Why?", [user("70658"), bot(ANSWER, options=QUICK_REPLIES)])
    assert all(output[1:] == KEEP_PANEL for output in outputs)
    assert turns == [
        [plugin_prompt("70658"), {"role": "assistant", "content": ANSWER}, user("Why?")]
    ]


@pytest.mark.asyncio
async def test_another_plugin_needs_a_new_chat(turns):
    [(text, *_)] = await collect("10001", [user("70658"), bot(ANSWER, options=QUICK_REPLIES)])
    assert text.startswith("This chat is about plugin 70658.")
    assert not turns


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message, reply",
    [
        ("99999", "Plugin ID 99999 not found."),
        ("hello", "Start with a Nessus plugin ID or a CVE from the scan report."),
        ("cve-1999-0001", "No plugin checks CVE-1999-0001."),
    ],
)
async def test_messages_before_a_plugin(message, reply):
    assert await collect(message, []) == [(reply, *KEEP_PANEL)]


@pytest.mark.asyncio
async def test_cve_offers_its_plugins():
    [(choice, *_)] = await collect("CVE-2008-5161", [])
    assert [option["value"] for option in choice.options] == ["70658", "10001"]


@pytest.mark.asyncio
async def test_error_becomes_a_titled_step(monkeypatch):
    async def stream_turn(_):
        raise RuntimeError("Claude stopped without answering (max_tokens). Try again.")
        yield  # pylint: disable=unreachable

    monkeypatch.setattr(chat, "stream_turn", stream_turn)
    [(error, *panel)] = await collect("70658", [])
    assert error.metadata == {"title": "Error: Claude stopped without answering (max_tokens). Try again."}
    assert tuple(panel) == KEEP_PANEL
