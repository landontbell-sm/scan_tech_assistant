"""
Answers each message in the chat, and fills the plugin side panel. The server keeps nothing:
each message rebuilds Claude's transcript from the chat on screen.
"""

import asyncio
import os
import gradio as gr
from gradio import ChatMessage
from jinja2 import Environment, FileSystemLoader
from scan_tech_assistant.claude import stream_turn
from scan_tech_assistant.commands import check_commands
from scan_tech_assistant.plugins import (
    CVE_RE,
    PLUGIN_ID_RE,
    parse,
    plugin_of,
    plugins_for_cve,
    read_plugin,
)

templates = Environment(loader=FileSystemLoader("."))
PANEL_PLACEHOLDER = "*Enter a plugin ID or CVE to see the plugin's details and NASL source here.*"
# Leaves the panel as it is, for a reply that doesn't change it
KEEP_PANEL = (gr.skip(), gr.skip(), gr.skip())
QUICK_REPLIES = [
    {
        "label": "Related CVEs",
        "value": "Which CVEs is this finding related to? Briefly explain each one and how "
        "it bears on this check.",
    },
    {
        "label": "Try another way",
        "value": "That didn't work or doesn't fit here. Rewrite the check another way.",
    },
    {
        "label": "Explain simply",
        "value": "Explain this finding and everything so far in plain language, as if I'm "
        "new to this.",
    },
]


def plugin_panel(plugin_id: str | None):
    """The panel's summary, source accordion and source code for a plugin, or empty."""
    if not plugin_id:
        return PANEL_PLACEHOLDER, gr.Accordion(visible=False), ""
    path, source = read_plugin(plugin_id)
    panel = templates.get_template("templates/plugin_panel.md.j2").render(
        plugin_id=plugin_id, plugin=parse(source)
    )
    # No `open`, so a source the tech has opened stays open
    return panel, gr.Accordion(label=os.path.basename(path), visible=True), source


def plugin_prompt(plugin_id: str) -> dict:
    """The first user turn: the plugin's source and the request to verify it."""
    path, source = read_plugin(plugin_id)
    prompt = templates.get_template("prompts/plugin.md.j2").render(
        plugin_id=plugin_id, plugin_path=path, plugin_source=source
    )
    return {
        "role": "user",
        "content": [
            {"type": "text", "text": prompt, "cache_control": {"type": "ephemeral"}}
        ],
    }


def text_of(message: dict) -> str:
    """Returns a chat message's text; Gradio stores content as a list of parts."""
    content = message["content"]
    if isinstance(content, str):
        return content
    return "".join(part.get("text", "") for part in content)


def chat_plugin(history: list[dict]) -> str | None:
    """The plugin a chat is about: the first user message that names one."""
    for message in history:
        if message["role"] == "user" and (plugin_id := plugin_of(text_of(message))):
            return plugin_id
    return None


def replay(history: list[dict]) -> tuple[str | None, list]:
    """
    Returns the chat's plugin ID and Claude transcript. Claude's answer is the last untitled
    message of a turn; titled ones are steps, checks or errors. Only a finished turn ends with
    buttons, so failed turns and ones the tech stopped are skipped, and so are turns before the
    plugin was picked.
    """
    turns = []
    for message in history:
        if message["role"] == "user":
            turns.append((text_of(message), []))
        elif turns:
            turns[-1][1].append(message)

    plugin_id, messages = None, []
    for user, replies in turns:
        answers = [
            text_of(m) for m in replies if not (m.get("metadata") or {}).get("title")
        ]
        if not answers or not replies[-1].get("options"):
            continue
        if plugin_id is None:
            plugin_id = plugin_of(user)
            if not plugin_id:
                continue
            messages.append(plugin_prompt(plugin_id))
        elif plugin_of(user):
            continue
        else:
            messages.append({"role": "user", "content": user})
        messages.append({"role": "assistant", "content": answers[-1]})
    return plugin_id, messages


def cve_choice(cve: str) -> ChatMessage | str:
    """Asks which of the plugins that check a CVE to verify, with a button for each."""
    plugins = plugins_for_cve(cve)
    if not plugins:
        return f"No plugin checks {cve}."
    count = "1 plugin checks" if len(plugins) == 1 else f"{len(plugins)} plugins check"
    text = f"{count} {cve}. Pick the one from the scan report."
    if len(plugins) > 10:
        text += " Here are the first 10, local checks last; enter a plugin ID to pick another."
    options = [
        {"label": f"{plugin_id}: {name}" + (" (local)" if kind == "local" else ""), "value": plugin_id}
        for plugin_id, name, kind in plugins[:10]
    ]
    return ChatMessage(content=text, options=options)


async def reply(messages: list):
    """Streams Claude's turn, then adds the command checks and the quick replies."""
    view: list[ChatMessage] = []
    async for view in stream_turn(messages):
        yield view
    answer = view[-1].content
    if checks := await asyncio.to_thread(check_commands, answer):
        title, details, passed = checks
        # A collapsed step when everything passed; left open when there's something to read
        status = {"status": "done"} if passed else {}
        view.append(ChatMessage(content=details, metadata={"title": title, **status}))
    # Gradio shows reply buttons only under the turn's last message
    view[-1].options = QUICK_REPLIES
    yield view


async def respond(message: str, history: list[dict]):
    """
    The first message picks the plugin, by its ID or a CVE; later ones are follow-up questions
    about it. Yields each view of the reply with the plugin panel's three outputs, which only
    the turn that picks the plugin fills.
    """
    plugin_id, messages = replay(history)
    try:
        if plugin_id is not None:
            if plugin_of(message):
                yield (
                    f"This chat is about plugin {plugin_id}. "
                    "Start a new chat to look up another plugin.",
                    *KEEP_PANEL,
                )
            else:
                turn = {"role": "user", "content": message}
                async for view in reply([*messages, turn]):
                    yield view, *KEEP_PANEL
        elif plugin_id := plugin_of(message):
            panel = plugin_panel(plugin_id)
            async for view in reply([plugin_prompt(plugin_id)]):
                yield view, *panel
                panel = KEEP_PANEL
        elif cve := CVE_RE.match(message):
            yield cve_choice(cve.group(1).upper()), *KEEP_PANEL
        elif match := PLUGIN_ID_RE.match(message):
            yield f"Plugin ID {match.group(1)} not found.", *KEEP_PANEL
        else:
            yield "Start with a Nessus plugin ID or a CVE from the scan report.", *KEEP_PANEL
    except Exception as e:  # pylint: disable=broad-exception-caught
        # Replaces the failed turn so the next message picks up from the last good one
        yield ChatMessage(content="", metadata={"title": f"Error: {e}"}), *KEEP_PANEL
