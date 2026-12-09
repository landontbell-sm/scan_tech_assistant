"""Entry point for Scan Tech Assistant App"""

import asyncio
import base64
import functools
import json
import os
from datetime import datetime, timezone
import gradio as gr
from anthropic import AsyncAnthropic
from anthropic.types import WebFetchTool20260209Param
from gradio import ChatMessage
from gradio.utils import get_icon_path
from jinja2 import Environment, FileSystemLoader
from scan_tech_assistant.build_index import find_plugin
from scan_tech_assistant.command_checks import check_commands
from scan_tech_assistant.nasl_regex import PLUGIN_ID_RE, parse

client = AsyncAnthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
MODEL = os.environ.get("MODEL", "claude-sonnet-5-5")
FALLBACK_MODEL = "claude-sonnet-5"
FALLBACK_STEP = f"Thought ({FALLBACK_MODEL})"
FEEDBACK_LOG = os.environ.get("FEEDBACK_LOG", "feedback.jsonl")
with open("prompts/system.md", encoding="utf-8") as f:
    SYSTEM_PROMPT = f.read()
with open("public/fill_placeholders.js", encoding="utf-8") as f:
    FILL_PLACEHOLDERS_JS = f.read()
with open("public/info_panel.js", encoding="utf-8") as f:
    INFO_PANEL_JS = f.read()
with open("public/logo_mark.png", "rb") as f:
    LOGO = base64.b64encode(f.read()).decode()
templates = Environment(loader=FileSystemLoader("."))
WEB_FETCH: WebFetchTool20260209Param = {
    "type": "web_fetch_20260209",
    "name": "web_fetch",
    "max_uses": 3,
    "max_content_tokens": 4000,
}
QUICK_REPLIES = [
    {"label": "Next check", "value": "That worked. What should I run next?"},
    {
        "label": "Simpler command",
        "value": "Give me a simpler command that checks the same thing.",
    },
    {
        "label": "Different tool",
        "value": "I can't use that tool here. Give me another way to check this.",
    },
]
FEEDBACK_OPTIONS = [
    "Like",
    "Dislike",
    "Command errored",
    "Wrong approach",
    "Explanation wrong",
]


def render(name: str, **context) -> str:
    """Renders a template from prompts/ or templates/."""
    return templates.get_template(name).render(**context)


class Refusal(Exception):
    """The model declined to answer."""


def plugin_of(text: str) -> str | None:
    """Returns the plugin ID if the text is just the ID of a known plugin."""
    match = PLUGIN_ID_RE.match(text)
    return match.group(1) if match and find_plugin(match.group(1)) else None


def read_plugin(plugin_id: str) -> tuple[str, str]:
    """Returns the plugin's path and NASL source."""
    path = find_plugin(plugin_id)
    with open(path, encoding="utf-8", errors="replace") as f:
        return path, f.read()


@functools.lru_cache
def plugin_name(plugin_id: str) -> str | None:
    """The plugin's name, as parsed from its NASL source."""
    return parse(read_plugin(plugin_id)[1]).name


def plugin_prompt(plugin_id: str) -> dict:
    """The first user turn: the plugin's source and the request to verify it."""
    path, source = read_plugin(plugin_id)
    prompt = render(
        "prompts/plugin.md.j2",
        plugin_id=plugin_id,
        plugin_path=path,
        plugin_source=source,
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


def title_of(message: dict) -> str | None:
    return (message.get("metadata") or {}).get("title")


def chat_plugin(history: list[dict]) -> str | None:
    """The plugin a chat is about: the first user message that names one."""
    for message in history:
        if message["role"] == "user" and (plugin_id := plugin_of(text_of(message))):
            return plugin_id
    return None


def replay(history: list[dict]) -> tuple[str | None, list, str]:
    """
    Rebuilds the plugin ID, Claude transcript and model from the chat on screen, so a chat
    reopened from the history sidebar picks up where it left off. Claude's answer is the last
    untitled message of a turn; titled ones are steps, checks or errors. Only a finished turn
    ends with the quick replies, so failed turns and ones the tech stopped are skipped.
    """
    turns = []
    for message in history:
        if message["role"] == "user":
            turns.append((text_of(message), []))
        elif turns:
            turns[-1][1].append(message)

    plugin_id, messages = None, []
    for user, replies in turns:
        answers = [text_of(m) for m in replies if not title_of(m)]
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

    fell_back = any(title_of(m) == FALLBACK_STEP for m in history)
    return plugin_id, messages, FALLBACK_MODEL if fell_back else MODEL


async def stream_turn(model: str, messages: list):
    """
    Runs one turn on `model`, resuming pause_turn, and yields the turn's chat messages as the
    reply streams: a Thinking step listing web fetches, the answer, then the command checks.
    """
    step = ChatMessage(
        content="", metadata={"title": "Thinking...", "status": "pending"}
    )
    answer = ChatMessage(content="")

    def view():
        return [step, answer] if answer.content else [step]

    yield view()
    for _ in range(3):
        async with client.messages.stream(
            model=model,
            max_tokens=20000,
            system=[
                {
                    "type": "text",
                    "text": SYSTEM_PROMPT,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            tools=[WEB_FETCH],
            thinking={"type": "adaptive"},
            output_config={"effort": "medium"},
            cache_control={"type": "ephemeral"},
            messages=messages,
        ) as stream:
            async for event in stream:
                if (
                    event.type == "content_block_delta"
                    and event.delta.type == "text_delta"
                ):
                    answer.content += event.delta.text
                    yield view()
                elif event.type == "content_block_start":
                    block = event.content_block
                    if block.type == "text" and answer.content:
                        # Text after a fetch would otherwise run into the line before it
                        answer.content += "\n\n"
                    elif block.type == "web_fetch_tool_result":
                        if block.content.type == "web_fetch_tool_result_error":
                            step.content += (
                                f"- Fetch failed: {block.content.error_code}\n"
                            )
                        else:
                            step.content += f"- Fetched {block.content.url}\n"
                        yield view()
            response = await stream.get_final_message()
        messages.append({"role": "assistant", "content": response.content})
        if response.stop_reason != "pause_turn":
            break

    if response.stop_reason == "refusal":
        raise Refusal(f"{model} declined to answer: {response.stop_details}")
    if response.stop_reason != "end_turn" or not answer.content:
        raise RuntimeError(
            f"Claude stopped without answering ({response.stop_reason}). Try again."
        )
    title = FALLBACK_STEP if model == FALLBACK_MODEL else "Thought"
    step.metadata = {"title": title, "status": "done"}
    final = view()
    if checks := await asyncio.to_thread(check_commands, answer.content):
        title, details, passed = checks
        # A collapsed step when everything passed; left open when there's something to read
        status = {"status": "done"} if passed else {}
        final.append(ChatMessage(content=details, metadata={"title": title, **status}))
    # Gradio shows reply buttons only under the turn's last message
    final[-1].options = QUICK_REPLIES
    yield final


async def run_turn(model: str, messages: list):
    """Streams the turn, retrying once on FALLBACK_MODEL if the model refuses."""
    try:
        async for view in stream_turn(model, list(messages)):
            yield view
    except Refusal:
        if model == FALLBACK_MODEL:
            raise
        async for view in stream_turn(FALLBACK_MODEL, list(messages)):
            yield view


async def respond(message: str, history: list[dict]):
    """The first message picks the plugin; later ones are follow-up questions about it."""
    plugin_id, messages, model = replay(history)
    try:
        if plugin_id is None:
            match = PLUGIN_ID_RE.match(message)
            if not match:
                yield "Start by entering a Nessus plugin ID (a number)."
            elif not plugin_of(message):
                yield f"Plugin ID {match.group(1)} not found."
            else:
                async for view in run_turn(model, [plugin_prompt(match.group(1))]):
                    yield view
        elif plugin_of(message):
            yield (
                f"This chat is about plugin {plugin_id}. "
                "Start a new chat to look up another plugin."
            )
        else:
            turn = {"role": "user", "content": message}
            async for view in run_turn(model, [*messages, turn]):
                yield view
    except Exception as e:  # pylint: disable=broad-exception-caught
        # Replaces the failed turn so the next message picks up from the last good one
        yield ChatMessage(content="", metadata={"title": f"Error: {e}"})


def show_plugin(history: list[dict], shown: str | None):
    """Fills the plugin panel for the chat on screen; skips the update if it hasn't changed."""
    plugin_id = chat_plugin(history)
    if plugin_id == shown:
        return gr.skip(), gr.skip(), gr.skip(), shown
    if not plugin_id:
        return PANEL_PLACEHOLDER, gr.Accordion(visible=False), "", None
    path, source = read_plugin(plugin_id)
    panel = render(
        "templates/plugin_panel.md.j2", plugin_id=plugin_id, plugin=parse(source)
    )
    source_box = gr.Accordion(label=os.path.basename(path), visible=True, open=False)
    return panel, source_box, source, plugin_id


def rated_turn(history: list[dict], index: int) -> tuple[str, str]:
    """
    The question and answer of the turn holding message `index`. Gradio rates a reply bubble
    by its first message, which is often the Thought step, so the answer is the turn's last
    untitled message.
    """
    question = next(
        (text_of(m) for m in reversed(history[:index]) if m["role"] == "user"), ""
    )
    answer = ""
    for message in history[index:]:
        if message["role"] == "user":
            break
        if not title_of(message):
            answer = text_of(message)
    return question, answer


last_rating: dict[str, tuple] = {}


def log_feedback(data: gr.LikeData, history: list[dict], request: gr.Request):
    """Appends a rating to the feedback log with the plugin, question and answer."""
    # Gradio sends a rating picked from the Feedback menu twice
    if last_rating.get(request.session_hash) == (data.index, data.liked):
        return
    last_rating[request.session_hash] = (data.index, data.liked)
    question, answer = rated_turn(history, data.index)
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "plugin_id": chat_plugin(history),
        "rating": data.liked,
        "question": question,
        "answer": answer,
    }
    with open(FEEDBACK_LOG, "a", encoding="utf-8") as log:
        log.write(json.dumps(entry) + "\n")


class ChatInterface(gr.ChatInterface):
    """Gradio's chat with its history in a collapsible sidebar, titled by plugin name."""

    def _render_history_area(self):
        with gr.Sidebar(position="left", width=260, elem_id="history-sidebar"):
            self.new_chat_button = gr.Button(
                "New chat",
                size="sm",
                icon=get_icon_path("plus.svg"),
                elem_id="new-chat",
            )
            gr.HTML('<div class="section-label">Recent chats</div>')
            self.chat_history_dataset = gr.Dataset(
                components=[gr.Textbox(visible=False)],
                show_label=False,
                layout="table",
                type="index",
                elem_id="history",
            )

    def _generate_chat_title(self, conversation):
        plugin_id = chat_plugin(conversation)
        name = plugin_id and plugin_name(plugin_id)
        return name or super()._generate_chat_title(conversation)

    def _clear_and_save_textbox(self, message):
        # Gradio's version also clears the box's placeholder, which it never puts back
        return gr.Textbox("", interactive=False), message


PANEL_PLACEHOLDER = (
    '<div class="empty-state">Enter a plugin ID to see its details and NASL source here.</div>'
)
HEADER = f"""
<header class="app-header">
  <img src="data:image/png;base64,{LOGO}" alt="SecurityMetrics">
  <h1>Scan Tech Assistant</h1>
  <button id="info-toggle" type="button" aria-expanded="true">Plugin details</button>
</header>
"""
# SecurityMetrics blue (#1670EA) as the 500 shade
BRAND = gr.themes.Color(
    c50="#eef5fe",
    c100="#d9e8fd",
    c200="#b5d2fb",
    c300="#84b4f7",
    c400="#4f91f1",
    c500="#1670ea",
    c600="#125dc4",
    c700="#0f4b9e",
    c800="#0d3d80",
    c900="#0b3369",
    c950="#071f42",
    name="brand",
)

with gr.Blocks(title="Scan Tech Assistant", fill_height=True, fill_width=True) as demo:
    gr.HTML(HEADER, elem_id="header")
    with gr.Row(scale=1, equal_height=True, elem_id="main"):
        with gr.Column(scale=1, min_width=0, elem_id="chat-column"):
            chat = ChatInterface(
                respond,
                chatbot=gr.Chatbot(
                    placeholder=render("templates/welcome.md"),
                    show_label=False,
                    scale=1,
                    feedback_options=FEEDBACK_OPTIONS,
                    elem_id="chat",
                ),
                textbox=gr.Textbox(
                    placeholder="Plugin ID, command output, or a question",
                    elem_id="message",
                ),
                save_history=True,
                editable=True,
                concurrency_limit=None,
                analytics_enabled=False,
            )
        gr.HTML(
            html_template='<button type="button" class="info-tab"></button>',
            js_on_load=INFO_PANEL_JS,
            elem_id="info-handle",
        )
        with gr.Column(scale=0, min_width=0, elem_id="info"):
            gr.HTML('<div class="section-label">Plugin</div>')
            panel = gr.Markdown(PANEL_PLACEHOLDER)
            with gr.Accordion(visible=False, open=False) as source_box:
                source_code = gr.Code(language="c", interactive=False, max_lines=40)
            gr.HTML(
                '<div class="section-label">Target</div><p class="hint">Fills in '
                "<code>&lt;HOST&gt;</code>, <code>&lt;PORT&gt;</code> and "
                "<code>&lt;URL&gt;</code> in commands. Stays in this browser and is "
                "never sent to the server.</p>"
            )
            with gr.Group():
                with gr.Row():
                    gr.Textbox(
                        label="Host", placeholder="host or IP", elem_id="host", scale=3
                    )
                    gr.Textbox(
                        label="Port", placeholder="443", elem_id="port", scale=1
                    )
                gr.Textbox(label="URL", placeholder="https://HOST:PORT", elem_id="url")

    shown_plugin = gr.State(None)
    chat.chatbot.change(
        show_plugin,
        [chat.chatbot, shown_plugin],
        [panel, source_box, source_code, shown_plugin],
        trigger_mode="always_last",
        # It runs on every streamed chunk; a loading overlay each time made the page jump
        show_progress="hidden",
    )
    chat.chatbot.like(log_feedback, chat.chatbot, None)

if __name__ == "__main__":
    demo.launch(
        share=True,
        server_name="0.0.0.0",
        server_port=8000,
        favicon_path="public/favicon.png",
        css_paths="public/style.css",
        js=FILL_PLACEHOLDERS_JS,
        footer_links=[],
        theme=gr.themes.Default(primary_hue=BRAND, font=gr.themes.GoogleFont("Roboto")),
    )
