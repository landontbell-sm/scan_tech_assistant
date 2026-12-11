"""Scan Tech Assistant: the page's layout and theme. Run this file to start the app."""

from pathlib import Path
import gradio as gr
from gradio.utils import get_icon_path
from scan_tech_assistant.chat import KEEP_PANEL, PANEL_PLACEHOLDER, plugin_panel, replay, respond

MESSAGE_PLACEHOLDER = "Plugin ID, CVE, command output, or a question"
WELCOME = (Path(__file__).parent / "templates/welcome.md").read_text(encoding="utf-8")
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
# Gradio has no floating layout, so CSS floats the New chat button in the chat's top-left corner
CSS = """
#chat { position: relative; }
#new-chat { position: absolute; top: 0.75rem; left: 0.75rem; z-index: 10; width: auto; }
"""
THEME = gr.themes.Default(
    primary_hue=BRAND, font=gr.themes.GoogleFont("Roboto")
).set(
    block_radius="*radius_lg",
    code_background_fill="*neutral_100",
    code_background_fill_dark="*neutral_900",
)


def settle_chat(history: list[dict]):
    """
    Runs once a turn ends. Empties the panel unless the chat has a plugin, as when the turn that
    picked it failed, was stopped or was edited away. Puts the message box back as it is between
    turns: Gradio blanks its placeholder while a reply runs, and leaves the stop button below up.
    """
    return *(KEEP_PANEL if replay(history)[0] else plugin_panel(None)), gr.Textbox(
        placeholder=MESSAGE_PLACEHOLDER, submit_btn=True, stop_btn=False
    )


with gr.Blocks(title="Scan Tech Assistant", fill_height=True, fill_width=True) as demo:
    with gr.Sidebar(position="right", width=440, label="Plugin"):
        panel = gr.Markdown(PANEL_PLACEHOLDER)
        with gr.Accordion(visible=False, open=False) as source_box:
            source_code = gr.Code(language="c", interactive=False, wrap_lines=True)

    with gr.Column(elem_id="chat"):
        new_chat = gr.Button("New chat", icon=get_icon_path("plus.svg"), size="sm", elem_id="new-chat")
        chat = gr.ChatInterface(
            respond,
            chatbot=gr.Chatbot(
                placeholder=WELCOME,
                show_label=False,
                scale=1,
                buttons=["copy", "copy_all"],
            ),
            textbox=gr.Textbox(placeholder=MESSAGE_PLACEHOLDER),
            additional_outputs=[panel, source_box, source_code],
            editable=True,
            concurrency_limit=None,
            show_progress="hidden",
            api_visibility="private",
            analytics_enabled=False,
        )
    chat.chatbot_value.change(  # pylint: disable=no-member
        settle_chat,
        chat.chatbot_value,
        [panel, source_box, source_code, chat.textbox],
        api_visibility="private",
        show_progress="hidden",
    )
    # Gradio's stop button only shows for, and cancels, typed and retried replies; this adds
    # replies to reply buttons and edits. Every reply runs ChatInterface's "_submit_fn".
    replies = [fn.get_config() for fn in demo.fns.values() if fn.name == "_submit_fn"]
    gr.on(
        [chat.chatbot.option_select, chat.chatbot.edit],  # pylint: disable=no-member
        lambda: gr.Textbox(submit_btn=False, stop_btn=True),
        None,
        chat.textbox,
        queue=False,
        api_visibility="private",
    )
    chat.textbox.stop(None, cancels=replies, api_visibility="private")  # pylint: disable=no-member
    # Nothing is saved, so a fresh page is a new chat; leaving the page also stops a running
    # reply, which clearing the chat would leave writing to it
    gr.on(
        [new_chat.click, chat.chatbot.clear],  # pylint: disable=no-member
        None,
        js="() => location.reload()",
        api_visibility="private",
    )

if __name__ == "__main__":  # pragma: no cover
    demo.launch(footer_links=[], theme=THEME, css=CSS)
