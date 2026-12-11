"""Streams one Claude turn as chat messages."""

import os
import time
from pathlib import Path
from urllib.parse import urlparse
from anthropic import AsyncAnthropic
from anthropic.types.beta import BetaWebFetchTool20260209Param
from gradio import ChatMessage

client = AsyncAnthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
MODEL = os.environ.get("MODEL", "claude-sonnet-5-5")
SYSTEM_PROMPT = (Path(__file__).parent / "prompts/system.md").read_text(encoding="utf-8")
WEB_FETCH: BetaWebFetchTool20260209Param = {
    "type": "web_fetch_20260209",
    "name": "web_fetch",
    "max_uses": 3,
    "max_content_tokens": 4000,
}


async def stream_turn(messages: list):  # pragma: no cover
    """
    Runs one turn, resuming pause_turn, and yields the turn's chat messages as it streams: a
    Thinking step with each web fetch nested under it, then the answer.
    """
    started = time.monotonic()
    step = ChatMessage(
        content="",
        metadata={"id": "thinking", "title": "Thinking...", "status": "pending"},
    )
    fetches: list[ChatMessage] = []
    answer = ChatMessage(content="")

    def view():
        return [step, *fetches, answer] if answer.content else [step, *fetches]

    yield view()
    for _ in range(3):
        # On a refusal the API retries on an older model, and keeps the chat on it for a while
        async with client.beta.messages.stream(
            model=MODEL,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            max_tokens=20000,
            system=[
                {
                    "type": "text",
                    "text": SYSTEM_PROMPT,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            tools=[WEB_FETCH],
            thinking={"type": "adaptive", "display": "summarized"},
            output_config={"effort": "medium"},
            cache_control={"type": "ephemeral"},
            messages=messages,
        ) as stream:
            async for event in stream:
                if event.type == "content_block_delta":
                    if event.delta.type == "text_delta":
                        answer.content += event.delta.text
                    elif event.delta.type == "thinking_delta":
                        step.content += event.delta.thinking
                    yield view()
                elif event.type == "content_block_start":
                    block = event.content_block
                    # A block after a fetch would otherwise run into the line before it
                    if block.type == "text" and answer.content:
                        answer.content += "\n\n"
                    elif block.type == "thinking" and step.content:
                        step.content += "\n\n"
                    elif block.type == "web_fetch_tool_result":
                        if block.content.type == "web_fetch_tool_result_error":
                            title, log = "Fetch failed", block.content.error_code
                        else:
                            url = block.content.url
                            title, log = f"Fetched {urlparse(url).hostname}", url
                        fetches.append(
                            ChatMessage(
                                content="",
                                metadata={
                                    "title": title,
                                    "log": log,
                                    "parent_id": "thinking",
                                    "status": "done",
                                },
                            )
                        )
                        yield view()
            response = await stream.get_final_message()
        messages.append({"role": "assistant", "content": response.content})
        if response.stop_reason != "pause_turn":
            break

    if response.stop_reason != "end_turn" or not answer.content:
        raise RuntimeError(
            f"Claude stopped without answering ({response.stop_reason}). Try again."
        )
    fallback = any(i.type == "fallback_message" for i in response.usage.iterations or [])
    step.metadata = {
        "id": "thinking",
        "title": f"Thought ({response.model})" if fallback else "Thought",
        "status": "done",
        "duration": round(time.monotonic() - started, 1),
    }
    yield view()
