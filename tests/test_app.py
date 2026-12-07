"""Transcript replay and feedback: the logic that rebuilds Claude's context from the screen."""


def user(text):
    return {"role": "user", "content": [{"type": "text", "text": text}]}


def reply(text, title=None, done=False):
    """An assistant message; `done` marks the last message of a finished Claude turn."""
    message = {"role": "assistant", "content": [{"type": "text", "text": text}]}
    if title:
        message["metadata"] = {"title": title}
    if done:
        message["options"] = [{"label": "Next check", "value": "next"}]
    return message


def test_replay_empty_chat(app):
    assert app.replay([]) == (None, [], app.MODEL)


def test_replay_rebuilds_plugin_turn_and_follow_ups(app):
    history = [
        user("hello"),
        reply("Start by entering a Nessus plugin ID (a number)."),
        user("70658"),
        reply("", title="Thought"),
        reply("Run nmap."),
        reply("", title="Checks: all 1 commands passed", done=True),
        user("fix it"),
        reply("Run nmap -Pn.", done=True),
    ]
    plugin_id, messages, model = app.replay(history)
    assert plugin_id == "70658"
    assert model == app.MODEL
    assert "<plugin_source" in messages[0]["content"][0]["text"]
    assert messages[1:] == [
        {"role": "assistant", "content": "Run nmap."},
        {"role": "user", "content": "fix it"},
        {"role": "assistant", "content": "Run nmap -Pn."},
    ]


def test_replay_skips_failed_turns_and_other_plugin_ids(app):
    history = [
        user("70658"),
        reply("Answer.", done=True),
        user("boom"),
        reply("", title="Error: overloaded"),
        user("70658"),
        reply("This chat is about plugin 70658."),
    ]
    _, messages, _ = app.replay(history)
    assert [m["role"] for m in messages] == ["user", "assistant"]


def test_replay_skips_a_stopped_turn(app):
    history = [
        user("70658"),
        reply("", title="Thought"),
        reply("Run nmap.", done=True),
        user("fix it"),
        reply("", title="Thinking..."),
        reply("Run nmap -P"),
        user("why?"),
    ]
    _, messages, _ = app.replay(history)
    assert messages[1:] == [{"role": "assistant", "content": "Run nmap."}]


def test_replay_keeps_the_fallback_model(app):
    history = [
        user("70658"),
        reply("", title=app.FALLBACK_STEP),
        reply("Answer.", done=True),
    ]
    assert app.replay(history)[2] == app.FALLBACK_MODEL


def test_with_setup_adds_a_block_after_the_cached_prompt(app):
    turn = app.with_setup(app.plugin_prompt("70658"), "Linux (bash)", ["nmap"])
    assert "cache_control" in turn["content"][0]
    assert turn["content"][1]["text"] == (
        "<setup>Terminal: Linux (bash). Extra tools: nmap.</setup>"
    )
    plain = {"role": "user", "content": "hi"}
    assert app.with_setup(plain, None, []) is plain


def test_target_boxes_are_never_sent_to_the_server(app):
    config = app.demo.get_config_file()
    boxes = {
        c["id"]
        for c in config["components"]
        if c.get("props", {}).get("elem_id") in ("host", "port", "url")
    }
    assert len(boxes) == 3
    for event in config["dependencies"]:
        assert not boxes & set(event["inputs"]), event["api_name"]


def test_rated_turn_finds_the_answer_not_the_thought_step(app):
    history = [
        user("70658"),
        reply("", title="Thought"),
        reply("Run nmap."),
        reply("", title="Checks: all 1 commands passed"),
        user("next"),
    ]
    assert app.rated_turn(history, 1) == ("70658", "Run nmap.")
