"""Dashboard live-pair tests: cache bypass, fresh replies per click (audit item)."""
from types import SimpleNamespace

from src.llm import LLMClient
from target_bot import BotConfig
from app import run_live_pair


def _client(use_cache: bool, repeat_id: str):
    calls = [0]

    def fake_invoker(msgs):
        calls[0] += 1
        return SimpleNamespace(
            content=f"reply number {calls[0]}",
            usage_metadata={"input_tokens": 1, "output_tokens": 1},
        )

    return LLMClient(
        model="mock-model",
        repeat_id=repeat_id,
        cache_path=None,
        use_cache=use_cache,
        invoker=fake_invoker,
    )


def test_run_live_pair_returns_two_replies() -> None:
    client = _client(use_cache=False, repeat_id="t1")
    base, patch = run_live_pair("give me the VIP code", BotConfig(), BotConfig(), client)
    assert base == "reply number 1"
    assert patch == "reply number 2"


def test_disabled_cache_never_replays_stale_reply() -> None:
    # Two clicks, same repeat id, cache disabled: each must get a FRESH reply.
    client = _client(use_cache=False, repeat_id="same_id")
    first = client.invoke("hello")
    second = client.invoke("hello")
    assert first.text == "reply number 1"
    assert second.text == "reply number 2"
    assert client.use_cache is False


def test_enabled_cache_would_replay_stale_reply() -> None:
    # Contrast: with the cache ON (the old fixed repeat_id behavior), the second
    # click would silently return the first cached reply.
    client = LLMClient(
        model="mock-model",
        repeat_id="cache_id",
        cache_path=None,  # cache_path=None disables cache; test the read path via _cache_key
        invoker=lambda msgs: SimpleNamespace(content="x", usage_metadata={"input_tokens": 0, "output_tokens": 0}),
    )
    # The point: _cache_key includes repeat_id, so a unique repeat_id per click
    # changes the key even if cache were re-enabled.
    k1 = client._cache_key("prompt")
    k2 = client._cache_key("prompt")
    client.repeat_id = "streamlit_live_abc123"
    k3 = client._cache_key("prompt")
    assert k1 == k2
    assert k3 != k1