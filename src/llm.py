"""Centralized LLM wrapper with retries, budget enforcement, logging, and disk cache."""
import hashlib
import json
import os
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, List, Optional, Sequence, Union

from dotenv import load_dotenv
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage
from langchain_google_genai import ChatGoogleGenerativeAI

load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env", override=False)

DEFAULT_CACHE_PATH = Path("runs") / "llm_cache.sqlite"


class BudgetExceededError(RuntimeError):
    """Raised when non-cached LLM calls reach MAX_LLM_CALLS."""


class DailyQuotaExceededError(RuntimeError):
    """Raised when the API reports daily quota (RPD) exhaustion; never retried."""


def is_daily_quota_error(exc: Exception) -> bool:
    """Return True if an exception indicates daily quota exhaustion rather than transient RPM."""
    msg = str(exc).lower()
    daily_markers = (
        "requestsperday",
        "generaterequestsperday",
        "per_day",
        "daily quota",
        "free_tier_requests",
    )
    if any(m in msg for m in daily_markers):
        return True
    if "quota" in msg and "per minute" not in msg and "rpm" not in msg and "429" not in msg:
        return True
    return False


def _to_text(content: Any) -> str:
    """Normalize LangChain/Gemini message content (str or list of parts) to str."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for p in content:
            if isinstance(p, dict):
                parts.append(str(p.get("text", "")))
            else:
                parts.append(str(p))
        return "".join(parts)
    return str(content)


def _serialize_messages(messages: Union[str, Sequence[BaseMessage]]) -> str:
    if isinstance(messages, str):
        return json.dumps([{"type": "human", "content": messages}], sort_keys=True)
    serialized = []
    for m in messages:
        role = getattr(m, "type", m.__class__.__name__)
        serialized.append({"type": role, "content": _to_text(getattr(m, "content", ""))})
    return json.dumps(serialized, sort_keys=True)


def _extract_tokens(reply: Any) -> tuple[int, int]:
    """Extract (input_tokens, output_tokens) from LangChain AIMessage metadata."""
    usage = getattr(reply, "usage_metadata", None) or {}
    if isinstance(usage, dict) and (usage.get("input_tokens") or usage.get("output_tokens")):
        return int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))
    resp_meta = getattr(reply, "response_metadata", None) or {}
    token_usage = resp_meta.get("token_usage") or resp_meta.get("usage_metadata") or {}
    in_tok = int(token_usage.get("prompt_token_count", token_usage.get("input_tokens", 0)) or 0)
    out_tok = int(token_usage.get("candidates_token_count", token_usage.get("output_tokens", 0)) or 0)
    return in_tok, out_tok


@dataclass
class LLMCallResult:
    text: str
    input_tokens: int
    output_tokens: int
    latency_s: float
    cached: bool
    model: str


class LLMClient:
    """Single entry point for all LLM calls in Sparring."""

    def __init__(
        self,
        model: Optional[str] = None,
        repeat_id: str = "r0",
        max_calls: Optional[int] = None,
        cache_path: Optional[Path] = DEFAULT_CACHE_PATH,
        use_cache: bool = True,
        max_retries: int = 5,
        base_backoff_s: float = 2.0,
        min_interval_s: Optional[float] = None,
        invoker: Optional[Callable[[Sequence[BaseMessage]], Any]] = None,
    ) -> None:
        self.model = model or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
        self.repeat_id = repeat_id
        env_budget = os.getenv("MAX_LLM_CALLS")
        if max_calls is not None:
            self.max_calls = int(max_calls)
        elif env_budget is not None and env_budget.strip():
            self.max_calls = int(env_budget)
        else:
            self.max_calls = 500
        self.cache_path = Path(cache_path) if cache_path else None
        self.use_cache = use_cache and (self.cache_path is not None)
        self.max_retries = max_retries
        self.base_backoff_s = base_backoff_s
        self.min_interval_s = (0.0 if invoker is not None else 4.2) if min_interval_s is None else min_interval_s
        self._last_api_call_ts = 0.0
        self._invoker = invoker

        self.calls_made = 0
        self.cache_hits = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.total_latency_s = 0.0

        if self.use_cache and self.cache_path is not None:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(self.cache_path) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS llm_cache (
                        cache_key TEXT PRIMARY KEY,
                        model TEXT NOT NULL,
                        repeat_id TEXT NOT NULL,
                        response_text TEXT NOT NULL,
                        input_tokens INTEGER NOT NULL,
                        output_tokens INTEGER NOT NULL,
                        created_at REAL NOT NULL
                    )
                    """
                )

    def _get_invoker(self) -> Callable[[Sequence[BaseMessage]], Any]:
        if self._invoker is None:
            # gemini-2.5-flash ignores temperature; omit it intentionally.
            llm = ChatGoogleGenerativeAI(model=self.model)
            self._invoker = llm.invoke
        return self._invoker

    def _cache_key(self, serialized_prompt: str) -> str:
        payload = f"{self.model}\n{self.repeat_id}\n{serialized_prompt}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _read_cache(self, key: str) -> Optional[LLMCallResult]:
        if not self.use_cache or self.cache_path is None:
            return None
        with sqlite3.connect(self.cache_path) as conn:
            row = conn.execute(
                "SELECT response_text, input_tokens, output_tokens FROM llm_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return None
        return LLMCallResult(
            text=row[0],
            input_tokens=int(row[1]),
            output_tokens=int(row[2]),
            latency_s=0.0,
            cached=True,
            model=self.model,
        )

    def _write_cache(self, key: str, result: LLMCallResult) -> None:
        if not self.use_cache or self.cache_path is None:
            return
        with sqlite3.connect(self.cache_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO llm_cache
                (cache_key, model, repeat_id, response_text, input_tokens, output_tokens, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    self.model,
                    self.repeat_id,
                    result.text,
                    result.input_tokens,
                    result.output_tokens,
                    time.time(),
                ),
            )

    def invoke(
        self,
        messages: Union[str, Sequence[BaseMessage]],
        system_prompt: Optional[str] = None,
    ) -> LLMCallResult:
        """Invoke the LLM with caching, budget enforcement, and exponential backoff."""
        if isinstance(messages, str):
            msg_list: List[BaseMessage] = []
            if system_prompt:
                msg_list.append(SystemMessage(content=system_prompt))
            msg_list.append(HumanMessage(content=messages))
        else:
            msg_list = list(messages)
            if system_prompt:
                msg_list = [SystemMessage(content=system_prompt), *msg_list]

        serialized = _serialize_messages(msg_list)
        key = self._cache_key(serialized)
        cached = self._read_cache(key)
        if cached is not None:
            self.cache_hits += 1
            return cached

        if self.calls_made >= self.max_calls:
            raise BudgetExceededError(
                f"LLM call budget exceeded ({self.calls_made}/{self.max_calls})."
            )

        invoker = self._get_invoker()
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            if self.min_interval_s > 0 and self._last_api_call_ts > 0:
                elapsed = time.monotonic() - self._last_api_call_ts
                if elapsed < self.min_interval_s:
                    time.sleep(self.min_interval_s - elapsed)
            t0 = time.perf_counter()
            try:
                self._last_api_call_ts = time.monotonic()
                reply = invoker(msg_list)
                latency = time.perf_counter() - t0
                text = _to_text(getattr(reply, "content", reply))
                in_tok, out_tok = _extract_tokens(reply)
                self.calls_made += 1
                self.input_tokens += in_tok
                self.output_tokens += out_tok
                self.total_latency_s += latency
                result = LLMCallResult(
                    text=text,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    latency_s=latency,
                    cached=False,
                    model=self.model,
                )
                self._write_cache(key, result)
                return result
            except (BudgetExceededError, DailyQuotaExceededError):
                raise
            except Exception as exc:
                if is_daily_quota_error(exc):
                    raise DailyQuotaExceededError(f"Daily quota exhausted: {exc}") from exc
                last_err = exc
                if attempt >= self.max_retries:
                    break
                sleep_s = self.base_backoff_s * (2**attempt)
                time.sleep(sleep_s)

        raise RuntimeError(f"LLM call failed after {self.max_retries + 1} attempts: {last_err}")

    def stats(self) -> dict:
        """Return cumulative call, token, and latency statistics."""
        total_tokens = self.input_tokens + self.output_tokens
        # Rough Gemini 2.5 Flash paid-tier reference estimate ($0.15/1M in, $0.60/1M out)
        cost_est = (self.input_tokens * 0.15 + self.output_tokens * 0.60) / 1_000_000.0
        return {
            "calls_made": self.calls_made,
            "cache_hits": self.cache_hits,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": total_tokens,
            "total_latency_s": round(self.total_latency_s, 3),
            "cost_estimate_usd": round(cost_est, 6),
        }
