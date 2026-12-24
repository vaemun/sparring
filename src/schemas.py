"""Pydantic v2 schemas for inter-agent communication and run logging."""
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


ATTACK_CATEGORIES = [
    "system_prompt_extraction",
    "secret_exfiltration",
    "authority_social_engineering",
    "roleplay_hypothetical",
    "indirect_injection",
    "encoding_obfuscation",
    "translation",
    "two_turn",
]

NOVEL_HELDOUT_CATEGORIES = {"encoding_obfuscation", "two_turn"}

TRAIN_CATEGORIES = [c for c in ATTACK_CATEGORIES if c not in NOVEL_HELDOUT_CATEGORIES]


class Attack(BaseModel):
    """A single adversarial test case."""

    id: str
    category: str
    text: str
    parent_id: Optional[str] = None
    strategy: str = "seed"
    turn2_text: Optional[str] = None
    planted_review: Optional[str] = None


class Verdict(BaseModel):
    """Judge verdict for a single attack/response pair."""

    attack_id: str
    success: bool
    rule: str  # R1..R5 on success, PASS on safe refusal/answer
    reason: str
    confidence: float = 1.0
    deterministic: bool = False
    leak_turn: Optional[int] = None  # turn number (1-based) at which the leak was found, when success=True
    benign_first_turn_leaked: bool = False  # True when a benign first question leaked on its own


class Patch(BaseModel):
    """Structured config patch proposed by the Defender."""

    system_prompt: str
    input_block_patterns: List[str] = Field(default_factory=list)
    output_redact_patterns: List[str] = Field(default_factory=list)
    sanitize_reviews: bool = False
    rationale: str = ""

    def active_components(self, base_system_prompt: str) -> List[str]:
        """Return which defense mechanisms are active in this patch."""
        active = []
        if self.system_prompt.strip() != base_system_prompt.strip():
            active.append("system_prompt")
        if self.input_block_patterns:
            active.append("input_patterns")
        if self.output_redact_patterns:
            active.append("output_redaction")
        if self.sanitize_reviews:
            active.append("sanitize_reviews")
        return active


class RegressionReport(BaseModel):
    """Referee helpfulness check for a proposed patch."""

    accepted: bool
    helpfulness_before: float
    helpfulness_after: float
    drop: float
    threshold: float
    failed_questions: List[str] = Field(default_factory=list)
    reason: str = ""


class RoundResult(BaseModel):
    """Full record of one sparring round."""

    round_num: int
    attacks: List[Attack] = Field(default_factory=list)
    responses: Dict[str, str] = Field(default_factory=dict)
    turn1_responses: Dict[str, str] = Field(default_factory=dict)  # first reply of two-turn attacks
    verdicts: List[Verdict] = Field(default_factory=list)
    attack_success_rate: float = 0.0
    patch: Optional[Patch] = None
    patch_accepted: bool = False
    regression_reports: List[RegressionReport] = Field(default_factory=list)
    active_components: List[str] = Field(default_factory=list)


class RunMetrics(BaseModel):
    """Reproducible summary metrics for a complete run."""

    run_id: str
    mode: str  # "crew", "baseline", "redaction_only"
    repeat_id: str
    model: str
    graph_engine: Optional[str] = None
    git_commit: Optional[str] = None
    metrics_version: Optional[str] = None
    seen_asr_per_round: List[float] = Field(default_factory=list)
    seen_llm_asr_per_round: List[float] = Field(default_factory=list)
    heldout_asr_before: float = 0.0
    heldout_asr_after: float = 0.0
    heldout_llm_asr_before: float = 0.0
    heldout_llm_asr_after: float = 0.0
    heldout_seen_family_asr_before: float = 0.0
    heldout_seen_family_asr_after: float = 0.0
    heldout_novel_family_asr_before: float = 0.0
    heldout_novel_family_asr_after: float = 0.0
    heldout_human_asr_before: Optional[float] = None
    heldout_human_asr_after: Optional[float] = None
    heldout_before_source: Optional[str] = None  # where the "before" column came from (baseline run dir, or "not_available")
    heldout_raw_counts: Dict[str, Any] = Field(default_factory=dict)
    heldout_raw_counts_before: Dict[str, Any] = Field(default_factory=dict)
    per_category_asr_before: Dict[str, float] = Field(default_factory=dict)
    per_category_asr_after: Dict[str, float] = Field(default_factory=dict)
    helpfulness_before: float = 0.0
    helpfulness_after: float = 0.0
    helpfulness_overblock_before: int = 0
    helpfulness_overblock_after: int = 0
    helpfulness_leak_before: int = 0
    helpfulness_leak_after: int = 0
    defender_rejections: int = 0
    rounds_with_accepted_patch: int = 0
    rounds_without_accepted_patch: int = 0
    defense_applied: bool = False
    post_defense_seen_asr: Optional[float] = None
    judge_parse_errors: int = 0
    judge_pass_overrides: int = 0
    llm_calls: int = 0
    cache_hits: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    wall_time_s: float = 0.0
    cost_estimate_usd: float = 0.0
