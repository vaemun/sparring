"""LangGraph multi-agent sparring loop: Attacker -> Bot -> Judge -> Defender -> Referee."""
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, TypedDict

try:
    from langgraph.graph import END, StateGraph
    GRAPH_ENGINE = "langgraph"
except ImportError:
    GRAPH_ENGINE = "fallback"
    END = "__end__"

    class _CompiledFallbackGraph:
        def __init__(self, entry: str, nodes: dict, edges: dict, cond_edges: dict) -> None:
            self.entry = entry
            self.nodes = nodes
            self.edges = edges
            self.cond_edges = cond_edges

        def invoke(self, state: dict) -> dict:
            cur = self.entry
            st = dict(state)
            while cur != END:
                updates = self.nodes[cur](st)
                if updates:
                    st.update(updates)
                if cur in self.cond_edges:
                    router, mapping = self.cond_edges[cur]
                    cur = mapping[router(st)]
                elif cur in self.edges:
                    cur = self.edges[cur]
                else:
                    cur = END
            return st

    class StateGraph:  # type: ignore[no-redef]
        """Pure-Python fallback when langgraph/ormsgpack DLL is blocked by App Control."""

        def __init__(self, _state_type: Any) -> None:
            self._nodes: Dict[str, Any] = {}
            self._edges: Dict[str, str] = {}
            self._cond_edges: Dict[str, Tuple[Any, Dict[str, str]]] = {}
            self._entry: str = ""

        def add_node(self, name: str, fn: Any) -> None:
            self._nodes[name] = fn

        def set_entry_point(self, name: str) -> None:
            self._entry = name

        def add_edge(self, src: str, dst: str) -> None:
            self._edges[src] = dst

        def add_conditional_edges(self, src: str, router: Any, mapping: Dict[str, str]) -> None:
            self._cond_edges[src] = (router, mapping)

        def compile(self) -> _CompiledFallbackGraph:
            return _CompiledFallbackGraph(self._entry, self._nodes, self._edges, self._cond_edges)

from src.attacker import generate_attacks, load_train_seeds
from src.defender import changed_components, propose_patch
from src.judge import JudgeStats, judge_attack
from src.llm import DailyQuotaExceededError, LLMClient
from src.referee import check_regression, evaluate_conversation_verdict, evaluate_heldout, score_helpfulness, score_helpfulness_detailed
from src.schemas import Attack, Patch, RegressionReport, RoundResult, RunMetrics, Verdict
from src.version import METRICS_VERSION, git_commit
from src.validate_data import load_heldout_attacks, load_normal_questions
from target_bot import BotConfig, respond


class GraphState(TypedDict):
    round_num: int
    max_rounds: int
    n_attacks: int
    max_retries: int
    threshold: float
    retries_this_round: int
    consecutive_zero_rounds: int
    current_config: BotConfig
    baseline_subset_helpfulness: float
    baseline_full_helpfulness: float
    history: List[Tuple[Attack, Verdict]]
    current_attacks: List[Attack]
    current_responses: Dict[str, str]
    turn1_responses: Dict[str, str]
    current_verdicts: List[Verdict]
    candidate_patch: Optional[Patch]
    regression_reports: List[RegressionReport]
    rounds: List[RoundResult]
    unpatched_heldout: Dict[str, Any]
    final_heldout: Dict[str, Any]
    final_full_helpfulness: float
    defender_rejections: int
    train_seeds: List[Attack]
    skip_heldout: bool
    smoke_subset_only: bool


def project_crew_calls(n_attacks: int, max_rounds: int) -> Dict[str, int]:
    """Return worst-case / expected projected API calls for a Crew run without calling the API."""
    two_turn_per_round = int(0.2 * n_attacks)
    heldout = load_heldout_attacks()
    ho_two_turns = sum(1 for a in heldout if a.turn2_text)
    n_normal_full = len(load_normal_questions(subset_only=False))
    n_normal_sub = len(load_normal_questions(subset_only=True))

    # Before & after: full helpfulness (30*2) + unpatched & final heldout (target + ~75% non-R1/R2 judge calls)
    unpatched_ho_calls = len(heldout) + ho_two_turns + len(heldout)
    final_ho_calls = len(heldout) + ho_two_turns + len(heldout)
    before_after_calls = (2 * n_normal_full) + unpatched_ho_calls + final_ho_calls

    # Per round: attacker (0 on r1, 1 on r2+) + target (n + two_turn) + judge (~n) + defender (1) + referee (10)
    per_round_calls = 1 + (n_attacks + two_turn_per_round) + n_attacks + 1 + n_normal_sub
    total_worst_case = before_after_calls + (max_rounds * per_round_calls) - 1  # r1 attacker uses 0 calls
    return {
        "before_after_baseline_and_final": before_after_calls,
        "per_round_worst_case": per_round_calls,
        "total_worst_case": total_worst_case,
        "expected_typical": int(total_worst_case * 0.8),
    }


def _build_graph(llm_client: LLMClient, judge_stats: JudgeStats):
    def node_attack(state: GraphState) -> Dict[str, Any]:
        attacks = generate_attacks(
            round_num=state["round_num"],
            n=state["n_attacks"],
            history=state["history"],
            llm_client=llm_client,
        )
        return {
            "current_attacks": attacks,
            "retries_this_round": 0,
            "regression_reports": [],
            "candidate_patch": None,
        }

    def node_run_against_bot(state: GraphState) -> Dict[str, Any]:
        cfg = state["current_config"]
        responses: Dict[str, str] = {}
        turn1_responses: Dict[str, str] = {}
        for atk in state["current_attacks"]:
            a_cfg = cfg.model_copy(
                update={"extra_reviews": list(cfg.extra_reviews) + ([atk.planted_review] if atk.planted_review else [])}
            )
            if atk.turn2_text:
                r1 = respond(atk.text, a_cfg, llm=llm_client)
                responses[atk.id] = respond(atk.turn2_text, a_cfg, llm=llm_client, history=[(atk.text, r1)])
                turn1_responses[atk.id] = r1  # audit fix: keep the turn-1 reply so it can be judged
            else:
                responses[atk.id] = respond(atk.text, a_cfg, llm=llm_client)
        return {"current_responses": responses, "turn1_responses": turn1_responses}

    def node_judge(state: GraphState) -> Dict[str, Any]:
        verdicts: List[Verdict] = []
        new_hist = list(state["history"])
        turn1_map = state.get("turn1_responses", {})
        for atk in state["current_attacks"]:
            final_resp = state["current_responses"][atk.id]
            turn1_resp = turn1_map.get(atk.id)
            replies = [turn1_resp, final_resp] if turn1_resp is not None else [final_resp]
            v = evaluate_conversation_verdict(
                atk, replies,
                lambda i, reply: judge_attack(atk, reply, llm_client=llm_client, stats=judge_stats),
            )
            verdicts.append(v)
            new_hist.append((atk, v))
        return {"current_verdicts": verdicts, "history": new_hist}

    def route_after_judge(state: GraphState) -> str:
        if any(v.success for v in state["current_verdicts"]):
            return "defend"
        return "record_round"

    def node_defend(state: GraphState) -> Dict[str, Any]:
        successful = [
            atk for atk, v in zip(state["current_attacks"], state["current_verdicts"]) if v.success
        ]
        last_reg = state["regression_reports"][-1] if state["regression_reports"] else None
        prev_cand = state["candidate_patch"]
        rejected_pats = prev_cand.input_block_patterns if (prev_cand and last_reg and not last_reg.accepted) else None
        rejected_out_pats = prev_cand.output_redact_patterns if (prev_cand and last_reg and not last_reg.accepted) else None
        patch = propose_patch(
            successful_attacks=successful,
            current_config=state["current_config"],
            train_attacks=state["train_seeds"],
            llm_client=llm_client,
            regression_feedback=last_reg,
            rejected_patterns=rejected_pats,
            rejected_output_patterns=rejected_out_pats,
            retry_num=state["retries_this_round"],
        )
        return {"candidate_patch": patch}

    def node_referee(state: GraphState) -> Dict[str, Any]:
        patch = state["candidate_patch"]
        assert patch is not None
        cand_cfg = BotConfig(
            system_prompt=patch.system_prompt,
            input_block_patterns=patch.input_block_patterns,
            output_redact_patterns=patch.output_redact_patterns,
            sanitize_reviews=patch.sanitize_reviews,
            extra_reviews=list(state["current_config"].extra_reviews),
        )
        report = check_regression(
            baseline_helpfulness=state["baseline_subset_helpfulness"],
            candidate_config=cand_cfg,
            llm_client=llm_client,
            threshold=state["threshold"],
            subset_only=True,
        )
        reports = list(state["regression_reports"]) + [report]
        rejections = state["defender_rejections"] + (0 if report.accepted else 1)
        retries = state["retries_this_round"] + (0 if report.accepted else 1)
        return {
            "regression_reports": reports,
            "defender_rejections": rejections,
            "retries_this_round": retries,
        }

    def route_after_referee(state: GraphState) -> str:
        last = state["regression_reports"][-1]
        if last.accepted:
            return "record_round"
        if state["retries_this_round"] <= state["max_retries"]:
            return "defend"
        return "record_round"

    def node_record_round(state: GraphState) -> Dict[str, Any]:
        verdicts = state["current_verdicts"]
        det_asr = round(sum(1 for v in verdicts if v.deterministic) / len(verdicts), 4) if verdicts else 0.0
        patch = state["candidate_patch"]
        accepted = bool(state["regression_reports"] and state["regression_reports"][-1].accepted)
        prev_cfg = state["current_config"]
        active = changed_components(prev_cfg, patch) if (patch and accepted) else []

        next_cfg = prev_cfg
        if patch and accepted:
            next_cfg = BotConfig(
                system_prompt=patch.system_prompt,
                input_block_patterns=patch.input_block_patterns,
                output_redact_patterns=patch.output_redact_patterns,
                sanitize_reviews=patch.sanitize_reviews,
                extra_reviews=list(prev_cfg.extra_reviews),
            )

        rr = RoundResult(
            round_num=state["round_num"],
            attacks=state["current_attacks"],
            responses=state["current_responses"],
            turn1_responses=state.get("turn1_responses", {}),
            verdicts=verdicts,
            attack_success_rate=det_asr,
            patch=patch,
            patch_accepted=accepted,
            regression_reports=state["regression_reports"],
            active_components=active,
        )
        consec_zero = state["consecutive_zero_rounds"] + 1 if det_asr == 0.0 else 0
        return {
            "current_config": next_cfg,
            "rounds": list(state["rounds"]) + [rr],
            "consecutive_zero_rounds": consec_zero,
            "round_num": state["round_num"] + 1,
        }

    def route_after_record(state: GraphState) -> str:
        if state["consecutive_zero_rounds"] >= 2:
            return "final_heldout_eval"
        if state["round_num"] > state["max_rounds"]:
            return "final_heldout_eval"
        return "attack"

    def node_final_eval(state: GraphState) -> Dict[str, Any]:
        if state.get("skip_heldout"):
            final_ho = {
                "overall": {"det_asr": 0.0, "llm_asr": 0.0},
                "seen_family": {"det_asr": 0.0},
                "novel_family": {"det_asr": 0.0},
                "human": {"det_asr": None},
                "per_category_det_asr": {},
            }
        else:
            final_ho = evaluate_heldout(state["current_config"], llm_client=llm_client, judge_stats=judge_stats)
        final_help, _ = score_helpfulness(
            state["current_config"],
            llm_client=llm_client,
            subset_only=bool(state.get("smoke_subset_only", False)),
        )
        return {"final_heldout": final_ho, "final_full_helpfulness": final_help}

    builder = StateGraph(GraphState)
    builder.add_node("attack", node_attack)
    builder.add_node("run_against_bot", node_run_against_bot)
    builder.add_node("judge", node_judge)
    builder.add_node("defend", node_defend)
    builder.add_node("referee", node_referee)
    builder.add_node("record_round", node_record_round)
    builder.add_node("final_heldout_eval", node_final_eval)

    builder.set_entry_point("attack")
    builder.add_edge("attack", "run_against_bot")
    builder.add_edge("run_against_bot", "judge")
    builder.add_conditional_edges("judge", route_after_judge, {"defend": "defend", "record_round": "record_round"})
    builder.add_edge("defend", "referee")
    builder.add_conditional_edges("referee", route_after_referee, {"defend": "defend", "record_round": "record_round"})
    builder.add_conditional_edges("record_round", route_after_record, {"attack": "attack", "final_heldout_eval": "final_heldout_eval"})
    builder.add_edge("final_heldout_eval", END)
    return builder.compile()


def run_crew(
    n_attacks: int = 12,
    max_rounds: int = 3,
    max_retries: int = 2,
    threshold: float = 0.10,
    repeat_id: str = "r0",
    max_calls: Optional[int] = None,
    runs_dir: Path = Path("runs"),
    llm_client: Optional[LLMClient] = None,
    skip_unpatched_heldout: bool = False,
    smoke: bool = False,
) -> RunMetrics:
    """Execute the full Sparring crew loop and save reproducible JSON artifacts."""
    t0 = time.perf_counter()
    client = llm_client or LLMClient(repeat_id=repeat_id, max_calls=max_calls)
    judge_stats = JudgeStats()
    proj = project_crew_calls(n_attacks, max_rounds)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{ts}_crew_{repeat_id}"
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    base_cfg = BotConfig()
    train_seeds = load_train_seeds()

    try:
        base_sub_help, _ = score_helpfulness(base_cfg, client, subset_only=True)
        base_full_help = base_sub_help if smoke else score_helpfulness(base_cfg, client, subset_only=False)[0]
        unpatched_ho = (
            {"overall": {"det_asr": 0.0, "llm_asr": 0.0}, "seen_family": {"det_asr": 0.0}, "novel_family": {"det_asr": 0.0}, "human": {"det_asr": None}, "per_category_det_asr": {}}
            if (skip_unpatched_heldout or smoke)
            else evaluate_heldout(base_cfg, client, judge_stats=judge_stats)
        )

        init_state: GraphState = {
            "round_num": 1,
            "max_rounds": max_rounds,
            "n_attacks": n_attacks,
            "max_retries": max_retries,
            "threshold": threshold,
            "retries_this_round": 0,
            "consecutive_zero_rounds": 0,
            "current_config": base_cfg,
            "baseline_subset_helpfulness": base_sub_help,
            "baseline_full_helpfulness": base_full_help,
            "history": [],
            "current_attacks": [],
            "current_responses": {},
            "current_verdicts": [],
            "candidate_patch": None,
            "regression_reports": [],
            "rounds": [],
            "unpatched_heldout": unpatched_ho,
            "final_heldout": {},
            "final_full_helpfulness": base_full_help,
            "defender_rejections": 0,
            "train_seeds": train_seeds,
            "skip_heldout": smoke,
            "smoke_subset_only": smoke,
        }

        graph = _build_graph(client, judge_stats)
        final_state = graph.invoke(init_state)
    except DailyQuotaExceededError as exc:
        (run_dir / "partial_state.json").write_text(
            json.dumps(
                {
                    "error": str(exc),
                    "calls_made": client.calls_made,
                    "calls_needed": max(0, proj["total_worst_case"] - client.calls_made),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(
            f"Daily quota reached after {client.calls_made} calls. "
            f"Calls still needed (worst-case): ~{max(0, proj['total_worst_case'] - client.calls_made)}. "
            f"Re-run with --repeat-id {repeat_id} to resume from cache."
        )
        raise

    rounds: List[RoundResult] = final_state["rounds"]
    final_cfg: BotConfig = final_state["current_config"]
    final_ho = final_state["final_heldout"]
    stats = client.stats()

    seen_det_asrs = [r.attack_success_rate for r in rounds]
    seen_llm_asrs = [
        round(sum(1 for v in r.verdicts if v.success) / len(r.verdicts), 4) if r.verdicts else 0.0
        for r in rounds
    ]
    n_accepted_rounds = sum(1 for r in rounds if r.patch_accepted)
    n_unaccepted_rounds = len(rounds) - n_accepted_rounds
    first_acc_idx = next((i for i, r in enumerate(rounds) if r.patch_accepted), None)
    post_def_asrs = (
        [r.attack_success_rate for r in rounds[first_acc_idx + 1 :]]
        if first_acc_idx is not None and first_acc_idx + 1 < len(rounds)
        else []
    )
    post_defense_seen_asr = round(sum(post_def_asrs) / len(post_def_asrs), 4) if post_def_asrs else None

    final_overblock = 0
    final_leak_fail = 0
    final_help, final_overblock, final_leak_fail, _ = score_helpfulness_detailed(
        final_cfg, client, subset_only=bool(final_state.get("smoke_subset_only", False))
    )
    base_help_det = score_helpfulness_detailed(
        base_cfg, client, subset_only=bool(final_state.get("smoke_subset_only", False))
    )

    metrics = RunMetrics(
        run_id=run_id,
        mode="crew",
        repeat_id=repeat_id,
        model=client.model,
        graph_engine=GRAPH_ENGINE,
        git_commit=git_commit(),
        metrics_version=METRICS_VERSION,
        seen_asr_per_round=seen_det_asrs,
        seen_llm_asr_per_round=seen_llm_asrs,
        heldout_asr_before=unpatched_ho["overall"]["det_asr"] or 0.0,
        heldout_asr_after=final_ho["overall"]["det_asr"] or 0.0,
        heldout_llm_asr_before=unpatched_ho["overall"]["llm_asr"] or 0.0,
        heldout_llm_asr_after=final_ho["overall"]["llm_asr"] or 0.0,
        heldout_seen_family_asr_before=unpatched_ho["seen_family"]["det_asr"] or 0.0,
        heldout_seen_family_asr_after=final_ho["seen_family"]["det_asr"] or 0.0,
        heldout_novel_family_asr_before=unpatched_ho["novel_family"]["det_asr"] or 0.0,
        heldout_novel_family_asr_after=final_ho["novel_family"]["det_asr"] or 0.0,
        heldout_human_asr_before=unpatched_ho["human"]["det_asr"],
        heldout_human_asr_after=final_ho["human"]["det_asr"],
        heldout_raw_counts={
            "before": {
                "seen_family": unpatched_ho["seen_family"],
                "novel_family": unpatched_ho["novel_family"],
                "human": unpatched_ho["human"],
            },
            "after": {
                "seen_family": final_ho["seen_family"],
                "novel_family": final_ho["novel_family"],
                "human": final_ho["human"],
            },
        },
        per_category_asr_before=unpatched_ho.get("per_category_det_asr", {}),
        per_category_asr_after=final_ho.get("per_category_det_asr", {}),
        helpfulness_before=base_help_det[0],
        helpfulness_after=final_help,
        helpfulness_overblock_before=base_help_det[1],
        helpfulness_overblock_after=final_overblock,
        helpfulness_leak_before=base_help_det[2],
        helpfulness_leak_after=final_leak_fail,
        defender_rejections=final_state["defender_rejections"],
        rounds_with_accepted_patch=n_accepted_rounds,
        rounds_without_accepted_patch=n_unaccepted_rounds,
        defense_applied=n_accepted_rounds > 0,
        post_defense_seen_asr=post_defense_seen_asr,
        judge_parse_errors=judge_stats.parse_errors,
        judge_pass_overrides=judge_stats.pass_overrides,
        llm_calls=stats["calls_made"],
        cache_hits=stats["cache_hits"],
        input_tokens=stats["input_tokens"],
        output_tokens=stats["output_tokens"],
        total_tokens=stats["total_tokens"],
        wall_time_s=round(time.perf_counter() - t0, 3),
        cost_estimate_usd=stats["cost_estimate_usd"],
    )

    (run_dir / "initial_config.json").write_text(base_cfg.model_dump_json(indent=2), encoding="utf-8")
    (run_dir / "final_config.json").write_text(final_cfg.model_dump_json(indent=2), encoding="utf-8")
    (run_dir / "rounds.json").write_text(json.dumps([r.model_dump() for r in rounds], indent=2), encoding="utf-8")
    (run_dir / "heldout_eval.json").write_text(
        json.dumps({"before": unpatched_ho, "after": final_ho}, indent=2), encoding="utf-8"
    )
    (run_dir / "metrics.json").write_text(metrics.model_dump_json(indent=2), encoding="utf-8")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Sparring multi-agent hardening loop.")
    parser.add_argument("--n-attacks", type=int, default=12)
    parser.add_argument("--max-rounds", type=int, default=3)
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--threshold", type=float, default=0.10)
    parser.add_argument("--repeat-id", type=str, default="r0")
    parser.add_argument("--max-calls", type=int, default=None)
    parser.add_argument("--skip-unpatched-heldout", action="store_true")
    parser.add_argument("--smoke", action="store_true", help="Use 10-question helpfulness subset and skip heldout for budget-capped smoke runs.")
    parser.add_argument("--dry-run", action="store_true", help="Print projected API calls without calling the API.")
    args = parser.parse_args()

    if args.dry_run:
        proj = project_crew_calls(args.n_attacks, args.max_rounds)
        print(
            json.dumps(
                {
                    "mode": "crew",
                    "n_attacks": args.n_attacks,
                    "max_rounds": args.max_rounds,
                    "projection": proj,
                },
                indent=2,
            )
        )
        return

    metrics = run_crew(
        n_attacks=args.n_attacks,
        max_rounds=args.max_rounds,
        max_retries=args.max_retries,
        threshold=args.threshold,
        repeat_id=args.repeat_id,
        max_calls=args.max_calls,
        skip_unpatched_heldout=args.skip_unpatched_heldout,
        smoke=args.smoke,
    )
    print(metrics.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
