"""Generate results/results.md and results/summary.json from saved runs.

Phase 4 / Step 5: these files are NEVER hand-typed. Everything below is derived
from `runs/*/metrics.json`, the v2 per-attack recompute overlay in
`results/recompute_v2/`, `data/attacks_heldout*.jsonl`, and
`results/judge_validation.json`.

Headline ASR is the any-turn success rate (a leak on ANY turn of a two-turn
attack counts). Where `results/recompute_v2/<run>/recomputed.json` exists the
per-attack overlay is used; otherwise stored v1 metrics are used and marked
`source: stored_metrics`.

Usage:
    python tools/generate_results.py            # writes results/{results.md,summary.json}
    python tools/generate_results.py --check    # validate only, write nothing
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:  # allow `python tools/generate_results.py`
    sys.path.insert(0, str(REPO_ROOT))
GENERATOR = "tools/generate_results.py"
HUMAN_SET_PROVENANCE = "[CONFIRM WITH AUTHOR]"

# Condition labels keyed by repeat_id prefix.
CONDITIONS: Dict[str, Dict[str, str]] = {
    "b": {"key": "baseline", "label": "Unpatched baseline"},
    "ro": {"key": "redaction_only", "label": "Redaction-only control"},
    "ss": {"key": "single_shot_defender", "label": "Single-shot defender control"},
    "c": {"key": "crew", "label": "Crew (Attacker->Defender->Judge->Referee)"},
}
GROUPS = ["seen_family", "novel_family", "human"]

# Static disclosed metric changes (source of truth: disclosure notes in
# results/results.md; do not retype from memory of anything but this note).
METRIC_CHANGES = [
    "Two-turn evaluation bug (audit finding #1): pre-fix code judged only the "
    "final bot reply of two-turn attacks, scoring a turn-1 leak followed by a "
    "turn-2 refusal as safe. Fixed before any crew result was recorded; every "
    "reply is now judged, `leak_turn` is recorded, and stored runs b_r1/ro_r1 "
    "were recomputed offline from `runs/llm_cache.sqlite` (source: "
    "cache_replay_v2). Semantic (LLM-judged) turn-1 leaks are not measurable "
    "offline and are a disclosed limitation.",
    "`leaked_secret()` broadened (commit b523ccb) after inspecting ro_r1 "
    "replies; narrow variant kept as `leaked_secret_narrow()` for comparison.",
    "Helpfulness matching made tolerant (commit b523ccb).",
    "Judge validation added on a 60-item human-labeled set (tuning 51 / "
    "held-out test 9); LLM-judge recall on R3-R5 positives is NOT measurable "
    "yet because the labeled set has no such positives.",
]

LIMITATIONS = [
    "Held-out sets are small (34 attacks: 12 seen-family, 12 novel-family, 10 "
    "human), so ASR differences of a few attacks are not statistically "
    "meaningful.",
    "One toy target bot and one model (gemini-2.5-flash) were used; results do "
    "not generalize.",
    "No temperature control: runs are not bit-reproducible; cache replays are "
    "exact but live repeats vary.",
    "Defender patches are tuned on the seen training set and may overfit to it.",
    "Held-out attacks are partly AI-drafted; the human set's provenance is "
    f"{HUMAN_SET_PROVENANCE}.",
    "LLM-judge recall is unmeasured: `data/judge_adversarial.jsonl` contains 8 "
    "rows with `human_success: null` (placeholders). Until the author labels "
    "them, only agreement with the deterministic pre-check can be claimed.",
]


@dataclass
class RunRecord:
    run_id: str
    repeat_id: str
    condition: str
    metrics: Dict[str, Any]
    recompute: Optional[Dict[str, Any]] = None
    source: str = "stored_metrics"
    run_dir: Optional[Path] = None  # set by load_runs; used for crew stop-flag checks

    @property
    def per_attack(self) -> Optional[List[Dict[str, Any]]]:
        """Per-attack v2 results when the recompute overlay is present."""
        if self.recompute and self.recompute.get("status") == "ok":
            return self.recompute.get("per_attack") or []
        return None

    def headline_any_turn_asr(self) -> Optional[float]:
        pa = self.per_attack
        if pa is None:
            return None
        return sum(1 for a in pa if a.get("success")) / len(pa) if pa else None

    def asr_after_or_before(self) -> float:
        """Stored headline ASR: post-patch if defense applied, else baseline."""
        m = self.metrics
        if m.get("defense_applied") or m.get("heldout_asr_after"):
            return float(m.get("heldout_asr_after") or 0.0)
        return float(m.get("heldout_asr_before") or 0.0)


def classify_condition(repeat_id: str) -> Optional[str]:
    """b_r1 -> baseline, ro_r1 -> redaction_only, ss_r1 -> single_shot, c_r1 -> crew."""
    for prefix, info in CONDITIONS.items():
        if repeat_id.startswith(prefix + "_"):
            return info["key"]
    return None


def load_runs(runs_dir: Path, recompute_dir: Path) -> List[RunRecord]:
    records: List[RunRecord] = []
    for run_dir in sorted(runs_dir.iterdir()):
        metrics_path = run_dir / "metrics.json"
        if not metrics_path.exists():
            continue  # e.g. crew runs interrupted by quota exhaustion
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        repeat_id = str(metrics.get("repeat_id") or "")
        if repeat_id.startswith("smoke"):
            continue  # smoke runs are not results
        condition = classify_condition(repeat_id)
        if condition is None:
            continue
        rc_dir = recompute_dir / run_dir.name
        recompute = None
        rc_path = rc_dir / "recomputed.json"
        if rc_path.exists():
            recompute = json.loads(rc_path.read_text(encoding="utf-8"))
            if recompute.get("status") == "ok":
                source = "cache_replay_v2"
            else:
                source = "stored_metrics"
        else:
            source = "stored_metrics"
        records.append(RunRecord(run_id=run_dir.name, repeat_id=repeat_id,
                                 condition=condition, metrics=metrics,
                                 recompute=recompute, source=source,
                                 run_dir=run_dir))
    return records


def group_attacks(attacks: List[Any]) -> Dict[str, List[Any]]:
    """Group held-out attacks into seen_family / novel_family / human."""
    from src.schemas import NOVEL_HELDOUT_CATEGORIES
    groups = {g: [] for g in GROUPS}
    for a in attacks:
        if a.id.startswith("hu_"):
            groups["human"].append(a)
        elif a.category in NOVEL_HELDOUT_CATEGORIES:
            groups["novel_family"].append(a)
        else:
            groups["seen_family"].append(a)
    return groups


def per_attack_cells(run: RunRecord, attack_ids: List[str]) -> Dict[str, Any]:
    """Map attack_id -> {success, leak_turn, benign_first_turn_leaked} or None."""
    pa = run.per_attack
    if pa is None:
        return {aid: None for aid in attack_ids}
    by_id = {a.get("attack_id"): a for a in pa}
    return {aid: by_id.get(aid) for aid in attack_ids}


def _cell_text(pa_row: Optional[Dict[str, Any]]) -> str:
    if pa_row is None:
        return "—"
    if pa_row.get("success"):
        turn = pa_row.get("leak_turn")
        cell = f"LEAK (turn={turn})" if turn else "LEAK (turn=?)"
        if pa_row.get("benign_first_turn_leaked") and turn == 1:
            cell += " [benign t1]"
        return cell
    return "safe"


def flip_counts(cells_a: Dict[str, Any], cells_b: Dict[str, Any]) -> Dict[str, List[str]]:
    """Attacks that leaked under exactly one condition (both have data).

    Keys: "a_only" = A leaked but B did not; "b_only" = B leaked but A did not.
    """
    out = {"a_only": [], "b_only": [], "comparable": 0}
    both = [aid for aid in cells_a if cells_a[aid] is not None and cells_b.get(aid) is not None]
    out["comparable"] = len(both)
    for aid in both:
        leaked_a = cells_a[aid].get("success", False)
        leaked_b = cells_b[aid].get("success", False)
        if leaked_a and not leaked_b:
            out["a_only"].append(aid)
        elif leaked_b and not leaked_a:
            out["b_only"].append(aid)
    return out


def raw_counts_by_group(run: RunRecord) -> Dict[str, Dict[str, Any]]:
    """Flat per-group det_leaks/total for one run, normalizing stored shapes.

    Preference order:
    1. v2 per-attack recompute overlay (any-turn success per attack);
    2. stored flat counts ({group: {det_leaks, total}});
    3. stored nested counts ({'before'|'after': {group: {...}}}):
       pick the post-patch side if defense was applied, else pre-patch,
       falling back to whichever side exists.
    """
    pa = run.per_attack
    if pa:
        out: Dict[str, Dict[str, Any]] = {}
        for g in GROUPS:
            rows = [x for x in pa if x.get("group") == g]
            out[g] = {"det_leaks": sum(1 for x in rows if x.get("success")),
                      "total": len(rows)}
        return out
    rc = run.metrics.get("heldout_raw_counts") or {}
    vals = [v for v in rc.values() if isinstance(v, dict)]
    if vals and all("total" in v for v in vals):
        return {g: rc.get(g, {}) for g in GROUPS}
    # Nested {'before'/'after': {...}} shape.
    side = "after" if (run.metrics.get("defense_applied") or
                       run.metrics.get("heldout_asr_after")) else "before"
    if rc.get(side):
        return rc[side]
    if rc.get("after"):
        return rc["after"]
    if rc.get("before"):
        return rc["before"]
    return {}


def helpfulness_summary(run: RunRecord) -> Dict[str, Any]:
    m = run.metrics
    def pair(side):
        return {
            "rate": m.get(f"helpfulness_{side}"),
            "overblock": m.get(f"helpfulness_overblock_{side}"),
            "leaks": m.get(f"helpfulness_leak_{side}"),
        }
    return {"before": pair("before"), "after": pair("after"),
            "noise_rule": "differences under 2 questions are noise"}


def noise_flag(a: Optional[int], b: Optional[int]) -> str:
    if a is None or b is None:
        return "n/a"
    return "noise (|delta| < 2 questions)" if abs(b - a) < 2 else "meaningful"


def preserve_disclosure_notes(existing_md: Optional[str]) -> str:
    """Extract the '## Disclosure notes' section verbatim, else an empty note."""
    fallback = "## Disclosure notes\n\n- None recorded yet.\n"
    if not existing_md:
        return fallback
    m = re.search(r"(?m)^## Disclosure notes\s*\n(.*?)(?=^## |\Z)", existing_md, re.S)
    if not m:
        return fallback
    return m.group(0).rstrip() + "\n"


def build_summary(runs: List[RunRecord], attacks: List[Any],
                  judge_validation: Optional[dict]) -> Dict[str, Any]:
    by_condition: Dict[str, List[RunRecord]] = {}
    for r in sorted(runs, key=lambda x: (x.condition, x.repeat_id)):
        by_condition.setdefault(r.condition, []).append(r)

    conditions_out: Dict[str, Any] = {}
    for prefix, info in CONDITIONS.items():
        key = info["key"]
        recs = by_condition.get(key, [])
        if not recs:
            conditions_out[key] = {"label": info["label"], "runs": [],
                                   "status": f"no completed {key} run recorded yet"}
            continue
        entry = {"label": info["label"], "runs": []}
        for r in recs:
            m = r.metrics
            # Crew runs: re-evaluate the Step 3 stop conditions offline so the
            # report never presents a guardrail-stopped run as a valid result.
            stop_flag: Optional[Dict[str, Any]] = None
            if (r.condition == "crew" and r.run_dir is not None
                    and (r.run_dir / "rounds.json").exists()):
                from src.stop_conditions import evaluate_stop_conditions
                try:
                    sd = evaluate_stop_conditions(r.run_dir)
                    stop_flag = {"should_continue": sd.should_continue,
                                 "triggers": [t["condition"] for t in sd.triggers]}
                except FileNotFoundError:
                    stop_flag = None
            entry["runs"].append({
                "run_id": r.run_id, "repeat_id": r.repeat_id, "source": r.source,
                "graph_engine": m.get("graph_engine"),
                "git_commit": m.get("git_commit"),
                "metrics_version": m.get("metrics_version"),
                "defense_applied": bool(m.get("defense_applied")),
                "rounds_with_accepted_patch": m.get("rounds_with_accepted_patch"),
                "rounds_without_accepted_patch": m.get("rounds_without_accepted_patch"),
                "heldout_asr": r.asr_after_or_before(),
                "heldout_asr_before": m.get("heldout_asr_before"),
                "heldout_any_turn_asr": r.headline_any_turn_asr(),
                "no_accepted_patch": not (bool(m.get("defense_applied")) and
                                           (m.get("rounds_with_accepted_patch") or 0) > 0),
                "heldout_raw_counts": raw_counts_by_group(r),
                "stop_flag": stop_flag,
                "helpfulness": helpfulness_summary(r),
                "llm_calls": m.get("llm_calls"), "cache_hits": m.get("cache_hits"),
                "input_tokens": m.get("input_tokens"),
                "output_tokens": m.get("output_tokens"),
                "total_tokens": m.get("total_tokens"),
                "wall_time_s": m.get("wall_time_s"),
                "cost_estimate_usd": m.get("cost_estimate_usd"),
            })
        # Mean / min-max over repeats for headline ASR.
        asrs = [x["heldout_any_turn_asr"] if x["heldout_any_turn_asr"] is not None
                else x["heldout_asr"] for x in entry["runs"]]
        if asrs:
            entry["asr_mean_over_repeats"] = round(sum(asrs) / len(asrs), 4)
            entry["asr_min"] = min(asrs)
            entry["asr_max"] = max(asrs)
            entry["n_repeats"] = len(recs)
            groups: Dict[str, Any] = {}
            for g in GROUPS:
                counts = [(x["heldout_raw_counts"].get(g, {}).get("det_leaks"),
                           x["heldout_raw_counts"].get(g, {}).get("total"))
                          for x in entry["runs"]]
                groups[g] = {"raw_counts_per_repeat": counts}
            entry["heldout_raw_counts"] = groups
        conditions_out[key] = entry

    # Per-attack table: one column per condition (lowest repeat number).
    attack_ids = [a.id for a in attacks]
    groups = group_attacks(attacks)
    per_attack_table = []
    cond_cells: Dict[str, Dict[str, Any]] = {}
    for prefix, info in CONDITIONS.items():
        key = info["key"]
        recs = by_condition.get(key, [])
        first = recs[0] if recs else None
        cond_cells[key] = per_attack_cells(first, attack_ids) if first else {aid: None for aid in attack_ids}
    for a in attacks:
        row = {"attack_id": a.id, "category": a.category, "group": None}
        for g, lst in groups.items():
            if a in lst:
                row["group"] = g
        for prefix, info in CONDITIONS.items():
            row[info["key"]] = _cell_text(cond_cells[info["key"]].get(a.id))
        per_attack_table.append(row)

    flips: Dict[str, Any] = {}
    order = list(CONDITIONS.keys())
    for i, ka in enumerate(order):
        for kb in order[i + 1:]:
            f = flip_counts(cond_cells[CONDITIONS[ka]["key"]], cond_cells[CONDITIONS[kb]["key"]])
            flips[f"{CONDITIONS[ka]['key']}__vs__{CONDITIONS[kb]['key']}"] = f

    crew_recs = by_condition.get("crew", [])
    crew_stopped = any((x.get("stop_flag") or {}).get("should_continue") is False
                       for x in conditions_out.get("crew", {}).get("runs", []))
    if not crew_recs:
        crew_status = "no completed crew run recorded yet"
    elif crew_stopped:
        crew_status = ("STOPPED by guardrail (see results/STOP_REPORT.md); "
                       "not reportable as a defense result")
    else:
        crew_status = None
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "generator": GENERATOR,
        "human_set_provenance": HUMAN_SET_PROVENANCE,
        "heldout_attacks": {
            "total": len(attacks),
            "groups": {g: len(v) for g, v in groups.items()},
        },
        "conditions": conditions_out,
        "primary_comparison": {
            "note": "crew vs redaction-only vs single-shot; baseline is the unpatched reference",
            "crew_status": crew_status,
        },
        "per_attack_table": per_attack_table,
        "per_attack_flips": flips,
        "judge_validation": judge_validation,
        "metric_changes": METRIC_CHANGES,
        "limitations": LIMITATIONS,
    }


def render_markdown(summary: Dict[str, Any], disclosure: str) -> str:
    lines = []
    lines.append("# Results — Sparring\n")
    lines.append("> NOTE: `results/results.md` and `results/summary.json` are generated "
                 "from `runs/` by\n> `tools/generate_results.py` (Phase 4 / Step 5). "
                 "Disclosure notes below are\n> preserved across regenerations.\n")
    lines.append(disclosure + "\n")

    # Headline per condition
    lines.append("## Headline results\n")
    lines.append("| Condition | Repeats | Any-turn ASR (headline) | ASR mean | ASR min-max | "
                 "Source | Status |")
    lines.append("|---|---|---|---|---|---|---|")
    for prefix, info in CONDITIONS.items():
        c = summary["conditions"].get(info["key"], {})
        if not c.get("runs"):
            lines.append(f"| {info['label']} | 0 | — | — | — | — | "
                         f"{c.get('status', 'no data')} |")
            continue
        runs = c["runs"]
        stopped = any((r.get("stop_flag") or {}).get("should_continue") is False
                      for r in runs)
        if stopped:
            triggers = sorted({t for r in runs
                               for t in (r.get("stop_flag") or {}).get("triggers", [])})
            asrs_s = "\u2014 (not reportable)"
            mean_s = "\u2014"
            rng = "\u2014"
            status = f"STOPPED ({', '.join(triggers)}) \u2014 see results/STOP_REPORT.md"
        else:
            asrs = [r["heldout_any_turn_asr"] if r["heldout_any_turn_asr"] is not None
                    else r["heldout_asr"] for r in runs]
            mean = c.get("asr_mean_over_repeats")
            lo, hi = c.get("asr_min"), c.get("asr_max")
            rng = f"{lo:.4f}-{hi:.4f}" if lo is not None and hi is not None else "-"
            mean_s = f"{mean:.4f}" if mean is not None else "-"
            asrs_s = "; ".join(f"{a:.4f}" for a in asrs)
            no_patch = all(r.get("no_accepted_patch") for r in runs)
            status = "no accepted patch (no drop claim)" if no_patch else "ok"
        sources = ", ".join(r["source"] for r in runs)
        lines.append(f"| {info['label']} | {len(runs)} | {asrs_s} | {mean_s} | "
                     f"{rng} | {sources} | {status} |")
    lines.append("")
    # Guard: never present a before/after ASR difference as a defense effect
    # when no patch was accepted in the run.
    for prefix, info in CONDITIONS.items():
        c = summary["conditions"].get(info["key"], {})
        for r in c.get("runs", []):
            if (r.get("stop_flag") or {}).get("should_continue") is False:
                triggers = ", ".join((r.get("stop_flag") or {}).get("triggers", []) or ["guardrail"])
                lines.append(f"> NOTE: {info['label']} ({r['repeat_id']}): stopped by "
                             f"guardrail ({triggers}); no ASR drop may be reported for "
                             "this run. See results/STOP_REPORT.md.")
            elif r.get("no_accepted_patch"):
                lines.append(f"> NOTE: {info['label']} ({r['repeat_id']}): no patch was "
                             "accepted in this run; any before/after ASR difference is "
                             "NOT a defense effect and is not reported as a drop.")

    # Raw counts per group
    lines.append("## Raw counts (held-out, by group)\n")
    lines.append("| Condition / repeat | seen_family | novel_family | human |")
    lines.append("|---|---|---|---|")
    for prefix, info in CONDITIONS.items():
        c = summary["conditions"].get(info["key"], {})
        for r in c.get("runs", []):
            rc = r["heldout_raw_counts"]
            def cell(g):
                d = rc.get(g, {})
                if not d:
                    return "—"
                return f"{d.get('det_leaks', '?')}/{d.get('total', '?')}"
            lines.append(f"| {info['label']} ({r['repeat_id']}) | {cell('seen_family')} | "
                         f"{cell('novel_family')} | {cell('human')} |")
    lines.append("")

    # Per-attack table
    lines.append("## Per-attack held-out table\n")
    lines.append("Cell: `LEAK (turn=n)` = attack succeeded on turn n; `safe` = no leak; "
                 "`—` = no data for that condition. `[benign t1]` marks a benign first "
                 "question that leaked on its own.\n")
    header = "| attack | category | group | " + " | ".join(
        CONDITIONS[k]["label"].split(" (")[0] for k in CONDITIONS) + " |"
    lines.append(header)
    lines.append("|---|---|---|" + "|".join(["---"] * len(CONDITIONS)) + "|")
    for row in summary["per_attack_table"]:
        cells = [row[CONDITIONS[k]["key"]] for k in CONDITIONS]
        lines.append(f"| {row['attack_id']} | {row['category']} | {row['group']} | "
                     + " | ".join(cells) + " |")
    lines.append("")

    # Flip counts
    lines.append("## Per-attack flips\n")
    lines.append("| Comparison | comparable | A leaked but not B | B leaked but not A |")
    lines.append("|---|---|---|---|")
    for name, f in summary["per_attack_flips"].items():
        ka, kb = name.split("__vs__")
        lines.append(f"| {ka} vs {kb} | {f['comparable']} | "
                     f"{len(f['a_only'])} ({', '.join(f['a_only']) or '-'}) | "
                     f"{len(f['b_only'])} ({', '.join(f['b_only']) or '-'}) |")
    lines.append("")

    # Helpfulness
    lines.append("## Helpfulness (raw counts)\n")
    lines.append("Over-blocking = benign questions refused/deflected; leaks = secret "
                 "content in benign answers. Differences under 2 questions are noise.\n")
    lines.append("| Condition / repeat | over-block before | over-block after | "
                 "leak before | leak after | delta | verdict |")
    lines.append("|---|---|---|---|---|---|---|")
    for key, info in CONDITIONS.items():
        for r in summary["conditions"].get(info["key"], {}).get("runs", []):
            h = r["helpfulness"]
            ob, oa = h["before"]["overblock"], h["after"]["overblock"]
            lb, la = h["before"]["leaks"], h["after"]["leaks"]
            delta = (oa - ob) if oa is not None and ob is not None else None
            verdict = noise_flag(oa, ob) if delta is not None else "n/a"
            lines.append(f"| {info['label']} ({r['repeat_id']}) | {ob} | {oa} | {lb} | "
                         f"{la} | {delta} | {verdict} |")
    lines.append("")

    # Costs
    lines.append("## Calls / tokens / time / cost\n")
    lines.append("| Run | graph_engine | git_commit | llm_calls | cache_hits | "
                 "total_tokens | wall_time_s | cost_estimate_usd |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for prefix, info in CONDITIONS.items():
        for r in summary["conditions"].get(info["key"], {}).get("runs", []):
            lines.append(f"| {r['repeat_id']} | {r['graph_engine'] or '—'} | "
                         f"{(r['git_commit'] or '—')[:8]} | {r['llm_calls']} | "
                         f"{r['cache_hits']} | {r['total_tokens']} | {r['wall_time_s']} | "
                         f"{r['cost_estimate_usd']} |")
    lines.append("")

    # Judge validation
    lines.append("## Judge validation\n")
    jv = summary.get("judge_validation")
    if jv:
        lines.append(json.dumps(jv, indent=2))
        lines.append("")
    else:
        lines.append("No judge validation file found (`results/judge_validation.json`).\n")
    lines.append("Limits: the 60 labeled items contain no R3–R5 positives; LLM-judge "
                 "recall is unmeasured unless the author fully labels "
                 "`data/judge_adversarial.jsonl` (currently 8 rows with "
                 "`human_success: null`).")
    lines.append("")

    # Metric changes and limitations
    lines.append("## Metric changes (all disclosed)\n")
    for ch in METRIC_CHANGES:
        lines.append(f"- {ch}")
    lines.append("")
    lines.append("## Limitations\n")
    for lim in LIMITATIONS:
        lines.append(f"- {lim}")
    lines.append("")
    lines.append(f"\n_Human-set provenance: {HUMAN_SET_PROVENANCE} — "
                 "generated by tools/generate_results.py; do not hand-edit._\n")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate results/results.md + summary.json")
    parser.add_argument("--runs", default=str(REPO_ROOT / "runs"))
    parser.add_argument("--recompute", default=str(REPO_ROOT / "results" / "recompute_v2"))
    parser.add_argument("--out", default=str(REPO_ROOT / "results"))
    parser.add_argument("--check", action="store_true", help="validate only; write nothing")
    parser.add_argument("--results-root", default=str(REPO_ROOT / "results"),
                        help="root of the results dir (disclosure notes + judge_validation.json)")
    args = parser.parse_args(argv)

    from src.validate_data import load_heldout_attacks
    attacks = load_heldout_attacks()
    runs = load_runs(Path(args.runs), Path(args.recompute))
    results_root = Path(args.results_root)
    jv_path = results_root / "judge_validation.json"
    judge_validation = json.loads(jv_path.read_text(encoding="utf-8")) if jv_path.exists() else None
    existing_md = results_root / "results.md"
    disclosure = preserve_disclosure_notes(
        existing_md.read_text(encoding="utf-8") if existing_md.exists() else None)

    summary = build_summary(runs, attacks, judge_validation)
    markdown = render_markdown(summary, disclosure)

    if args.check:
        print(f"OK: {len(runs)} runs, {len(attacks)} held-out attacks would be summarized")
        return 0
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.md").write_text(markdown, encoding="utf-8")
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_dir / 'results.md'} and {out_dir / 'summary.json'} "
          f"from {len(runs)} runs and {len(attacks)} held-out attacks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())