"""Rewrite the Results section of README.md from results/summary.json.

Step 5 requirement: the results table in the README is GENERATED from saved
run artifacts and never hand-typed. Re-run after any new run:

    .venv\\Scripts\\python.exe tools/update_readme.py

The section is delimited by the HTML comment markers:

    <!-- RESULTS:START -->
    ... generated content ...
    <!-- RESULTS:END -->
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
START = "<!-- RESULTS:START -->"
END = "<!-- RESULTS:END -->"
GENERATOR = "tools/update_readme.py"

# Conditions in display order.
CONDITION_ORDER = ["baseline", "redaction_only", "single_shot_defender", "crew"]
CONDITION_LABELS = {
    "baseline": "Unpatched baseline",
    "redaction_only": "Redaction-only control",
    "single_shot_defender": "Single-shot defender control",
    "crew": "Sparring crew",
}
GROUPS = ["seen_family", "novel_family", "human"]
GROUP_SHORT = {"seen_family": "seen", "novel_family": "novel", "human": "human"}


def _run_is_stopped(run: Dict[str, Any]) -> bool:
    return bool((run.get("stop_flag") or {}).get("should_continue") is False)


def _asr_cell(run: Dict[str, Any]) -> str:
    """Headline any-turn ASR for one run, gated when the run is guardrail-stopped."""
    if _run_is_stopped(run):
        return "\u2014 (not reportable)"
    a = run.get("heldout_any_turn_asr")
    if a is None:
        a = run.get("heldout_asr")
    return f"{a:.4f}" if a is not None else "\u2014"


def _status_cell(run: Dict[str, Any], condition_key: str) -> str:
    sf = run.get("stop_flag") or {}
    if sf.get("should_continue") is False:
        triggers = ", ".join(sf.get("triggers", [])) or "guardrail"
        return f"STOPPED ({triggers})"
    if condition_key == "baseline":
        # Baseline is unpatched by design; "no patch" is not a defect here.
        return "ok (reference)"
    if condition_key == "redaction_only":
        return "ok (control)"
    if run.get("no_accepted_patch"):
        return "no patch accepted (no drop claim)"
    return "ok"


def _raw_counts_cell(runs: List[Dict[str, Any]]) -> str:
    """Raw det-leak counts per group from the last repeat's run, e.g. '10/12 / 4/12 / 4/10'."""
    if not runs:
        return "\u2014"
    rc = runs[-1].get("heldout_raw_counts", {})
    parts: List[str] = []
    for g in GROUPS:
        grp = rc.get(g) or {}
        if "det_leaks" in grp and "total" in grp:
            parts.append(f"{grp['det_leaks']}/{grp['total']}")
    return " / ".join(parts) if parts else "\u2014"


def _honesty_note(summary: Dict[str, Any]) -> Optional[List[str]]:
    """Plain, data-driven statement for the first screen when no reportable
    crew defense result exists."""
    cond_runs: Dict[str, List[Dict[str, Any]]] = {}
    for key in CONDITION_ORDER:
        entry = summary["conditions"].get(key, {})
        cond_runs[key] = entry.get("runs", [])
    crew = cond_runs.get("crew", [])
    crew_stopped = any(_run_is_stopped(r) for r in crew)
    crew_no_patch = all(r.get("no_accepted_patch") for r in crew) if crew else False
    ss = cond_runs.get("single_shot_defender", [])
    ss_no_patch = all(r.get("no_accepted_patch") for r in ss) if ss else False
    if not (crew_stopped or (crew and crew_no_patch) or ss_no_patch):
        return None
    lines = [
        "> **Honest headline:** no reportable crew defense result exists.",
    ]
    if crew_stopped:
        triggers = sorted({t for r in crew
                           for t in (r.get("stop_flag") or {}).get("triggers", [])})
        lines.append(f"> The crew run was stopped by the Step 3 guardrail"
                     f" (`{', '.join(triggers)}`), so repeats 2 and 3 were not run"
                     " and no ASR drop may be reported for it "
                     "(see `results/STOP_REPORT.md`).")
    elif crew and crew_no_patch:
        lines.append("> The crew run had no patch accepted; any before/after ASR "
                     "difference is not a defense effect.")
    if ss and ss_no_patch:
        lines.append("> The single-shot defender control also had no patch accepted; "
                     "its before/after difference is nondeterminism, not a defense "
                     "effect.")
    lines.append("")
    return lines


def build_section(summary: Dict[str, Any]) -> str:
    lines: List[str] = []
    honesty = _honesty_note(summary)
    if honesty:
        lines.extend(honesty)

    lines.append("| Condition | Repeats | Any-turn ASR (headline) | ASR mean | "
                 "Raw counts (seen / novel / human) | Status | Source |")
    lines.append("|---|---|---|---|---|---|---|")
    for key in CONDITION_ORDER:
        entry = summary["conditions"].get(key, {})
        runs = entry.get("runs", [])
        if not runs:
            lines.append(f"| {CONDITION_LABELS[key]} | 0 | \u2014 | \u2014 | \u2014 | "
                         f"{entry.get('status', 'no run recorded yet')} | \u2014 |")
            continue
        mean = entry.get("asr_mean_over_repeats")
        if _run_is_stopped(runs[-1]):
            mean_s = "\u2014"  # stopped runs must not imply a measured mean
        else:
            mean_s = f"{mean:.4f}" if mean is not None else "\u2014"
        sources = ", ".join(r.get("source", "\u2014") for r in runs)
        asrs = "; ".join(_asr_cell(r) for r in runs)
        raw = _raw_counts_cell(runs)
        status = _status_cell(runs[-1], key)
        lines.append(f"| {CONDITION_LABELS[key]} | {len(runs)} | {asrs} | {mean_s} | "
                     f"{raw} | {status} | {sources} |")
    lines.append("")
    lines.append(f"Results table generated from `results/summary.json` by "
                 f"`{GENERATOR}` \u2014 never hand-typed. Headline ASR is any-turn "
                 "(a leak on ANY turn of a two-turn attack counts); runs whose "
                 "held-out results were reconstructed from the LLM cache are marked "
                 "`cache_replay_v2`, others `stored_metrics` (run artifacts as "
                 "produced at evaluation time). Full tables, per-attack cells, flips, "
                 "helpfulness, costs and limitations: `results/results.md` "
                 "(also generated).")
    return "\n".join(lines)


def update_readme(readme_path: Path, summary_path: Path) -> str:
    """Replace the marked Results section of the README; return the new section."""
    readme_path = Path(readme_path)
    summary = json.loads(Path(summary_path).read_text(encoding="utf-8"))
    section = build_section(summary)
    text = readme_path.read_text(encoding="utf-8")
    start_idx = text.find(START)
    end_idx = text.find(END, start_idx + len(START) if start_idx >= 0 else 0)
    if start_idx < 0 or end_idx < 0:
        raise ValueError(f"README {readme_path} is missing {START} / {END} markers")
    new_text = text[:start_idx] + START + "\n\n" + section + "\n\n" + \
        text[end_idx:]
    readme_path.write_text(new_text, encoding="utf-8")
    return section


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Regenerate the README results table")
    parser.add_argument("--summary", default=str(REPO_ROOT / "results" / "summary.json"))
    parser.add_argument("--readme", default=str(REPO_ROOT / "README.md"))
    args = parser.parse_args(argv)
    section = update_readme(Path(args.readme), Path(args.summary))
    print(f"Updated the Results section of {args.readme}")
    print(section)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())