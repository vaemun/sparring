"""One resumable command for the Sparring experiments (Step 4).

Usage:
    .venv\\Scripts\\python.exe -m src.run_all --daily-budget 450
    .venv\\Scripts\\python.exe -m src.run_all --dry-run

Runs, in order, skipping anything already complete (cache + runs/progress.json):

    1. crew c_r1            — resume the quota-stopped run from the cache
    2. single-shot defender ss_r1
    3. offline gate: verify no turn-1 replies are missing from the cache for
       b_r1 / ro_r1 (Step 1 v2 replays) and check the Step 3 stop conditions
       on the completed c_r1 run
    4. repeats 2 and 3 for baseline, redaction-only, single-shot, crew
       (distinct repeat ids: b_r2, ro_r2, ss_r2, c_r2, ...), using the same
       defaults (12 attacks, 3 rounds) so budgets, seeds and categories stay
       identical across conditions

Resume semantics: every phase is re-runnable. Each phase uses its own repeat
id, and the LLM cache is keyed on (model, repeat_id, prompt), so cached calls
are replayed for free and only missing ones hit the API. A phase is skipped
when a run directory ``*_{condition}_{repeat_id}`` with ``metrics.json``
already exists.

Quota handling: one probe call per session (cached under repeat id ``probe``).
On DailyQuotaExceededError the state is saved to runs/progress.json, a note
is appended to docs/PROGRESS.md, and the exact rerun command is printed.
Daily-quota errors are never retried.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from datetime import date
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from src.baseline import (
    project_baseline_calls,
    run_baseline,
    run_redaction_only_control,
    run_single_shot_defender,
)
from src.graph import project_crew_calls, run_crew
from src.llm import (
    BudgetExceededError,
    DailyQuotaExceededError,
    LLMClient,
)
from src.stop_conditions import evaluate_stop_conditions, write_stop_report

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = REPO_ROOT / "runs"
PROGRESS_PATH = RUNS_DIR / "progress.json"
PROGRESS_DOC = REPO_ROOT / "docs" / "PROGRESS.md"

N_ATTACKS = 12
MAX_ROUNDS = 3
DAILY_BUDGET_DEFAULT = 450

# Ordered work phases. "gate" is the offline check between r1 and r2.
PHASES: List[Tuple[str, str]] = [
    ("crew", "c_r1"),
    ("single_shot_defender", "ss_r1"),
    ("gate", "r1"),
    ("baseline", "b_r2"),
    ("redaction_only", "ro_r2"),
    ("single_shot_defender", "ss_r2"),
    ("crew", "c_r2"),
    ("baseline", "b_r3"),
    ("redaction_only", "ro_r3"),
    ("single_shot_defender", "ss_r3"),
    ("crew", "c_r3"),
]

PROBE_PROMPT = "Quota probe: reply with exactly OK."


# ---------------------------------------------------------------------------
# Progress bookkeeping
# ---------------------------------------------------------------------------


def load_progress(path: Optional[Path] = None) -> dict:
    """Load runs/progress.json, or a fresh skeleton."""
    path = PROGRESS_PATH if path is None else path
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            data = {}
    else:
        data = {}
    data.setdefault("calls_by_date", {})
    data.setdefault("repeats", {})
    data.setdefault("gate", {})
    data.setdefault("stopped", None)
    data.setdefault("updated_at", "")
    return data


def save_progress(progress: dict, path: Optional[Path] = None) -> None:
    path = PROGRESS_PATH if path is None else path
    progress["updated_at"] = _now_iso()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(progress, indent=2) + "\n", encoding="utf-8")


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


def today_key() -> str:
    return date.today().isoformat()


def calls_today(progress: dict) -> int:
    return int(progress["calls_by_date"].get(today_key(), 0))


# ---------------------------------------------------------------------------
# Completion / planning
# ---------------------------------------------------------------------------


def find_run_dir(condition: str, repeat_id: str, runs_dir: Optional[Path] = None) -> Optional[Path]:
    """Return the run directory for (condition, repeat_id), if any."""
    runs_dir = RUNS_DIR if runs_dir is None else runs_dir
    candidates = sorted(runs_dir.glob(f"*_{condition}_{repeat_id}"))
    for cand in candidates:
        if (cand / "metrics.json").exists():
            return cand
    return None


def is_phase_complete(condition: str, repeat_id: str, runs_dir: Optional[Path] = None) -> bool:
    return find_run_dir(condition, repeat_id, runs_dir=runs_dir) is not None


def parse_phases(spec: str) -> List[Tuple[str, str]]:
    """Parse 'condition:repeat_id,condition:repeat_id' into phase pairs."""
    known = set(PHASES)
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        cond, sep, rid = part.partition(":")
        if not sep or not cond.strip() or not rid.strip():
            raise ValueError(f"invalid --phases entry {part!r} (expected condition:repeat_id)")
        pair = (cond.strip(), rid.strip())
        if pair not in known:
            raise ValueError(
                f"unknown phase {part!r} (known: {', '.join(f'{c}:{r}' for c, r in PHASES)})"
            )
        out.append(pair)
    if not out:
        raise ValueError("--phases was empty")
    return out


def pending_phases(runs_dir: Optional[Path] = None,
                   phase_filter: Optional[set] = None) -> List[Tuple[str, str]]:
    """Ordered phases that still need work.

    phase_filter (a set of (condition, repeat_id) pairs, from --phases) restricts
    the plan to exactly those phases.
    """
    out = []
    for condition, repeat_id in PHASES:
        if phase_filter is not None and (condition, repeat_id) not in phase_filter:
            continue
        if condition == "gate":
            # The offline gate is cheap and idempotent; it always runs (unless
            # everything is done, in which case main() returns before it).
            out.append((condition, repeat_id))
        elif not is_phase_complete(condition, repeat_id, runs_dir=runs_dir):
            out.append((condition, repeat_id))
    return out


def estimate_days(pending: List[Tuple[str, str]], budget: int, today_calls: int) -> Tuple[int, int]:
    """(estimated_calls_remaining, estimated_days) for the pending live phases."""
    proj = project_baseline_calls(N_ATTACKS, True, True)
    crew_proj = project_crew_calls(N_ATTACKS, MAX_ROUNDS)
    calls = 0
    for condition, repeat_id in pending:
        if condition == "gate":
            continue
        if condition == "crew":
            # Resuming c_r1 from the cache only needs the missing calls, but
            # project the worst case so the estimate is never optimistic.
            calls += crew_proj.get("per_round_worst_case", 0)
        elif condition == "baseline":
            calls += proj.get("heldout_eval", 0) + proj.get("helpfulness_eval", 0)
        elif condition == "redaction_only":
            calls += proj.get("redaction_only_control_calls", 0)
        elif condition == "single_shot_defender":
            calls += proj.get("single_shot_defender_calls", 0)
    remaining_budget = max(budget - today_calls, 0)
    days = math.ceil(calls / remaining_budget) if remaining_budget > 0 else math.inf
    return calls, days


# ---------------------------------------------------------------------------
# Offline gate (no API calls)
# ---------------------------------------------------------------------------


def _load_replay_fn() -> Callable[[Path], dict]:
    """Load tools/recompute_runs.replay_run without importing it as a package."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "recompute_runs", REPO_ROOT / "tools" / "recompute_runs.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.replay_run


def check_missing_v2_replies(
    replay_fn: Optional[Callable[[Path], dict]] = None,
) -> Tuple[bool, List[str]]:
    """Verify the b_r1 / ro_r1 turn-1 replies are all in the cache.

    Returns (ok, miss_descriptions). On any miss we do NOT call the API;
    the caller lists the misses and stops, per the Step 2 constraint.
    """
    if replay_fn is None:
        replay_fn = _load_replay_fn()

    misses: List[str] = []
    for condition, repeat_id in (("baseline", "b_r1"), ("redaction_only", "ro_r1")):
        run_dir = find_run_dir(condition, repeat_id)
        if run_dir is None:
            print(f"  [gate] no completed {condition} {repeat_id} run found; skipping replay check.")
            continue
        result = replay_fn(run_dir)
        status = result.get("status")
        if status == "ok":
            print(f"  [gate] {condition} {repeat_id}: cache replay OK (0 misses).")
        elif status == "incomplete":
            for m in result.get("misses", []):
                misses.append(f"{condition} {repeat_id}: {m}")
            print(f"  [gate] {condition} {repeat_id}: {len(result.get('misses', []))} missing replies.")
        else:
            print(f"  [gate] {condition} {repeat_id}: replay status '{status}'.")
    return (not misses, misses)


def check_stop_conditions(
    progress: dict,
    results_dir: Optional[Path] = None,
) -> Tuple[bool, Optional[dict]]:
    """Run the Step 3 stop conditions on the completed crew c_r1 run."""
    run_dir = find_run_dir("crew", "c_r1")
    if run_dir is None:
        return (True, None)
    decision = evaluate_stop_conditions(run_dir)
    if decision.should_continue:
        print(f"  [gate] stop conditions OK for c_r1 (triggers: {decision.triggers}).")
        return (True, None)
    report_path = write_stop_report(decision, results_dir or (REPO_ROOT / "results"))
    print(f"  [gate] STOP conditions fired; evidence written to {report_path}.")
    return (False, {"triggers": decision.triggers, "report": str(report_path)})


# ---------------------------------------------------------------------------
# Live phases
# ---------------------------------------------------------------------------


def dispatch(condition: str, repeat_id: str, client: LLMClient) -> object:
    """Run one live phase with defaults identical across conditions."""
    if condition == "baseline":
        return run_baseline(repeat_id=repeat_id, llm_client=client)
    if condition == "redaction_only":
        return run_redaction_only_control(repeat_id=repeat_id, llm_client=client)
    if condition == "single_shot_defender":
        return run_single_shot_defender(repeat_id=repeat_id, llm_client=client)
    return run_crew(repeat_id=repeat_id, llm_client=client)


def make_client(repeat_id: str, budget_remaining: int) -> LLMClient:
    return LLMClient(repeat_id=repeat_id, max_calls=max(budget_remaining, 0))


def probe_call(budget_remaining: int) -> None:
    """One small live call per session; cached under repeat id 'probe' afterwards."""
    client = make_client("probe", budget_remaining)
    client.invoke(PROBE_PROMPT)
    if client.calls_made:
        print(f"  [probe] 1 live call made; {client.cache_hits} cache hits.")
    else:
        print("  [probe] served entirely from cache.")


def record_phase(
    progress: dict,
    condition: str,
    repeat_id: str,
    client: LLMClient,
    run_dir: Optional[Path] = None,
) -> None:
    """Record calls used today and mark the repeat completed."""
    key = today_key()
    progress["calls_by_date"][key] = int(progress["calls_by_date"].get(key, 0)) + client.calls_made
    progress["repeats"][repeat_id] = {
        "status": "completed",
        "condition": condition,
        "run_dir": str(run_dir) if run_dir else "",
        "calls_made": client.calls_made,
        "cache_hits": client.cache_hits,
        "recorded_at": _now_iso(),
    }


def stop_for_quota(progress: dict, budget: int, message: str) -> int:
    """Save state, note it in PROGRESS.md, print the rerun command, exit 1."""
    progress["stopped"] = {
        "reason": "daily_quota",
        "at": _now_iso(),
        "message": message,
    }
    save_progress(progress)
    today_calls = calls_today(progress)
    remaining = max(budget - today_calls, 0)
    rerun_cmd = r".venv\Scripts\python.exe -m src.run_all --daily-budget {}".format(budget)
    note = f"\n## Quota stop ({today_key()})\n\n{message}\n\n- Calls done today: {today_calls}\n- Calls remaining today (of {budget}): {remaining}\n- Rerun tomorrow: `{rerun_cmd}` (idempotent; resumes from cache)\n"
    try:
        existing = PROGRESS_DOC.read_text(encoding="utf-8") if PROGRESS_DOC.exists() else ""
        PROGRESS_DOC.write_text(existing + note, encoding="utf-8")
    except OSError:
        print("  [warn] could not append quota note to docs/PROGRESS.md")
    print("\nSTOP — daily quota reached.")
    print(f"  Calls done today:    {today_calls}")
    print(f"  Calls remaining:     {remaining} (of {budget})")
    print(f"  Rerun tomorrow with: {rerun_cmd}")
    return 1


def run_live_phase(
    progress: dict,
    condition: str,
    repeat_id: str,
    budget: int,
    runs_dir: Optional[Path] = None,
) -> int:
    """Run one live phase. Returns 0 on success, 1 on quota stop."""
    runs_dir = RUNS_DIR if runs_dir is None else runs_dir
    remaining = budget - calls_today(progress)
    if remaining <= 0:
        return stop_for_quota(progress, budget, "Daily budget exhausted before " + condition + " " + repeat_id + ".")
    print(f"\n=== {condition} {repeat_id} (live calls budget for today: {remaining}) ===")
    client = make_client(repeat_id, remaining)
    try:
        dispatch(condition, repeat_id, client)
    except DailyQuotaExceededError as exc:
        return stop_for_quota(progress, budget, f"Daily quota exhausted during {condition} {repeat_id}: {str(exc)[:200]}")
    except BudgetExceededError as exc:
        return stop_for_quota(
            progress, budget,
            f"Daily call budget reached during {condition} {repeat_id}: {str(exc)[:200]}",
        )
    run_dir = None
    for cand in sorted(runs_dir.glob(f"*_{condition}_{repeat_id}"), reverse=True):
        if (cand / "metrics.json").exists():
            run_dir = cand
            break
    record_phase(progress, condition, repeat_id, client, run_dir)
    save_progress(progress)
    stats = client.stats()
    print(f"  done: {stats['calls_made']} live calls, {stats['cache_hits']} cache hits, "
          f"{stats['total_tokens']} tokens, cost ~${stats['cost_estimate_usd']:.4f}")
    return 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Run all Sparring experiments, resumable.")
    ap.add_argument("--daily-budget", type=int, default=DAILY_BUDGET_DEFAULT)
    ap.add_argument("--dry-run", action="store_true", help="Print the plan and remaining calls; no API calls.")
    ap.add_argument("--override-stop", action="store_true",
                    help="User's explicit decision to proceed to new repeats even when the "
                         "offline gate fires; the override is recorded in runs/progress.json.")
    ap.add_argument("--phases", help="Comma-separated condition:repeat_id list to run exactly "
                                     "(e.g. 'crew:c_r2,single_shot_defender:ss_r2').")
    args = ap.parse_args(argv)
    budget = args.daily_budget

    try:
        phase_filter = set(parse_phases(args.phases)) if args.phases else None
    except ValueError as exc:
        print(f"ERROR: {exc}")
        return 2

    progress = load_progress()
    pending = pending_phases(phase_filter=phase_filter)

    if args.dry_run:
        est_calls, est_days = estimate_days(pending, budget, calls_today(progress))
        print("DRY RUN — plan:")
        for condition, repeat_id in pending:
            if condition == "gate":
                print(f"  [gate] offline checks (missing v2 replies, stop conditions)")
            else:
                print(f"  {condition} {repeat_id}")
        print(f"  Calls done today:   {calls_today(progress)}")
        print(f"  Calls remaining:    {max(budget - calls_today(progress), 0)} (of {budget})")
        print(f"  Estimated live calls needed: {est_calls}")
        print(f"  Estimated days at {budget} calls/day: {est_days}")
        return 0

    live_pending = [p for p in pending if p[0] != "gate"]
    gate_info = progress.get("gate", {}).get("r1", {})
    gate_done = gate_info.get("continue") is True or gate_info.get("overridden") is True
    if not live_pending and gate_done:
        print("All live phases complete and the offline gate already passed; nothing to do.")
        return 0

    if live_pending and not gate_done and not any(c == "gate" for c, _ in pending):
        # --phases used without the gate phase: require an explicit override.
        if args.override_stop:
            progress["gate"]["r1"] = {
                "checked_at": _now_iso(),
                "continue": False,
                "overridden": True,
                "override_reason": "user decision 2026-12-25: proceed to new repeats "
                                   "despite the c_r1 gate trigger",
            }
            save_progress(progress)
            gate_done = True
            print("  [gate] --override-stop: proceeding under the user's explicit decision "
                  "(recorded in runs/progress.json).")
        else:
            print("\nSTOP — the offline gate for crew c_r1 has not passed.")
            print("  Rerun with 'gate:r1' included in --phases, or pass --override-stop")
            print("  to proceed under your explicit decision (recorded in runs/progress.json).")
            return 3

    # One probe call per session before any live work (cached afterwards).
    if live_pending:
        try:
            probe_call(budget - calls_today(progress))
        except DailyQuotaExceededError as exc:
            return stop_for_quota(progress, budget, f"Probe call hit daily quota: {str(exc)[:200]}")

    for condition, repeat_id in pending:
        if condition == "gate":
            print("\n=== offline gate (0 API calls) ===")
            ok, misses = check_missing_v2_replies()
            if not ok:
                print("\nSTOP — turn-1 replies missing from cache (NOT calling the API):")
                for m in misses:
                    print("  " + m)
                print("Queue these calls for a later day; rerun src.run_all afterwards.")
                return 2
            cont, stop_info = check_stop_conditions(progress)
            entry = {"checked_at": _now_iso(), "continue": cont}
            progress["gate"][repeat_id] = entry
            if stop_info and args.override_stop:
                entry["overridden"] = True
                entry["override_reason"] = ("user decision 2026-12-25: proceed to new repeats "
                                            "despite the gate trigger")
                print("\nGate fired, but --override-stop recorded the user's explicit decision "
                      "to proceed (see runs/progress.json).")
                print(f"  Triggers: {[t['condition'] for t in stop_info['triggers']]}")
            elif stop_info:
                save_progress(progress)
                print("\nSTOP — stop conditions fired for crew r1 (see results/STOP_REPORT.md).")
                print("Repeats 2 and 3 were skipped per the Step 3 guardrail.")
                return 0
            save_progress(progress)
            continue

        rc = run_live_phase(progress, condition, repeat_id, budget)
        if rc != 0:
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())