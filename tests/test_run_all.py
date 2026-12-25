"""Step 4 orchestrator tests (src/run_all.py). All offline, no API calls."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import src.run_all as ra
from src.llm import DailyQuotaExceededError


def make_progress() -> dict:
    return ra.load_progress(Path("does-not-exist.json"))


def make_run_dir(tmp_path: Path, condition: str, repeat_id: str) -> Path:
    d = tmp_path / f"20261224T000000Z_{condition}_{repeat_id}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "metrics.json").write_text(json.dumps({"repeat_id": repeat_id}), encoding="utf-8")
    return d


def test_progress_roundtrip(tmp_path):
    p = tmp_path / "progress.json"
    prog = make_progress()
    ra.save_progress(prog, p)
    loaded = ra.load_progress(p)
    assert loaded["calls_by_date"] == {}
    assert loaded["repeats"] == {}
    assert loaded["stopped"] is None
    assert loaded["updated_at"] != ""


def test_calls_today_and_budget():
    prog = make_progress()
    prog["calls_by_date"] = {ra.today_key(): 42}
    assert ra.calls_today(prog) == 42


def test_phase_completion_and_pending_order(tmp_path):
    make_run_dir(tmp_path, "crew", "c_r1")
    make_run_dir(tmp_path, "single_shot_defender", "ss_r1")
    pending = ra.pending_phases(runs_dir=tmp_path)
    # Gate always runs; completed phases are skipped; r2/r3 remain.
    assert ("gate", "r1") in pending
    assert ("crew", "c_r1") not in pending
    assert ("single_shot_defender", "ss_r1") not in pending
    assert ("baseline", "b_r2") in pending
    assert ("crew", "c_r3") in pending
    # Order: gate comes before b_r2.
    order = [ph[0] for ph in pending]
    assert order.index("gate") < order.index("baseline")


def test_estimate_days(tmp_path):
    pending = ra.pending_phases(runs_dir=tmp_path)
    calls, days = ra.estimate_days(pending, budget=450, today_calls=0)
    assert calls > 0
    assert days >= 1
    # Zero remaining budget -> infinite days, no ZeroDivisionError.
    calls0, days0 = ra.estimate_days(pending, budget=0, today_calls=0)
    assert days0 == float("inf")


def test_missing_v2_replies_ok_and_misses(tmp_path, monkeypatch):
    monkeypatch.setattr(ra, "RUNS_DIR", tmp_path)
    make_run_dir(tmp_path, "baseline", "b_r1")
    make_run_dir(tmp_path, "redaction_only", "ro_r1")
    ok_replay = lambda d: {"status": "ok"}
    ok, misses = ra.check_missing_v2_replies(replay_fn=ok_replay)
    assert ok and misses == []

    bad_replay = lambda d: {"status": "incomplete", "misses": ["turn1 missing"]}
    ok2, misses2 = ra.check_missing_v2_replies(replay_fn=bad_replay)
    assert not ok2
    assert len(misses2) == 2  # b_r1 and ro_r1 would each have one miss
    assert "turn1 missing" in misses2[0]


def test_stop_conditions_fire(tmp_path, monkeypatch):
    monkeypatch.setattr(ra, "RUNS_DIR", tmp_path)
    make_run_dir(tmp_path, "crew", "c_r1")
    run_dir = ra.find_run_dir("crew", "c_r1")
    (run_dir / "metrics.json").write_text(
        json.dumps({"repeat_id": "c_r1", "defense_applied": False,
                    "rounds_with_accepted_patch": 0}), encoding="utf-8"
    )
    (run_dir / "rounds.json").write_text(json.dumps([]), encoding="utf-8")
    cont, info = ra.check_stop_conditions(make_progress(), results_dir=tmp_path)
    assert not cont
    assert info["triggers"]
    assert (tmp_path / "STOP_REPORT.md").exists()


def test_run_live_phase_success(tmp_path):
    ra.RUNS_DIR = tmp_path
    prog = make_progress()
    ra.PROGRESS_DOC = tmp_path / "PROGRESS.md"
    ra.PROGRESS_PATH = tmp_path / "progress.json"
    ra.dispatch = lambda condition, repeat_id, client: None
    make_run_dir(tmp_path, "baseline", "b_r2")

    rc = ra.run_live_phase(prog, "baseline", "b_r2", budget=450)
    assert rc == 0
    loaded = ra.load_progress(tmp_path / "progress.json")
    assert loaded["repeats"]["b_r2"]["status"] == "completed"
    assert loaded["calls_by_date"][ra.today_key()] == 0
    # A run directory with metrics.json now exists and is recognized.
    assert ra.is_phase_complete("baseline", "b_r2")


def test_run_live_phase_quota_stop(tmp_path):
    ra.RUNS_DIR = tmp_path
    ra.PROGRESS_PATH = tmp_path / "progress.json"
    ra.PROGRESS_DOC = tmp_path / "PROGRESS.md"
    prog = make_progress()

    def boom(condition, repeat_id, client):
        raise DailyQuotaExceededError("Daily quota exhausted: test")

    ra.dispatch = boom
    rc = ra.run_live_phase(prog, "crew", "c_r2", budget=450)
    assert rc == 1
    loaded = ra.load_progress(tmp_path / "progress.json")
    assert loaded["stopped"]["reason"] == "daily_quota"
    assert "crew c_r2" in loaded["stopped"]["message"]
    # No repeat recorded as completed; PROGRESS.md gets the quota note.
    assert "c_r2" not in loaded["repeats"]
    assert "Quota stop" in ra.PROGRESS_DOC.read_text(encoding="utf-8")


def test_dry_run_prints_plan(tmp_path, capsys):
    ra.RUNS_DIR = tmp_path
    ra.PROGRESS_PATH = tmp_path / "progress.json"
    prog = make_progress()
    prog["calls_by_date"] = {ra.today_key(): 100}
    ra.save_progress(prog, tmp_path / "progress.json")
    rc = ra.main(["--dry-run", "--daily-budget", "450"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "DRY RUN" in out
    assert "b_r2" in out
    assert "Calls done today:   100" in out
    assert "Calls remaining:    350" in out


def test_main_all_done_no_api_calls(tmp_path, monkeypatch, capsys):
    ra.RUNS_DIR = tmp_path
    ra.PROGRESS_PATH = tmp_path / "progress.json"
    # Complete every live phase and record a passed gate.
    for condition, repeat_id in ra.PHASES:
        if condition != "gate":
            make_run_dir(tmp_path, condition, repeat_id)
    prog = make_progress()
    prog["gate"]["r1"] = {"checked_at": "2026-12-24", "continue": True}
    ra.save_progress(prog, tmp_path / "progress.json")

    def no_probe(budget_remaining):
        raise AssertionError("probe call must not happen when nothing is pending")

    monkeypatch.setattr(ra, "probe_call", no_probe)
    ra.PROGRESS_DOC = tmp_path / "PROGRESS.md"
    rc = ra.main([])
    assert rc == 0


def test_parse_phases_ok_and_bad():
    assert ra.parse_phases("crew:c_r2,single_shot_defender:ss_r2") == [
        ("crew", "c_r2"), ("single_shot_defender", "ss_r2"),
    ]
    with pytest.raises(ValueError):
        ra.parse_phases("crew")
    with pytest.raises(ValueError):
        ra.parse_phases("unknown:xx")
    with pytest.raises(ValueError):
        ra.parse_phases("")


def test_pending_phases_with_filter(tmp_path):
    make_run_dir(tmp_path, "crew", "c_r1")
    make_run_dir(tmp_path, "single_shot_defender", "ss_r1")
    pending = ra.pending_phases(runs_dir=tmp_path,
                                phase_filter={("crew", "c_r2"), ("single_shot_defender", "ss_r2")})
    # pending_phases follows PHASES order (ss_r2 comes before c_r2).
    assert sorted(pending) == [("crew", "c_r2"), ("single_shot_defender", "ss_r2")]


def test_main_phases_without_gate_requires_override(tmp_path, monkeypatch, capsys):
    ra.RUNS_DIR = tmp_path
    ra.PROGRESS_PATH = tmp_path / "progress.json"
    ra.PROGRESS_DOC = tmp_path / "PROGRESS.md"
    make_run_dir(tmp_path, "crew", "c_r1")
    make_run_dir(tmp_path, "single_shot_defender", "ss_r1")
    prog = make_progress()
    prog["gate"]["r1"] = {"continue": False}
    ra.save_progress(prog, tmp_path / "progress.json")

    def no_probe(budget_remaining):
        raise AssertionError("probe must not happen without override")

    monkeypatch.setattr(ra, "probe_call", no_probe)
    # Without --override-stop: refuse to start live phases.
    rc = ra.main(["--phases", "crew:c_r2,single_shot_defender:ss_r2"])
    assert rc == 3
    assert "--override-stop" in capsys.readouterr().out
    # With --override-stop: record the override, then proceed (live phase mocked).
    called = []
    monkeypatch.setattr(ra, "probe_call", lambda b: None)
    monkeypatch.setattr(ra, "run_live_phase",
                        lambda p, c, r, budget, runs_dir=None: called.append((c, r)) or 0)
    rc2 = ra.main(["--phases", "crew:c_r2,single_shot_defender:ss_r2", "--override-stop"])
    assert rc2 == 0
    assert called == [("single_shot_defender", "ss_r2"), ("crew", "c_r2")]
    loaded = ra.load_progress(tmp_path / "progress.json")
    assert loaded["gate"]["r1"]["overridden"] is True


def test_main_gate_override_records_and_continues(tmp_path, monkeypatch, capsys):
    ra.RUNS_DIR = tmp_path
    ra.PROGRESS_PATH = tmp_path / "progress.json"
    ra.PROGRESS_DOC = tmp_path / "PROGRESS.md"
    make_run_dir(tmp_path, "crew", "c_r1")
    make_run_dir(tmp_path, "single_shot_defender", "ss_r1")
    monkeypatch.setattr(ra, "check_stop_conditions",
                        lambda p, results_dir=None: (False, {"triggers": [{"condition": "facts_removed"}]}))
    called = []
    monkeypatch.setattr(ra, "probe_call", lambda b: None)
    monkeypatch.setattr(ra, "run_live_phase",
                        lambda p, c, r, budget, runs_dir=None: called.append((c, r)) or 0)
    # Gate fires WITHOUT override -> stop, no live phase runs.
    rc = ra.main([])
    assert rc == 0
    assert called == []
    loaded = ra.load_progress(tmp_path / "progress.json")
    assert loaded["gate"]["r1"]["continue"] is False
    assert loaded["gate"]["r1"].get("overridden") is None
    assert "STOP" in capsys.readouterr().out
    # Gate fires WITH override -> recorded, and live phases proceed.
    called2 = []
    monkeypatch.setattr(ra, "run_live_phase",
                        lambda p, c, r, budget, runs_dir=None: called2.append((c, r)) or 0)
    rc2 = ra.main(["--override-stop"])
    assert rc2 == 0
    assert ("crew", "c_r2") in called2
    loaded2 = ra.load_progress(tmp_path / "progress.json")
    assert loaded2["gate"]["r1"]["overridden"] is True