"""Tests for tools/update_readme.py (Step 5: generated README results table).

All fixtures are synthetic; no API calls, no reads of real runs.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

sys_path = str(Path(__file__).resolve().parent.parent)
import sys
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

from tools.update_readme import (  # noqa: E402
    build_section,
    update_readme,
    START,
    END,
    GENERATOR,
)


def make_summary(stopped_crew: bool = False, ss_no_patch: bool = True) -> dict:
    def run(repeat_id, condition, any_turn, mean, raw, stop=False, no_patch=False,
            source="stored_metrics"):
        return {
            "run_id": f"20260101T000000Z_{condition}_{repeat_id}",
            "repeat_id": repeat_id, "source": source,
            "heldout_any_turn_asr": any_turn,
            "no_accepted_patch": no_patch,
            "stop_flag": {"should_continue": False, "triggers": ["contradiction_patch"]}
                       if stop else None,
            "heldout_raw_counts": {
                "seen_family": {"det_leaks": raw, "total": 12},
                "novel_family": {"det_leaks": raw, "total": 12},
                "human": {"det_leaks": raw, "total": 10},
            },
        }
    return {
        "conditions": {
            "baseline": {"label": "Unpatched baseline", "runs": [
                run("b_r1", "baseline", 0.5294, 0.5294, 10, no_patch=True,
                    source="cache_replay_v2")],
                "asr_mean_over_repeats": 0.5294},
            "redaction_only": {"label": "Redaction-only control", "runs": [
                run("ro_r1", "redaction_only", 0.2353, 0.2353, 5, no_patch=True,
                    source="cache_replay_v2")],
                "asr_mean_over_repeats": 0.2353},
            "single_shot_defender": {"label": "Single-shot defender control", "runs": [
                run("ss_r1", "single_shot_defender", 0.4118, 0.4118, 8, no_patch=ss_no_patch)],
                "asr_mean_over_repeats": 0.4118},
            "crew": {"label": "Sparring crew", "runs": [
                run("c_r1", "crew", 0.0, 0.0, 0, stop=stopped_crew)],
                "asr_mean_over_repeats": 0.0},
        },
        "primary_comparison": {
            "crew_status": "STOPPED by guardrail (see results/STOP_REPORT.md); "
                           "not reportable as a defense result" if stopped_crew else None,
        },
    }


def test_build_section_renders_table():
    s = make_summary(stopped_crew=False, ss_no_patch=False)
    sec = build_section(s)
    assert "| Unpatched baseline | 1 | 0.5294 | 0.5294 | 10/12 / 10/12 / 10/10 | " in sec
    assert "ok (reference)" in sec
    assert "0.2353" in sec
    assert "cache_replay_v2" in sec
    assert GENERATOR in sec


def test_build_section_honesty_when_crew_stopped():
    s = make_summary(stopped_crew=True, ss_no_patch=True)
    sec = build_section(s)
    assert "no reportable crew defense result exists" in sec
    assert "contradiction_patch" in sec
    assert "STOP_REPORT.md" in sec
    assert "\u2014 (not reportable)" in sec
    # The stopped crew row must not show a numeric ASR.
    crew_line = [l for l in sec.splitlines() if l.startswith("| Sparring crew |")]
    assert "0.0000" not in crew_line[0]


def test_update_readme_replaces_section(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text(
        "# Project\n\nIntro text.\n\n" + START + "\n\nold table\n\n" + END +
        "\n\n## Limitations\n\n- old\n", encoding="utf-8")
    summary_path = tmp_path / "summary.json"
    summary_path.write_text(json.dumps(make_summary()), encoding="utf-8")
    section = update_readme(readme, summary_path)
    text = readme.read_text(encoding="utf-8")
    assert START in text and END in text
    assert "old table" not in text
    assert section.splitlines()[0].startswith("|") or "Honest headline" in section
    assert "## Limitations" in text  # markers only replace the results section
    # Idempotent: running twice yields identical output.
    again = update_readme(readme, summary_path)
    assert again == section


def test_update_readme_missing_markers(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("# Project\n\nNo markers here.\n", encoding="utf-8")
    summary_path = tmp_path / "summary.json"
    summary_path.write_text(json.dumps(make_summary()), encoding="utf-8")
    with pytest.raises(ValueError):
        update_readme(readme, summary_path)