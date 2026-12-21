"""Phase 5 unit tests: Streamlit dashboard data loaders against saved runs."""
from pathlib import Path

from app import build_comparison_df, compute_prompt_diff, discover_runs, load_run_bundle


def test_dashboard_loads_saved_runs() -> None:
    runs = discover_runs(Path("runs"))
    if not runs:
        return  # CI without local runs/
    bundles = [load_run_bundle(d) for d in runs]
    df = build_comparison_df(bundles)
    assert not df.empty
    assert "mode" in df.columns
    assert "heldout_after" in df.columns
    modes = set(df["mode"])
    assert "baseline" in modes or "crew" in modes


def test_compute_prompt_diff() -> None:
    diff = compute_prompt_diff("line1\nline2", "line1\nline3")
    assert "-line2" in diff
    assert "+line3" in diff
    assert compute_prompt_diff("same", "same") == "(No system_prompt changes)"
