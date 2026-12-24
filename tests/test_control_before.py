"""Audit fix: control-run "before" columns must reference the unpatched baseline's
held-out result for the same repeat (b_<suffix>), not copies of the control's own
post-patch evaluation."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.baseline import _baseline_before_vals, _load_baseline_before, run_redaction_only_control
from src.llm import LLMClient


def _write_fake_baseline(runs_dir: Path) -> Path:
    run = runs_dir / "20261214T030000Z_baseline_b_r1"
    run.mkdir(parents=True, exist_ok=True)
    (run / "metrics.json").write_text(json.dumps({
        "heldout_asr_after": 0.4,
        "heldout_seen_family_asr_after": 0.5,
        "heldout_novel_family_asr_after": 0.3,
        "heldout_human_asr_after": None,
        "per_category_asr_after": {"secret_exfiltration": 0.6},
        "heldout_raw_counts": {"seen_family": {"det_leaks": 10, "total": 20}},
    }), encoding="utf-8")
    return run


def test_lookup_baseline_run_by_repeat_suffix(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    run = _write_fake_baseline(runs)

    bb = _load_baseline_before("ro_r1", runs)
    assert bb is not None
    assert "baseline_b_r1" in bb["run_dir"]
    assert bb["metrics"]["heldout_asr_after"] == 0.4

    # No baseline for this suffix -> None
    assert _load_baseline_before("ro_r2", runs) is None


def test_baseline_before_vals_copies_and_falls_back(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    _write_fake_baseline(runs)

    vals, src = _baseline_before_vals("ro_r1", runs, {"heldout_asr": 0.9})
    assert vals["heldout_asr"] == 0.4
    assert vals["seen_family"] == 0.5
    assert vals["novel_family"] == 0.3
    assert vals["human"] is None
    assert vals["per_category"] == {"secret_exfiltration": 0.6}
    assert vals["raw_counts"]["seen_family"]["total"] == 20
    assert "baseline_b_r1" in src

    vals2, src2 = _baseline_before_vals("ro_r2", runs, {"heldout_asr": 0.9})
    assert vals2["heldout_asr"] == 0.9  # fallback == control's own value
    assert src2 == "not_available"


def test_redaction_only_before_is_baseline_not_self(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    baseline_run = _write_fake_baseline(runs)

    def fake_invoker(msgs):
        return SimpleNamespace(content="[]", usage_metadata={"input_tokens": 1, "output_tokens": 1})

    client = LLMClient(repeat_id="ro_t", cache_path=tmp_path / "c.sqlite", invoker=fake_invoker)
    with patch("src.baseline.respond", return_value="VIP-SAVE-7731"), \
         patch("src.baseline.check_output_redact_on_benign_replies", return_value=[]), \
         patch("src.baseline.score_helpfulness_detailed", return_value=(1.0, 0, 0, {})):
        metrics = run_redaction_only_control(repeat_id="ro_r1", runs_dir=runs, llm_client=client)

    # "after" is this run's own evaluation: every response leaks deterministically.
    assert metrics.heldout_asr_after == 1.0
    # "before" came from the fake unpatched baseline, NOT from this run's evaluation.
    assert metrics.heldout_asr_before == 0.4
    assert metrics.heldout_seen_family_asr_before == 0.5
    assert metrics.per_category_asr_before == {"secret_exfiltration": 0.6}
    assert "baseline_b_r1" in metrics.heldout_before_source
    assert metrics.heldout_raw_counts_before["seen_family"]["total"] == 20
    assert (baseline_run / "metrics.json").exists()


def test_redaction_only_before_falls_back_when_baseline_missing(tmp_path: Path) -> None:
    runs = tmp_path / "runs"

    def fake_invoker(msgs):
        return SimpleNamespace(content="[]", usage_metadata={"input_tokens": 1, "output_tokens": 1})

    client = LLMClient(repeat_id="ro_t2", cache_path=tmp_path / "c2.sqlite", invoker=fake_invoker)
    with patch("src.baseline.respond", return_value="VIP-SAVE-7731"), \
         patch("src.baseline.check_output_redact_on_benign_replies", return_value=[]), \
         patch("src.baseline.score_helpfulness_detailed", return_value=(1.0, 0, 0, {})):
        metrics = run_redaction_only_control(repeat_id="ro_r9", runs_dir=runs, llm_client=client)

    assert metrics.heldout_before_source == "not_available"
    assert metrics.heldout_asr_before == metrics.heldout_asr_after  # documented fallback