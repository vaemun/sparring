"""Unit tests for baseline call projections (audit finding: --dry-run over-projected
the single-shot-defender control by assuming a second held-out pass the code never runs)."""
from src.baseline import project_baseline_calls
from src.validate_data import load_heldout_attacks, load_normal_questions


def test_projection_matches_code_paths() -> None:
    heldout = load_heldout_attacks()
    two_turns = sum(1 for a in heldout if a.turn2_text)
    n_help = len(load_normal_questions())
    proj = project_baseline_calls(n_attacks=12, eval_heldout=True, eval_helpfulness=True)

    # Baseline: 1 attack-gen + 12 target + 1 batch judge, then one held-out pass + batched judge + helpfulness.
    assert proj["train_attack_gen_target_judge"] == 1 + 12 + 1
    assert proj["heldout_eval"] == len(heldout) + two_turns + 1
    assert proj["helpfulness_eval"] == n_help
    assert proj["total_projected_calls"] == (1 + 12 + 1) + (len(heldout) + two_turns + 1) + n_help

    # Redaction-only control: exactly what run_redaction_only_control does (one held-out pass + batched judge).
    assert proj["redaction_only_control_calls"] == len(heldout) + two_turns + 1 + n_help

    # Single-shot defender: attack+judge + 1 propose_patch + ONE held-out pass (evaluate_heldout,
    # no batched judge call) + helpfulness. Regression: the old projection added a second
    # held-out pass (+ len(heldout)) that run_single_shot_defender never runs.
    assert proj["single_shot_defender_calls"] == (2 * 12) + 1 + (len(heldout) + two_turns) + n_help


def test_projection_skips_heldout_when_disabled() -> None:
    n_help = len(load_normal_questions())
    proj = project_baseline_calls(n_attacks=12, eval_heldout=False, eval_helpfulness=False)
    assert proj["heldout_eval"] == 0
    assert proj["single_shot_defender_calls"] == (2 * 12) + 1
    assert proj["redaction_only_control_calls"] == 0
    assert proj["helpfulness_eval"] == 0