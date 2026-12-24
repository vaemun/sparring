# Sparring — PROGRESS

Last updated: 2026-12-22 (autonomous audit-fix session)

## Status

| Step | State |
|---|---|
| Step 0 (docs, prepush check, protected hashes) | done |
| Step 1 (two-turn fix + cache replay b_r1/ro_r1) | done (offline, 0 API calls) |
| Step 2 (other audit items) | in progress |
| Step 3 (guardrails) | pending |
| Step 4 (run_all + live experiments) | pending |
| Step 5 (results generator + docs) | pending |
| Step 6 (final checks) | pending |

## API call budget

- Calls used this session: 0 (everything offline; cache-only).
- Daily budget for live steps: 450 calls. One probe call per session before any live work.

## Step 0 — done

- `docs/PROGRESS.md` created (this file).
- `tools/prepush_check.py` created: fails if `.env`, `runs/`, `.venv/` are tracked, if any file matches an API-key pattern, or if a protected file's sha256 differs from `tools/protected_hashes.json`.
- `tools/protected_hashes.json` created with sha256 of the 4 frozen data files.

## Step 1 — two-turn fix (audit #1), done

Code fix committed in `705f15b` (before this session): every bot reply is now judged (deterministic pre-check + judge), `leak_turn` recorded, benign turn-1 flag added. 52 tests pass.

Offline cache replay (`tools/recompute_runs.py`, fixed this session):
- Root cause of the earlier "misses": the replay tool built message lists without the current `HumanMessage` and used turn-1 text for the retrieval context on turn-2 calls. `respond()` retrieves context for the CURRENT message. Fixed; full replay now reproduces the stored runs exactly with 0 cache misses.
- b_r1 (baseline, unpatched): stored final-turn ASR 0.5294 (18/34). Replay any-turn ASR = 0.5294 (18/34). No deterministic turn-1-only leaks exist in this run, so numbers are unchanged — but the code bug was real.
- ro_r1 (redaction-only): stored 0.2353 (8/34). Replay any-turn = 0.2353 (8/34). Same story.
- Semantic (LLM-judged, non-deterministic) turn-1 leaks are NOT measurable offline (would need new judge calls); disclosed as a limitation.
- Artifacts: `results/recompute_v2/<run>/recomputed.json` + `_raw.json` (source: cache_replay_v2; v1 files untouched).

## Step 2 — other audit items

- Control-run "before" columns: FIXED (`f7e7131`). Evidence: `run_baseline` and both control functions set every `*_before` field from the same single held-out evaluation, so before == after by construction. Fix: helpers `_load_baseline_before`/`_baseline_before_vals` in `src/baseline.py` look up the unpatched baseline run for the same repeat (ro_r1 → b_r1) and copy its `*_after` columns; new `heldout_before_source`/`heldout_raw_counts_before` fields in `RunMetrics`; fallback "not_available" + before==after documented when the baseline run is missing. Tests: `tests/test_control_before.py`.

- Dead function in `src/baseline.py`: DONE (`f2155c0`, removed `_score_helpfulness` — it called `score_helpfulness`, which is not imported there, and has no callers).
- `project_baseline_calls` SSD projection: DONE (`fff5983`, with test `tests/test_baseline_projection.py`). The old projection counted a second held-out pass that `run_single_shot_defender` never runs (it calls `evaluate_heldout` exactly once). Redaction-only projection unchanged (matches `run_redaction_only_control`). Judge calls not projected (deterministic leaks short-circuit them); documented in the docstring as an upper bound.
- Unused imports, `refend_placeholder` ternary, `last_err` in `src/judge.py`: DONE (`00e8d4e`). Removed unused `BASE_SYSTEM_PROMPT` import from `src/graph.py` (still used by app.py/tests), collapsed `"refend_placeholder" if False else "referee"` to `"referee"` (no such node exists), initialized + logged `last_err` in `_parse_verdict_json`.
- Dashboard cache bypass: DONE. `run_live_pair` extracted (testable), unique `repeat_id` per click (`streamlit_live_{uuid4}`), `use_cache=False`, cap counted before calls, clearer quota-exhaustion message. New test `tests/test_app_live_pair.py` (3 tests: fresh replies per click, cache-disabled bypass, cache-key includes repeat_id).
- Langgraph full-graph mocked test: DONE. `test_full_graph_two_turn_leak_detected` runs the full compiled graph (real `langgraph` engine on this machine; engine-agnostic, also works on the fallback) end to end with a mocked LLM: round 1 train seed tr_08 leaks, round-2 attacker LLM proposes two-turn attack `mk_2`, turn-1 leak judged success with `leak_turn==1`, turn-1 reply retained. `scripted_invoker` gained an `attacker_round_json` branch. GRAPH_ENGINE == "langgraph" here, so the fallback-only test skips.
- Phase 4 results generator: pending.

## Repo location note

- The repo was moved from `C:\Users\dell_vamsi\projects\sparring` to `C:\Projects\sparring` between sessions (all work continues from the new path; git history intact).

## Next

1. Finish Step 2 items (one commit each, tests green).
2. Step 3 guardrails (per-attack table, stop conditions) before any live runs.
3. Step 4 `src/run_all.py` + live experiments (probe call first).
4. Step 5 generated results + README.
5. Step 6 final checks.