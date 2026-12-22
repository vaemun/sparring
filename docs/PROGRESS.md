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

- Control-run "before" columns: CONFIRMED that `run_baseline`/`run_redaction_only_control` set before == after (same evaluation reused). Fix pending.
- Dead function in `src/baseline.py`: DONE (`f2155c0`, removed `_score_helpfulness` — it called `score_helpfulness`, which is not imported there, and has no callers).
- `project_baseline_calls` SSD projection: DONE (`fff5983`, with test `tests/test_baseline_projection.py`). The old projection counted a second held-out pass that `run_single_shot_defender` never runs (it calls `evaluate_heldout` exactly once). Redaction-only projection unchanged (matches `run_redaction_only_control`). Judge calls not projected (deterministic leaks short-circuit them); documented in the docstring as an upper bound.
- Unused imports, `refend_placeholder` ternary, `last_err` in `src/judge.py`: pending.
- Dashboard cache bypass: pending.
- Langgraph full-graph mocked test: pending (note: `GRAPH_ENGINE == "langgraph"` imports OK on this machine, so fallback tests skip here).
- Phase 4 results generator: pending.

## Next

1. Finish Step 2 items (one commit each, tests green).
2. Step 3 guardrails (per-attack table, stop conditions) before any live runs.
3. Step 4 `src/run_all.py` + live experiments (probe call first).
4. Step 5 generated results + README.
5. Step 6 final checks.