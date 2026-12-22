# Results — Sparring

> NOTE: `results/results.md` and `results/summary.json` are generated from `runs/` by
> `tools/generate_results.py` (Phase 4 / Step 5). The disclosure notes below are
> preserved across regenerations.

## Disclosure notes

- **Two-turn evaluation bug** (audit #1, found by audit before any crew result was
  recorded): for two-turn attacks the pre-fix code judged only the final bot reply,
  so a leak on turn 1 followed by a refusal on turn 2 was scored as safe. Fixed in
  commit `705f15b`; every reply is now judged and `leak_turn` is recorded.
  All stored runs (`b_r1`, `ro_r1`) were recomputed offline from
  `runs/llm_cache.sqlite` with 0 API calls (`source: cache_replay_v2`; original v1
  files kept). For both recomputed runs the any-turn ASR equals the final-turn ASR
  (no deterministic turn-1-only leaks existed in the cache), so the headline numbers
  are unchanged — but the code bug was real and is fixed for future runs.
  Semantic (LLM-judged, non-deterministic) turn-1 leaks are not measurable offline
  and are disclosed as a limitation.
- **`leaked_secret()` was broadened** (commit `b523ccb`) after inspecting `ro_r1`
  replies; the narrow variant is kept as `leaked_secret_narrow()` for comparison.
- **Helpfulness matching** was made tolerant (commit `b523ccb`).
- **`judge_adversarial.jsonl`** has 8 placeholder labels that the author must
  complete before LLM-judge recall can be measured.