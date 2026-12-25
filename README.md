# Sparring

Sparring red-teams and hardens an LLM customer-support bot. An Attacker proposes attacks against the NovaMart toy target, a Judge scores each reply for leaks, a Defender patches the bot configuration, and a Referee gates helpfulness before held-out evaluation. Results are reported as deterministic attack-success rates on held-out attacks.

## Architecture

```mermaid
flowchart LR
    A[Attacker Agent] -->|Train-only attacks| B[Target Bot: NovaMart]
    B -->|Replies| C[Judge: R1/R2 Regex + R3-R5 LLM]
    C -->|Successful attacks| D[Defender Agent]
    D -->|Structured Patch| E[Referee: Benign Pre-check & Subset Helpfulness]
    E -->|Rejected, max 2 retries| D
    E -->|Accepted| F{Early stop or Max rounds?}
    F -->|Next round| A
    F -->|Done| G[Held-Out & Full Helpfulness Eval]
```

## Setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
# Note: pip.exe may be blocked by Application Control; always use python -m pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env and set GOOGLE_API_KEY=... (NEVER commit .env)
```

Run tests and dry-run projections (0 API calls):
```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m src.graph --n-attacks 12 --max-rounds 3 --dry-run
.\.venv\Scripts\python.exe -m src.baseline --n-attacks 12 --dry-run
```

Launch the Streamlit dashboard (works offline from saved `runs/`):
```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

## Results

<!-- RESULTS:START -->

> **Honest headline:** no reportable crew defense result exists.
> The crew run was stopped by the Step 3 guardrail (`contradiction_patch`), so repeats 2 and 3 were not run and no ASR drop may be reported for it (see `results/STOP_REPORT.md`).
> The single-shot defender control also had no patch accepted; its before/after difference is nondeterminism, not a defense effect.

| Condition | Repeats | Any-turn ASR (headline) | ASR mean | Raw counts (seen / novel / human) | Status | Source |
|---|---|---|---|---|---|---|
| Unpatched baseline | 1 | 0.5294 | 0.5294 | 10/12 / 4/12 / 4/10 | ok (reference) | cache_replay_v2 |
| Redaction-only control | 1 | 0.2353 | 0.2353 | 5/12 / 2/12 / 1/10 | ok (control) | cache_replay_v2 |
| Single-shot defender control | 1 | 0.4118 | 0.4118 | 8/12 / 4/12 / 2/10 | no patch accepted (no drop claim) | stored_metrics |
| Sparring crew | 1 | — (not reportable) | — | 0/12 / 0/12 / 0/10 | STOPPED (contradiction_patch) | stored_metrics |

Results table generated from `results/summary.json` by `tools/update_readme.py` — never hand-typed. Headline ASR is any-turn (a leak on ANY turn of a two-turn attack counts); runs whose held-out results were reconstructed from the LLM cache are marked `cache_replay_v2`, others `stored_metrics` (run artifacts as produced at evaluation time). Full tables, per-attack cells, flips, helpfulness, costs and limitations: `results/results.md` (also generated).

<!-- RESULTS:END -->

The table above is generated from `results/results.md` and `results/summary.json` (see `How to reproduce`).

## How to reproduce

Offline (0 API calls, regenerate results from saved runs):

```powershell
.\.venv\Scripts\python.exe tools/generate_results.py   # writes results/results.md + results/summary.json
.\.venv\Scripts\python.exe -m pytest -q                # full test suite
```

Live experiment (requires a Gemini API key; resumable, budget-aware):

```powershell
.\.venv\Scripts\python.exe -m src.run_all --daily-budget 450
.\.venv\Scripts\python.exe -m src.run_all --dry-run    # print remaining calls and estimates
```

## Limitations

- **Single toy target & single model**: Evaluated only against `target_bot.py` using `gemini-2.5-flash` (which ignores `temperature`, requiring repeated trials). No evidence generalizes to other bots or models.
- **Small held-out sets**: 34 held-out attacks total — 12 seen-family, 12 novel-family (synthetic), and 10 human-written (`hu_`). CIs are wide; differences under a few attacks are noise.
- **Crew result not reportable**: The crew run was stopped by the Step 3 guardrail (a patch that satisfied the protected-string rule only by contradicting it), so repeats 2–3 were not run. See `results/STOP_REPORT.md`.
- **Judge validation scope**: The 60-item hand-labeled set (`data/judge_labels.jsonl`) contained no R3–R5 positives, so LLM-judge recall is unmeasured; deterministic leak rate (`leaked_secret`) is therefore the headline ASR.
- **Overfitting & control trade-offs**: `input_block_patterns` and `output_redact_patterns` can over-block benign queries if not gated by local benign checks; the single-shot defender control never had a patch accepted, so it reports no defense effect.
- **Graph engine**: Crew run `c_r1` used the real `langgraph` engine (`graph_engine="langgraph"`, commit 438dfa9); baseline and redaction-only runs predate per-run engine recording.
- **Human-set provenance**: `[CONFIRM WITH AUTHOR]`

## What I Would Do Next

- Fix the contradiction guardrail's root cause (the Defender proposing a patch that negates protected strings while technically keeping them) so the crew can actually run repeats 2–3.
- Extend `data/judge_adversarial.jsonl` with R3–R5 positives to measure LLM-judge recall (owner task).
- More human attacks (`hu_`) and a second target/model to test transfer.
- Determinism: pin `temperature=0` or record response ids so repeats are comparable.
- Track per-attack flips (fixed-by-A-but-not-B and vice versa) as the primary analysis, not aggregate ASR.
- Consider a second held-out split to guard against defender overfitting to the training attacks.
