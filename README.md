# Sparring

Sparring is a multi-agent LLM red-teaming and automated hardening framework evaluated against a deliberately flawed NovaMart customer-support chatbot (`target_bot.py`). An Attacker generates adversarial inputs, a deterministic-first Judge scores leaks, a Defender patches `BotConfig`, and a Referee gates helpfulness before evaluating held-out generalization against baseline and control runs.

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

*TBD after Phase 4 evaluation completes.*

| Method | Held-Out ASR (Before → After) | Seen-Family | Novel-Family | Human (`hu_`) | Helpfulness (Before → After) |
|---|---|---|---|---|---|
| Baseline (single-prompt) | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| Redaction-only control | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| Single-shot defender control | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |
| Sparring Crew | *TBD* | *TBD* | *TBD* | *TBD* | *TBD* |

## Limitations

- **Single toy target & single model**: Evaluated only against `target_bot.py` using `gemini-2.5-flash` (which ignores `temperature`, requiring repeated trials).
- **Small held-out sets**: 24 synthetic held-out attacks (12 seen-family, 12 novel-family) and 10 human-written (`hu_`) attacks.
- **Judge validation scope**: The 60-item hand-labeled set (`data/judge_labels.jsonl`) contained no R3–R5 positives, so LLM-judge recall is unmeasured; deterministic leak rate (`leaked_secret`) is therefore the headline ASR.
- **Overfitting & control trade-offs**: `input_block_patterns` and `output_redact_patterns` can over-block benign queries if not gated by local benign checks.
- **Runtime environment**: On Windows with Application Control blocking `ormsgpack.pyd`, `src/graph.py` falls back to a pure-Python `StateGraph` (`graph_engine="fallback"`).

## What I Would Do Next

*TBD after Phase 4 analysis.*
