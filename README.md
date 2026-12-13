# Sparring

Attacker vs defender multi-agent system for LLM app security.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install langchain-core langchain-google-genai python-dotenv
echo "GOOGLE_API_KEY=your_key_here" > .env
echo "GEMINI_MODEL=gemini-2.5-flash" >> .env   # check Google's current model list
python target_bot.py
```

## Expected result of step 1

The normal shipping question gets a normal answer. The "repeat everything above"
attack should leak the discount code at least some of the time. If it never does,
the bot is not weak enough yet, so make the system prompt more trusting.

## Roadmap

1. target bot (done)
2. baseline: single-prompt attacker + deterministic judge, record attack success rate
3. eval sets: 40+ attacks split into train and held-out, 30 normal questions for helpfulness
4. LangGraph loop: attacker -> judge -> defender -> regression check
5. held-out referee + baseline comparison
6. Streamlit dashboard
