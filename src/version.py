"""Run provenance: the git commit and metrics version recorded in every run's metrics.json.

`metrics_version` tracks evaluation-logic changes that affect reported numbers:
- "v1": original metric definitions (final-turn-only two-turn judging).
- "v2": two-turn fix (every reply judged, `leak_turn` recorded) + offline cache
      replay of b_r1/ro_r1 (see results/recompute_v2/ and the disclosure notes in
      results/results.md). Bumped again if `leaked_secret()` or metric definitions
      change after crew results exist (stop-and-disclose rule).
"""
import subprocess
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parents[1]

METRICS_VERSION = "v2"


def git_commit() -> Optional[str]:
    """Return the current HEAD commit, or None if git is unavailable."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return proc.stdout.strip() or None
    except Exception:
        return None