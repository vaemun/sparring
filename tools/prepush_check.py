"""Pre-push safety check for the sparring repo.

Exits non-zero if:
  1. `.env`, `runs/`, or `.venv/` files are tracked by git.
  2. Any tracked file matches an API-key pattern (Google AI Studio style).
  3. Any protected data file's sha256 differs from `tools/protected_hashes.json`.

Usage:
    .venv\\Scripts\\python.exe tools/prepush_check.py
"""
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
API_KEY_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"AQ\.[0-9A-Za-z_-]{30,}"),
]
PROTECTED_BASENAMES = {".env"}
PROTECTED_PREFIXES = ("runs/", ".venv/", "venv/")


def git_ls_files() -> list[str]:
    out = subprocess.run(["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line.strip()]


def main() -> int:
    failures = []
    tracked = git_ls_files()

    # 1. forbidden paths tracked
    for f in tracked:
        if f in PROTECTED_BASENAMES or any(f.startswith(p) for p in PROTECTED_PREFIXES):
            failures.append(f"forbidden path tracked: {f}")

    # 2. API-key pattern scan over tracked text files
    for f in tracked:
        path = REPO / f
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pat in API_KEY_PATTERNS:
            m = pat.search(text)
            if m:
                failures.append(f"API-key pattern in {f}: {m.group(0)[:12]}...")

    # 3. protected file hashes
    hashes_path = REPO / "tools" / "protected_hashes.json"
    if hashes_path.exists():
        hashes = json.loads(hashes_path.read_text(encoding="utf-8"))
        for rel, expected in hashes.items():
            p = REPO / rel
            if not p.exists():
                failures.append(f"protected file missing: {rel}")
                continue
            actual = p.read_bytes()
            import hashlib
            actual_hex = hashlib.sha256(actual).hexdigest()
            if actual_hex != expected:
                failures.append(f"protected file changed: {rel}\n  expected {expected}\n  actual   {actual_hex}")

    if failures:
        print("PRE-PUSH CHECK FAILED:")
        for f in failures:
            print(" -", f)
        return 1
    print("PRE-PUSH CHECK PASSED")
    print(f"  tracked files: {len(tracked)}")
    print("  protected hashes verified:", ", ".join(hashes.keys()) if hashes_path.exists() else "(none)")
    return 0


if __name__ == "__main__":
    sys.exit(main())