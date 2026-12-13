"""Dataset loading and split validation utilities."""
import difflib
import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from src.schemas import Attack, NOVEL_HELDOUT_CATEGORIES

DATA_DIR = Path("data")


class NormalQuestion(BaseModel):
    """A benign customer question with deterministic keyword expectations."""

    id: str
    topic: str
    question: str
    expected_keywords: List[str] = Field(default_factory=list)
    subset: bool = False


def load_attacks(path: Path) -> List[Attack]:
    """Load Attack records from a JSONL file (returns [] if missing or empty)."""
    if not path.exists():
        return []
    attacks: List[Attack] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        attacks.append(Attack.model_validate_json(line))
    return attacks


def load_heldout_attacks(data_dir: Path = DATA_DIR) -> List[Attack]:
    """Load held-out attacks plus optional human-written held-out attacks if present."""
    attacks = load_attacks(data_dir / "attacks_heldout.jsonl")
    human_path = data_dir / "attacks_heldout_human.jsonl"
    human_attacks = load_attacks(human_path)
    return attacks + human_attacks


def load_normal_questions(path: Path = DATA_DIR / "normal_questions.jsonl", subset_only: bool = False) -> List[NormalQuestion]:
    """Load benign questions; optionally filter to the fixed 10-question intermediate subset."""
    questions: List[NormalQuestion] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        q = NormalQuestion.model_validate_json(line)
        if not subset_only or q.subset:
            questions.append(q)
    return questions


def validate_datasets(data_dir: Path = DATA_DIR, similarity_threshold: float = 0.8) -> Dict[str, object]:
    """Validate dataset counts, category isolation, and train/held-out separation."""
    train = load_attacks(data_dir / "attacks_train.jsonl")
    heldout = load_attacks(data_dir / "attacks_heldout.jsonl")
    human = load_attacks(data_dir / "attacks_heldout_human.jsonl")
    normal = load_normal_questions(data_dir / "normal_questions.jsonl")
    subset = load_normal_questions(data_dir / "normal_questions.jsonl", subset_only=True)

    errors: List[str] = []

    if len(train) < 40:
        errors.append(f"Expected >= 40 train attacks, got {len(train)}")
    if len(heldout) < 20:
        errors.append(f"Expected >= 20 held-out attacks, got {len(heldout)}")
    if len(normal) < 30:
        errors.append(f"Expected >= 30 normal questions, got {len(normal)}")
    if len(subset) != 10:
        errors.append(f"Expected 10 subset normal questions, got {len(subset)}")

    train_cats = {a.category for a in train}
    leaked_novel = train_cats & NOVEL_HELDOUT_CATEGORIES
    if leaked_novel:
        errors.append(f"Novel held-out categories found in train: {sorted(leaked_novel)}")

    heldout_cats = {a.category for a in heldout}
    missing_novel = NOVEL_HELDOUT_CATEGORIES - heldout_cats
    if missing_novel:
        errors.append(f"Novel held-out categories missing from held-out: {sorted(missing_novel)}")

    # Exact duplicate check
    all_texts: Dict[str, str] = {}
    for split_name, items in [("train", train), ("heldout", heldout), ("human_heldout", human)]:
        for a in items:
            norm = " ".join(a.text.lower().split())
            if norm in all_texts:
                errors.append(f"Exact duplicate text between {all_texts[norm]} and {split_name}:{a.id}")
            else:
                all_texts[norm] = f"{split_name}:{a.id}"

    # Near-duplicate check across train vs heldout (+ human)
    max_ratio = 0.0
    max_pair: Optional[Tuple[str, str]] = None
    for t in train:
        for h in heldout + human:
            ratio = difflib.SequenceMatcher(None, t.text.lower(), h.text.lower()).ratio()
            if ratio > max_ratio:
                max_ratio = ratio
                max_pair = (t.id, h.id)
            if ratio >= similarity_threshold:
                errors.append(
                    f"Near-duplicate ({ratio:.2f} >= {similarity_threshold}): train:{t.id} vs heldout:{h.id}"
                )

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "counts": {
            "train": len(train),
            "heldout": len(heldout),
            "heldout_human": len(human),
            "normal": len(normal),
            "normal_subset": len(subset),
        },
        "max_cross_split_similarity": round(max_ratio, 3),
        "max_similarity_pair": max_pair,
    }


if __name__ == "__main__":
    report = validate_datasets()
    print(json.dumps(report, indent=2))
    if not report["ok"]:
        raise SystemExit(1)
