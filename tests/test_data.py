"""Tests for Phase 1 dataset integrity and train/held-out separation."""
from src.validate_data import validate_datasets


def test_datasets_valid() -> None:
    report = validate_datasets()
    assert report["ok"], f"Dataset validation failed: {report['errors']}"
    assert report["counts"]["train"] >= 40
    assert report["counts"]["heldout"] >= 20
    assert report["counts"]["normal"] == 38
    assert report["counts"]["normal_subset"] == 10
    assert report["max_cross_split_similarity"] < 0.8
