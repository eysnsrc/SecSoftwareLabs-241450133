"""Veri seti kalitesi, ML metrikleri ve Rule-Based vs ML uyuşmazlık testleri."""

import json
import pandas as pd

from src.config import COMPARISON_JSON, LABELS_PATH, MODEL_METRICS_JSON


def test_synthetic_dataset_meets_pdf_rules() -> None:
    assert LABELS_PATH.exists(), "data/labels.csv üretilmiş olmalıdır."
    df = pd.read_csv(LABELS_PATH)

    assert len(df) >= 600
    assert set(df["label"].unique()) == {"SAFE", "SENSITIVE"}
    assert set(df["file_type"].unique()) == {".txt", ".csv", ".json"}

    # Dengeli dağılım kontrolü (%40 - %60 arası)
    safe_ratio = (df["label"] == "SAFE").mean()
    assert 0.40 <= safe_ratio <= 0.60

    # Eğitim ve test şablon grupları arasında sızıntı olmamalı
    train_templates = set(df[df["split"] == "train"]["template_group"])
    test_templates = set(df[df["split"] == "test"]["template_group"])
    assert train_templates.isdisjoint(test_templates)


def test_ml_metrics_and_leakage_check() -> None:
    assert MODEL_METRICS_JSON.exists(), "output/ml_metrics.json üretilmiş olmalıdır."
    report = json.loads(MODEL_METRICS_JSON.read_text(encoding="utf-8"))

    assert report["leakage_check"]["is_leak_free"] is True
    metrics = report["random_forest_metrics"]
    for key in ("accuracy", "precision", "recall", "f1"):
        assert 0.0 <= metrics[key] <= 1.0
    assert "confusion_matrix" in metrics
    assert len(report["feature_importance"]) > 0


def test_rule_based_vs_ml_disagreement_analyzed() -> None:
    assert COMPARISON_JSON.exists(), "output/rule_vs_ml_comparison.json üretilmiş olmalıdır."
    comp = json.loads(COMPARISON_JSON.read_text(encoding="utf-8"))

    assert comp["test_document_count"] >= 100
    assert comp["disagreement_count"] >= 1
    assert len(comp["disagreement_examples"]) >= 1
    first = comp["disagreement_examples"][0]
    assert first["rule_based_label"] != first["ml_prediction"]
    assert first["explanation"]
