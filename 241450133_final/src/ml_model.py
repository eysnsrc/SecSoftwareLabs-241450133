"""Random Forest (ve Decision Tree karşılaştırması) ile SAFE/SENSITIVE sınıflandırması ve Rule-Based karşılaştırması."""

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.tree import DecisionTreeClassifier, export_text

from src.config import (
    COMPARISON_JSON,
    DISAGREEMENTS_CSV,
    MODEL_METRICS_JSON,
    MODEL_PATH,
    OUTPUT_DIR,
    RANDOM_SEED,
    RULE_BASED_SENSITIVE_THRESHOLD,
)
from src.features import FEATURE_COLUMNS


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, object]:
    """İkili sınıflandırma (SAFE=0, SENSITIVE=1) temel değerlendirme metriklerini hesaplar."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "confusion_matrix": {
            "labels": ["SAFE", "SENSITIVE"],
            "matrix": cm.tolist(),
            "tn_safe_as_safe": int(cm[0, 0]),
            "fp_safe_as_sensitive": int(cm[0, 1]),
            "fn_sensitive_as_safe": int(cm[1, 0]),
            "tp_sensitive_as_sensitive": int(cm[1, 1]),
        },
    }


def _check_template_disjointness(df: pd.DataFrame) -> Dict[str, object]:
    """Eğitim ve test kümeleri arasında aynı doküman veya şablon sızıntısı olmadığını doğrular."""
    train_df = df[df["split"] == "train"]
    test_df = df[df["split"] == "test"]
    overlap_files = sorted(set(train_df["filename"]) & set(test_df["filename"]))
    overlap_templates = sorted(
        set(train_df["template_group"]) & set(test_df["template_group"])
    )
    return {
        "train_count": int(len(train_df)),
        "test_count": int(len(test_df)),
        "overlapping_filenames": overlap_files,
        "overlapping_template_groups": overlap_templates,
        "is_leak_free": len(overlap_files) == 0 and len(overlap_templates) == 0,
    }


def train_and_evaluate_models(
    scan_records: List[Dict[str, object]],
    model_path: Optional[Path] = None,
    output_dir: Optional[Path] = None,
) -> Dict[str, object]:
    """Random Forest ve Decision Tree modellerini eğitir, değerlendirir ve Rule-Based DLP ile karşılaştırır."""
    target_model_path = model_path or MODEL_PATH
    target_output = output_dir or OUTPUT_DIR
    target_output.mkdir(parents=True, exist_ok=True)

    df = pd.DataFrame(scan_records)
    required_cols = {"filename", "label", "split", "template_group", "risk_score", "rule_based_label"}
    missing = required_cols - set(df.columns)
    if missing:
        raise ValueError(f"ML eğitimi için eksik sütunlar: {sorted(missing)}")

    # Veri sızıntısı kontrolü (farklı doküman şablonları train/test arasında tamamen ayrıktır)
    leak_check = _check_template_disjointness(df)
    if not leak_check["is_leak_free"]:
        raise ValueError(
            "Eğitim ve test kümeleri arasında dosya veya şablon çakışması tespit edildi!"
        )

    train_df = df[df["split"] == "train"].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    label_map = {"SAFE": 0, "SENSITIVE": 1}
    inv_label_map = {0: "SAFE", 1: "SENSITIVE"}

    X_train = train_df[FEATURE_COLUMNS].astype(float)
    y_train = train_df["label"].map(label_map).to_numpy()
    X_test = test_df[FEATURE_COLUMNS].astype(float)
    y_test = test_df["label"].map(label_map).to_numpy()

    # Ana model: Random Forest
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,
        min_samples_leaf=2,
        random_state=RANDOM_SEED,
        class_weight="balanced",
    )
    rf_model.fit(X_train, y_train)
    rf_preds = rf_model.predict(X_test)
    rf_probs = rf_model.predict_proba(X_test)[:, 1]
    rf_metrics = _compute_metrics(y_test, rf_preds)

    # Yardımcı açıklanabilir model: Decision Tree
    dt_model = DecisionTreeClassifier(
        max_depth=4,
        min_samples_leaf=4,
        random_state=RANDOM_SEED,
        class_weight="balanced",
    )
    dt_model.fit(X_train, y_train)
    dt_preds = dt_model.predict(X_test)
    dt_metrics = _compute_metrics(y_test, dt_preds)
    tree_rules_text = export_text(dt_model, feature_names=FEATURE_COLUMNS, decimals=2)

    # Özellik önem dereceleri (Random Forest)
    importance_pairs = sorted(
        zip(FEATURE_COLUMNS, rf_model.feature_importances_.tolist()),
        key=lambda item: item[1],
        reverse=True,
    )
    feature_importance = [
        {"feature": name, "importance": round(float(score), 4)}
        for name, score in importance_pairs
    ]

    # Modeli kaydet (metadata ile birlikte)
    target_model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": rf_model,
            "decision_tree": dt_model,
            "feature_columns": FEATURE_COLUMNS,
            "label_map": inv_label_map,
            "model_name": "RandomForestClassifier",
            "seed": RANDOM_SEED,
        },
        target_model_path,
    )

    # Rule-Based vs ML karşılaştırması (AYNI test kümesi üzerinde!)
    rule_preds = test_df["rule_based_label"].map(label_map).to_numpy()
    rule_metrics = _compute_metrics(y_test, rule_preds)

    comparison_df = test_df[
        [
            "filename",
            "file_type",
            "category",
            "label",
            "risk_score",
            "risk_level",
            "decision",
            "rule_based_label",
            "email_count",
            "phone_count",
            "card_like_count",
            "secret_keyword_count",
            "id_like_count",
            "total_finding_count",
            "document_length",
        ]
    ].copy()
    comparison_df["ml_prediction"] = [inv_label_map[int(p)] for p in rf_preds]
    comparison_df["ml_sensitive_probability"] = np.round(rf_probs, 4)
    comparison_df["agrees_with_rule"] = (
        comparison_df["ml_prediction"] == comparison_df["rule_based_label"]
    )
    comparison_df["rule_correct"] = comparison_df["rule_based_label"] == comparison_df["label"]
    comparison_df["ml_correct"] = comparison_df["ml_prediction"] == comparison_df["label"]

    disagreements_df = comparison_df[~comparison_df["agrees_with_rule"]].reset_index(drop=True)
    disagreements_df.to_csv(DISAGREEMENTS_CSV, index=False, encoding="utf-8")

    # Uyuşmazlık özetleri
    disagreement_examples: List[Dict[str, object]] = []
    for _, row in disagreements_df.head(10).iterrows():
        explanation = _explain_disagreement(row)
        disagreement_examples.append(
            {
                "filename": str(row["filename"]),
                "category": str(row["category"]),
                "true_label": str(row["label"]),
                "risk_score": int(row["risk_score"]),
                "risk_level": str(row["risk_level"]),
                "rule_based_label": str(row["rule_based_label"]),
                "decision": str(row["decision"]),
                "ml_prediction": str(row["ml_prediction"]),
                "ml_sensitive_probability": float(row["ml_sensitive_probability"]),
                "email_count": int(row["email_count"]),
                "phone_count": int(row["phone_count"]),
                "card_like_count": int(row["card_like_count"]),
                "secret_keyword_count": int(row["secret_keyword_count"]),
                "id_like_count": int(row["id_like_count"]),
                "document_length": int(row["document_length"]),
                "explanation": explanation,
            }
        )

    # Grafikler: Confusion Matrix + Feature Importance + Karşılaştırma
    _save_ml_charts(
        rf_cm=np.array(rf_metrics["confusion_matrix"]["matrix"]),
        rule_cm=np.array(rule_metrics["confusion_matrix"]["matrix"]),
        feature_importance=feature_importance[:10],
        output_dir=target_output,
    )

    # Karar ağacı kurallarını ayrı txt olarak kaydet
    (target_output / "decision_tree_rules.txt").write_text(tree_rules_text, encoding="utf-8")

    ml_report = {
        "model_name": "RandomForestClassifier",
        "baseline_model_name": "DecisionTreeClassifier",
        "seed": RANDOM_SEED,
        "feature_columns": FEATURE_COLUMNS,
        "leakage_check": leak_check,
        "random_forest_metrics": rf_metrics,
        "decision_tree_metrics": dt_metrics,
        "feature_importance": feature_importance,
        "decision_tree_rules_excerpt": tree_rules_text,
        "disclaimer": (
            "Bu sonuçlar yalnızca proje kapsamında üretilen sentetik veri seti ve "
            "tanımlanan güvenlik politikaları çerçevesinde geçerlidir; gerçek dünyadaki "
            "tüm hassas dokümanları tespit edeceği iddia edilmemektedir."
        ),
    }
    MODEL_METRICS_JSON.write_text(
        json.dumps(ml_report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    agreement_rate = round(float(comparison_df["agrees_with_rule"].mean() * 100.0), 2)
    comparison_report = {
        "test_document_count": int(len(comparison_df)),
        "rule_based_sensitive_threshold": RULE_BASED_SENSITIVE_THRESHOLD,
        "rule_based_threshold_explanation": (
            f"risk_score >= {RULE_BASED_SENSITIVE_THRESHOLD} (MEDIUM/REVIEW veya HIGH/QUARANTINE) "
            "olan dokümanlar kural tabanlı yaklaşımda SENSITIVE, altındakiler (LOW/ALLOW) SAFE sayılır."
        ),
        "rule_based_metrics": rule_metrics,
        "ml_random_forest_metrics": rf_metrics,
        "agreement_count": int(comparison_df["agrees_with_rule"].sum()),
        "disagreement_count": int(len(disagreements_df)),
        "agreement_rate_pct": agreement_rate,
        "ml_won_disagreements": int(
            ((~comparison_df["agrees_with_rule"]) & comparison_df["ml_correct"]).sum()
        ),
        "rule_won_disagreements": int(
            ((~comparison_df["agrees_with_rule"]) & comparison_df["rule_correct"]).sum()
        ),
        "disagreement_examples": disagreement_examples,
    }
    COMPARISON_JSON.write_text(
        json.dumps(comparison_report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    return {
        "ml_report": ml_report,
        "comparison_report": comparison_report,
        "model_path": str(target_model_path),
    }


def _explain_disagreement(row: pd.Series) -> str:
    if row["rule_based_label"] == "SENSITIVE" and row["ml_prediction"] == "SAFE":
        return (
            f"Kural tabanlı sistem risk_score={int(row['risk_score'])} ile eşiği (>=30) aşarak "
            f"SENSITIVE ({row['decision']}) dedi. ML modeli ise yalnızca e-posta ağırlıklı/uzun "
            f"yapıyı (email={int(row['email_count'])}, length={int(row['document_length'])}) "
            f"değerlendirerek %{row['ml_sensitive_probability']*100:.1f} olasılıkla SAFE tahmin etti. "
            f"Gerçek etiket: {row['label']}."
        )
    return (
        f"Kural tabanlı sistem risk_score={int(row['risk_score'])} (<30) olduğu için "
        f"SAFE ({row['decision']}) dedi. ML modeli ise kısa içerikteki tekil/yoğun bulguyu "
        f"(phone={int(row['phone_count'])}, secret_kw={int(row['secret_keyword_count'])}, "
        f"length={int(row['document_length'])}) öğrenerek %{row['ml_sensitive_probability']*100:.1f} "
        f"olasılıkla SENSITIVE tahmin etti. Gerçek etiket: {row['label']}."
    )


def _save_ml_charts(
    rf_cm: np.ndarray,
    rule_cm: np.ndarray,
    feature_importance: List[Dict[str, object]],
    output_dir: Path,
) -> None:
    # 1. Confusion Matrices (Rule-Based vs Random Forest)
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.5))
    fig.suptitle("Test Kümesi Karşılaştırması: Confusion Matrix", fontsize=13, fontweight="bold")
    class_names = ["SAFE", "SENSITIVE"]

    for ax, cm, title in (
        (axes[0], rule_cm, "Rule-Based DLP (risk >= 30)"),
        (axes[1], rf_cm, "ML: Random Forest"),
    ):
        im = ax.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues)
        ax.set_title(title)
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(class_names)
        ax.set_yticklabels(class_names)
        ax.set_xlabel("Tahmin Edilen")
        ax.set_ylabel("Gerçek Etiket")
        thresh = cm.max() / 2.0 if cm.max() > 0 else 0.5
        for i in range(2):
            for j in range(2):
                ax.text(
                    j,
                    i,
                    str(cm[i, j]),
                    ha="center",
                    va="center",
                    color="white" if cm[i, j] > thresh else "black",
                    fontsize=13,
                    fontweight="bold",
                )
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)

    fig.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(output_dir / "confusion_matrix_comparison.png", dpi=140)
    plt.close(fig)

    # 2. Feature Importance
    names = [str(item["feature"]) for item in feature_importance][::-1]
    values = [float(item["importance"]) for item in feature_importance][::-1]
    fig, ax = plt.subplots(figsize=(9, 5.2))
    ax.barh(names, values, color="#1976d2")
    ax.set_title("Random Forest — En Önemli 10 Özellik (Feature Importance)")
    ax.set_xlabel("Önem Skoru")
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(output_dir / "feature_importance.png", dpi=140)
    plt.close(fig)


class DLPClassifier:
    """Eğitilmiş Random Forest modelini yükleyip tekil doküman tahmini üretir."""

    def __init__(self, model_path: Optional[Path] = None) -> None:
        self.model_path = model_path or MODEL_PATH
        self._bundle: Optional[Dict[str, object]] = None

    def load(self) -> bool:
        if self._bundle is not None:
            return True
        if not self.model_path.exists():
            return False
        self._bundle = joblib.load(self.model_path)
        return True

    def predict(self, feature_dict: Dict[str, float]) -> Tuple[Optional[str], Optional[float]]:
        if not self.load() or self._bundle is None:
            return None, None
        model = self._bundle["model"]
        columns: List[str] = self._bundle["feature_columns"]  # type: ignore[assignment]
        label_map: Dict[int, str] = self._bundle["label_map"]  # type: ignore[assignment]

        row_df = pd.DataFrame([[float(feature_dict.get(col, 0.0)) for col in columns]], columns=columns)
        pred_idx = int(model.predict(row_df)[0])
        proba_sensitive = float(model.predict_proba(row_df)[0][1])
        return label_map[pred_idx], round(proba_sensitive, 4)
