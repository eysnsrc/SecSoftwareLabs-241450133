"""Pandas kullanarak DLP tarama sonuçları üzerinde keşifsel veri analizi ve grafik üretimi."""

import json
from pathlib import Path
from typing import Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from src.config import OUTPUT_DIR, PANDAS_SUMMARY_JSON, SCAN_RESULTS_CSV


def run_pandas_analysis(
    scan_records: List[Dict[str, object]],
    output_dir: Optional[Path] = None,
) -> Dict[str, object]:
    """Tarama sonuçları üzerinde en az 4 temel Pandas analizi çalıştırır ve çıktıları kaydeder.

    Üretilen analizler:
    1. Risk seviyesi dağılımı (LOW / MEDIUM / HIGH)
    2. Tespit edilen hassas veri türü dağılımı
    3. Dosya türü dağılımı ve ortalama risk skoru (.txt / .csv / .json)
    4. En sık tetiklenen kurallar (DLP-001 .. DLP-005)
    5. DLP karar dağılımı (ALLOW / REVIEW / QUARANTINE)
    6. Gerçek etiket (label) vs kural tabanlı karar çapraz tablosu
    """
    target_dir = output_dir or OUTPUT_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    df = pd.DataFrame(scan_records)
    if df.empty:
        raise ValueError("Analiz için tarama sonucu bulunamadı.")

    # Ham tarama sonuçlarını CSV olarak kaydet
    export_cols = [
        col
        for col in [
            "filename",
            "file_type",
            "file_size",
            "label",
            "category",
            "split",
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
        if col in df.columns
    ]
    df[export_cols].to_csv(SCAN_RESULTS_CSV, index=False, encoding="utf-8")

    # 1. Risk seviyesi dağılımı
    risk_counts = (
        df["risk_level"]
        .value_counts()
        .reindex(["LOW", "MEDIUM", "HIGH"], fill_value=0)
    )
    risk_df = pd.DataFrame(
        {
            "risk_level": risk_counts.index,
            "document_count": risk_counts.values,
            "percentage": (risk_counts.values / len(df) * 100.0).round(2),
        }
    )
    risk_df.to_csv(target_dir / "analysis_risk_distribution.csv", index=False, encoding="utf-8")

    # 2. Hassas veri türü dağılımı
    type_columns = {
        "EMAIL": "email_count",
        "PHONE": "phone_count",
        "CARD_LIKE": "card_like_count",
        "SECRET_KEYWORD": "secret_keyword_count",
        "ID_LIKE": "id_like_count",
    }
    type_rows = []
    for f_type, col in type_columns.items():
        if col in df.columns:
            docs_with_type = int((df[col] > 0).sum())
            total_hits = int(df[col].sum())
        else:
            docs_with_type = 0
            total_hits = 0
        type_rows.append(
            {
                "finding_type": f_type,
                "document_count": docs_with_type,
                "total_occurrences": total_hits,
                "document_share_pct": round((docs_with_type / len(df)) * 100.0, 2),
            }
        )
    data_type_df = pd.DataFrame(type_rows).sort_values("total_occurrences", ascending=False)
    data_type_df.to_csv(target_dir / "analysis_data_type_distribution.csv", index=False, encoding="utf-8")

    # 3. Dosya türü dağılımı
    file_type_df = (
        df.groupby("file_type", as_index=False)
        .agg(
            document_count=("filename", "count"),
            avg_risk_score=("risk_score", "mean"),
            max_risk_score=("risk_score", "max"),
            avg_file_size=("file_size", "mean"),
        )
        .sort_values("document_count", ascending=False)
    )
    file_type_df["avg_risk_score"] = file_type_df["avg_risk_score"].round(2)
    file_type_df["avg_file_size"] = file_type_df["avg_file_size"].round(1)
    file_type_df.to_csv(target_dir / "analysis_file_type_distribution.csv", index=False, encoding="utf-8")

    # 4. En sık tetiklenen kurallar
    rule_map = [
        ("DLP-001", "EMAIL_DETECTION", "email_count"),
        ("DLP-002", "PHONE_DETECTION", "phone_count"),
        ("DLP-003", "CARD_LIKE_DETECTION", "card_like_count"),
        ("DLP-004", "SECRET_KEYWORD_DETECTION", "secret_keyword_count"),
        ("DLP-005", "ID_LIKE_DETECTION", "id_like_count"),
    ]
    rule_rows = []
    for rule_id, rule_name, col in rule_map:
        triggered_docs = int((df[col] > 0).sum()) if col in df.columns else 0
        total_hits = int(df[col].sum()) if col in df.columns else 0
        rule_rows.append(
            {
                "rule_id": rule_id,
                "rule_name": rule_name,
                "triggered_document_count": triggered_docs,
                "total_finding_count": total_hits,
                "trigger_rate_pct": round((triggered_docs / len(df)) * 100.0, 2),
            }
        )
    rules_df = pd.DataFrame(rule_rows).sort_values("triggered_document_count", ascending=False)
    rules_df.to_csv(target_dir / "analysis_top_triggered_rules.csv", index=False, encoding="utf-8")

    # 5. DLP karar dağılımı
    decision_counts = (
        df["decision"]
        .value_counts()
        .reindex(["ALLOW", "REVIEW", "QUARANTINE"], fill_value=0)
    )
    decision_df = pd.DataFrame(
        {
            "decision": decision_counts.index,
            "document_count": decision_counts.values,
            "percentage": (decision_counts.values / len(df) * 100.0).round(2),
        }
    )
    decision_df.to_csv(target_dir / "analysis_decision_distribution.csv", index=False, encoding="utf-8")

    # 6. Risk skoru özet istatistikleri ve çapraz tablo
    score_stats = {
        "min": int(df["risk_score"].min()),
        "max": int(df["risk_score"].max()),
        "mean": round(float(df["risk_score"].mean()), 2),
        "median": round(float(df["risk_score"].median()), 2),
        "std": round(float(df["risk_score"].std(ddof=0)), 2),
    }
    label_vs_decision = {}
    if "label" in df.columns:
        ct = pd.crosstab(df["label"], df["decision"]).reindex(
            columns=["ALLOW", "REVIEW", "QUARANTINE"], fill_value=0
        )
        ct.to_csv(target_dir / "analysis_label_vs_decision.csv", encoding="utf-8")
        label_vs_decision = ct.to_dict(orient="index")

    # Görselleştirme (tek PNG özet grafik panosu)
    _save_analysis_charts(
        risk_df=risk_df,
        data_type_df=data_type_df,
        file_type_df=file_type_df,
        rules_df=rules_df,
        output_path=target_dir / "pandas_analysis_dashboard.png",
    )

    summary = {
        "total_documents_analyzed": int(len(df)),
        "risk_score_stats": score_stats,
        "risk_distribution": risk_df.to_dict(orient="records"),
        "data_type_distribution": data_type_df.to_dict(orient="records"),
        "file_type_distribution": file_type_df.to_dict(orient="records"),
        "top_triggered_rules": rules_df.to_dict(orient="records"),
        "decision_distribution": decision_df.to_dict(orient="records"),
        "label_vs_decision": label_vs_decision,
    }
    PANDAS_SUMMARY_JSON.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return summary


def _save_analysis_charts(
    risk_df: pd.DataFrame,
    data_type_df: pd.DataFrame,
    file_type_df: pd.DataFrame,
    rules_df: pd.DataFrame,
    output_path: Path,
) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(12, 8.5))
    fig.suptitle("DLP Sentetik Doküman Analiz Özeti (Pandas)", fontsize=14, fontweight="bold")

    # 1. Risk seviyesi dağılımı
    colors_risk = ["#2e7d32", "#ef6c00", "#c62828"]
    axes[0, 0].bar(risk_df["risk_level"], risk_df["document_count"], color=colors_risk)
    axes[0, 0].set_title("Risk Seviyesi Dağılımı")
    axes[0, 0].set_ylabel("Doküman Sayısı")

    # 2. Veri türü dağılımı
    axes[0, 1].barh(data_type_df["finding_type"], data_type_df["total_occurrences"], color="#1565c0")
    axes[0, 1].set_title("Hassas Veri Türü Dağılımı (Toplam Eşleşme)")
    axes[0, 1].set_xlabel("Eşleşme Sayısı")
    axes[0, 1].invert_yaxis()

    # 3. Dosya türü dağılımı & ortalama risk
    axes[1, 0].bar(file_type_df["file_type"], file_type_df["avg_risk_score"], color="#6a1b9a")
    axes[1, 0].set_title("Dosya Türüne Göre Ortalama Risk Skoru")
    axes[1, 0].set_ylabel("Ortalama Risk Skoru (0-100)")

    # 4. En sık tetiklenen kurallar
    axes[1, 1].barh(rules_df["rule_id"], rules_df["triggered_document_count"], color="#00838f")
    axes[1, 1].set_title("En Sık Tetiklenen Kurallar (Doküman Sayısı)")
    axes[1, 1].set_xlabel("Tetiklenen Doküman Sayısı")
    axes[1, 1].invert_yaxis()

    for ax in axes.flat:
        ax.grid(axis="y", linestyle="--", alpha=0.35)

    fig.tight_layout(rect=[0, 0, 1, 0.95])
    fig.savefig(output_path, dpi=140)
    plt.close(fig)
