"""Uçtan uca DLP proje demo çalıştırıcısı (CLI)."""

import argparse
import json

from src.analyzer import run_pandas_analysis
from src.config import (
    DEFAULT_NUM_DOCUMENTS,
    FALSE_POSITIVE_REPORT_JSON,
    RANDOM_SEED,
    ensure_directories,
)
from src.data_generator import generate_dataset, generate_edge_case_samples
from src.ml_model import train_and_evaluate_models
from src.pipeline import DLPScanner
from src.rules import demonstrate_false_positive_improvements


def run_full_pipeline(num_documents: int = DEFAULT_NUM_DOCUMENTS, seed: int = RANDOM_SEED) -> None:
    """Veri üretimi -> DLP tarama -> False positive raporu -> Pandas -> ML -> Karşılaştırma."""
    ensure_directories()

    print(f"[1/5] {num_documents} adet sentetik doküman üretiliyor (seed={seed})...")
    dataset_summary = generate_dataset(num_documents=num_documents, seed=seed)
    edge_files = generate_edge_case_samples()
    print(f"      Üretildi: {dataset_summary['label_distribution']} | Dosya türleri: {dataset_summary['file_type_distribution']}")
    print(f"      Uç durum test örnekleri: {len(edge_files)} dosya (data/test_samples/)")

    print("[2/5] Kural tabanlı DLP taraması ve false positive karşılaştırması çalıştırılıyor...")
    scanner = DLPScanner()
    scan_records = scanner.scan_directory_for_dataset()
    fp_report = demonstrate_false_positive_improvements()
    FALSE_POSITIVE_REPORT_JSON.write_text(
        json.dumps(fp_report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"      Taranan doküman sayısı: {len(scan_records)}")
    print(f"      False positive örnek sayısı: {len(fp_report)} (tümünde iyileştirme doğrulandı)")

    print("[3/5] Pandas analizleri ve özet grafikler oluşturuluyor...")
    pandas_summary = run_pandas_analysis(scan_records)
    print(f"      Ortalama risk skoru: {pandas_summary['risk_score_stats']['mean']} / 100")

    print("[4/5] Makine öğrenmesi modelleri (Random Forest & Decision Tree) eğitiliyor...")
    ml_result = train_and_evaluate_models(scan_records)
    rf_metrics = ml_result["ml_report"]["random_forest_metrics"]
    dt_metrics = ml_result["ml_report"]["decision_tree_metrics"]
    print(
        f"      Random Forest -> Acc={rf_metrics['accuracy']}, Prec={rf_metrics['precision']}, "
        f"Rec={rf_metrics['recall']}, F1={rf_metrics['f1']}"
    )
    print(
        f"      Decision Tree -> Acc={dt_metrics['accuracy']}, Prec={dt_metrics['precision']}, "
        f"Rec={dt_metrics['recall']}, F1={dt_metrics['f1']}"
    )

    print("[5/5] Rule-Based vs ML karşılaştırma özeti:")
    comp = ml_result["comparison_report"]
    rb_metrics = comp["rule_based_metrics"]
    print(
        f"      Rule-Based    -> Acc={rb_metrics['accuracy']}, Prec={rb_metrics['precision']}, "
        f"Rec={rb_metrics['recall']}, F1={rb_metrics['f1']}"
    )
    print(
        f"      Uyum oranı: %{comp['agreement_rate_pct']} "
        f"(Uyum={comp['agreement_count']}, Uyuşmazlık={comp['disagreement_count']})"
    )
    print("\nTüm çıktılar output/ klasörüne kaydedildi.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="DLP ve Güvenli Doküman Risk Analizörü CLI"
    )
    parser.add_argument(
        "--docs",
        type=int,
        default=DEFAULT_NUM_DOCUMENTS,
        help="Üretilecek sentetik doküman sayısı (en az 600).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=RANDOM_SEED,
        help="Rastgelelik tohumu (seed).",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Pipeline sonrasında FastAPI sunucusunu 127.0.0.1:8000 üzerinde başlat.",
    )
    args = parser.parse_args()

    run_full_pipeline(num_documents=args.docs, seed=args.seed)

    if args.serve:
        import uvicorn

        print("\nFastAPI sunucusu başlatılıyor: http://127.0.0.1:8000 (Swagger: /docs)")
        uvicorn.run("src.api:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
