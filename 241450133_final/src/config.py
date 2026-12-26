"""Proje genelinde kullanılan sabitler, dizin yolları, eşikler ve ağırlıklar."""

from pathlib import Path
from typing import Dict, FrozenSet, Tuple

# Ana dizin yolları
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = PROJECT_ROOT / "data"
BASE_DIR: Path = DATA_DIR / "raw"
QUARANTINE_DIR: Path = DATA_DIR / "quarantine"
TEST_SAMPLES_DIR: Path = DATA_DIR / "test_samples"
LABELS_PATH: Path = DATA_DIR / "labels.csv"

OUTPUT_DIR: Path = PROJECT_ROOT / "output"
DOCS_DIR: Path = PROJECT_ROOT / "docs"
QUARANTINE_LOG_PATH: Path = OUTPUT_DIR / "quarantine_log.jsonl"
SCAN_RESULTS_CSV: Path = OUTPUT_DIR / "scan_results.csv"
MODEL_PATH: Path = OUTPUT_DIR / "dlp_model.joblib"
MODEL_METRICS_JSON: Path = OUTPUT_DIR / "ml_metrics.json"
COMPARISON_JSON: Path = OUTPUT_DIR / "rule_vs_ml_comparison.json"
DISAGREEMENTS_CSV: Path = OUTPUT_DIR / "rule_vs_ml_disagreements.csv"
PANDAS_SUMMARY_JSON: Path = OUTPUT_DIR / "pandas_analysis_summary.json"
FALSE_POSITIVE_REPORT_JSON: Path = OUTPUT_DIR / "false_positive_report.json"

# Dosya güvenliği ayarları
ALLOWED_EXTENSIONS: FrozenSet[str] = frozenset({".txt", ".csv", ".json"})
MAX_FILE_SIZE_BYTES: int = 2 * 1024 * 1024  # 2 MB

# Tekrarlanabilirlik ayarı (seed)
RANDOM_SEED: int = 42

# Sentetik veri seti ayarları
DEFAULT_NUM_DOCUMENTS: int = 720  # 360 SAFE + 360 SENSITIVE (>= 600 zorunluluğu)

# Risk seviyesi eşikleri (0–100)
# LOW:      0 - 29  -> ALLOW
# MEDIUM:  30 - 59  -> REVIEW
# HIGH:    60 - 100 -> QUARANTINE
RISK_LOW_MAX: int = 29
RISK_MEDIUM_MAX: int = 59
RULE_BASED_SENSITIVE_THRESHOLD: int = 30

# Kural tabanlı risk ağırlıkları
RULE_SCORE_CONFIG: Dict[str, Dict[str, object]] = {
    "EMAIL": {
        "base": 14,
        "per_extra": 4,
        "cap": 30,
        "severity": "MEDIUM",
    },
    "PHONE": {
        "base": 16,
        "per_extra": 5,
        "cap": 34,
        "severity": "MEDIUM",
    },
    "CARD_LIKE": {
        "base": 48,
        "per_extra": 14,
        "cap": 76,
        "severity": "HIGH",
    },
    "SECRET_KEYWORD": {
        "base": 22,
        "per_extra": 7,
        "cap": 42,
        "severity": "HIGH",
    },
    "ID_LIKE": {
        "base": 42,
        "per_extra": 12,
        "cap": 68,
        "severity": "HIGH",
    },
}

# Farklı hassas veri türlerinin birlikte bulunması (co-occurrence) bonusları
CO_OCCURRENCE_BONUS: Tuple[Tuple[int, int], ...] = (
    (4, 30),
    (3, 22),
    (2, 12),
)

# Gizlilik anahtar kelimesi + PII/finansal veri birlikte bulunduğunda ek çarpan bonusu
KEYWORD_WITH_DATA_AMPLIFIER: int = 10


def ensure_directories() -> None:
    """Gerekli çalışma dizinlerinin mevcut olduğundan emin olur."""
    for directory in (
        DATA_DIR,
        BASE_DIR,
        QUARANTINE_DIR,
        TEST_SAMPLES_DIR,
        OUTPUT_DIR,
        DOCS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)
