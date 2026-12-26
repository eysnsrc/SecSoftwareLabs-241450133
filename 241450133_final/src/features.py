"""Makine öğrenmesi modeli için sayısal özellik (feature) çıkarımı."""

from typing import Dict, List

from src.parser import ParsedDocument
from src.rules import Finding

# ML modelinde kullanılan sabit sıralı özellik listesi.
# Not: Veri sızıntısını önlemek için `risk_score`, `risk_level`, `decision` ve `label`
# KESİNLİKLE özellik olarak kullanılmaz!
FEATURE_COLUMNS: List[str] = [
    "email_count",
    "phone_count",
    "card_like_count",
    "secret_keyword_count",
    "id_like_count",
    "total_finding_count",
    "unique_finding_types",
    "file_size",
    "document_length",
    "word_count",
    "line_count",
    "avg_line_length",
    "digit_ratio",
    "uppercase_ratio",
    "finding_density_per_1000_chars",
    "file_type_txt",
    "file_type_csv",
    "file_type_json",
]


def extract_features(document: ParsedDocument, findings: List[Finding]) -> Dict[str, float]:
    """Ayrıştırılmış doküman ve kural bulgularından ML özellik sözlüğü üretir."""
    counts = {
        "EMAIL": 0,
        "PHONE": 0,
        "CARD_LIKE": 0,
        "SECRET_KEYWORD": 0,
        "ID_LIKE": 0,
    }
    for finding in findings:
        if finding.finding_type in counts:
            counts[finding.finding_type] += finding.count

    text = document.text
    doc_length = len(text)
    words = text.split()
    word_count = len(words)
    lines = text.splitlines() if text else []
    line_count = len(lines)
    avg_line_length = (doc_length / line_count) if line_count > 0 else 0.0

    digit_count = sum(1 for ch in text if ch.isdigit())
    upper_count = sum(1 for ch in text if ch.isupper())
    alpha_count = sum(1 for ch in text if ch.isalpha())

    digit_ratio = (digit_count / doc_length) if doc_length > 0 else 0.0
    uppercase_ratio = (upper_count / alpha_count) if alpha_count > 0 else 0.0

    total_finding_count = sum(counts.values())
    unique_finding_types = sum(1 for val in counts.values() if val > 0)
    finding_density = (
        (total_finding_count / max(doc_length, 1)) * 1000.0
    )

    return {
        "email_count": float(counts["EMAIL"]),
        "phone_count": float(counts["PHONE"]),
        "card_like_count": float(counts["CARD_LIKE"]),
        "secret_keyword_count": float(counts["SECRET_KEYWORD"]),
        "id_like_count": float(counts["ID_LIKE"]),
        "total_finding_count": float(total_finding_count),
        "unique_finding_types": float(unique_finding_types),
        "file_size": float(document.size_bytes),
        "document_length": float(doc_length),
        "word_count": float(word_count),
        "line_count": float(line_count),
        "avg_line_length": round(avg_line_length, 4),
        "digit_ratio": round(digit_ratio, 6),
        "uppercase_ratio": round(uppercase_ratio, 6),
        "finding_density_per_1000_chars": round(finding_density, 4),
        "file_type_txt": 1.0 if document.file_type == ".txt" else 0.0,
        "file_type_csv": 1.0 if document.file_type == ".csv" else 0.0,
        "file_type_json": 1.0 if document.file_type == ".json" else 0.0,
    }
