"""Açıklanabilir 0–100 risk skoru hesaplama ve DLP karar mekanizması."""

from dataclasses import dataclass
from typing import Dict, List

from src.config import (
    CO_OCCURRENCE_BONUS,
    KEYWORD_WITH_DATA_AMPLIFIER,
    RISK_LOW_MAX,
    RISK_MEDIUM_MAX,
    RULE_BASED_SENSITIVE_THRESHOLD,
    RULE_SCORE_CONFIG,
)
from src.rules import Finding


@dataclass(frozen=True)
class RiskAssessment:
    """Bir dokümanın deterministik risk skoru, seviyesi ve DLP kararını tutar."""

    risk_score: int
    risk_level: str
    decision: str
    rule_based_label: str
    reason: str
    score_breakdown: Dict[str, object]


def calculate_rule_points(finding_type: str, count: int) -> int:
    """Belirli bir bulgu türü ve sayısı için azalan verimli puan hesaplar."""
    if count <= 0:
        return 0
    cfg = RULE_SCORE_CONFIG[finding_type]
    base = int(cfg["base"])
    per_extra = int(cfg["per_extra"])
    cap = int(cfg["cap"])
    raw_points = base + (count - 1) * per_extra
    return min(raw_points, cap)


def classify_risk_level(risk_score: int) -> str:
    """0–100 risk skorunu LOW / MEDIUM / HIGH seviyesine eşler."""
    if risk_score <= RISK_LOW_MAX:
        return "LOW"
    if risk_score <= RISK_MEDIUM_MAX:
        return "MEDIUM"
    return "HIGH"


def map_decision(risk_level: str) -> str:
    """Risk seviyesini ALLOW / REVIEW / QUARANTINE kararına eşler."""
    mapping = {
        "LOW": "ALLOW",
        "MEDIUM": "REVIEW",
        "HIGH": "QUARANTINE",
    }
    return mapping[risk_level]


def assess_risk(findings: List[Finding]) -> RiskAssessment:
    """Bulgu listesi üzerinden deterministik, açıklanabilir risk değerlendirmesi üretir."""
    if not findings:
        return RiskAssessment(
            risk_score=0,
            risk_level="LOW",
            decision="ALLOW",
            rule_based_label="SAFE",
            reason="Herhangi bir hassas veri örüntüsü tespit edilmedi.",
            score_breakdown={
                "per_rule_points": {},
                "base_subtotal": 0,
                "distinct_type_count": 0,
                "co_occurrence_bonus": 0,
                "keyword_amplifier": 0,
                "raw_total": 0,
                "final_score": 0,
            },
        )

    per_rule_points: Dict[str, int] = {}
    for finding in sorted(findings, key=lambda f: f.rule_id):
        per_rule_points[finding.finding_type] = calculate_rule_points(
            finding.finding_type, finding.count
        )

    base_subtotal = sum(per_rule_points.values())
    distinct_types = len(per_rule_points)

    co_occurrence_bonus = 0
    for min_types, bonus in CO_OCCURRENCE_BONUS:
        if distinct_types >= min_types:
            co_occurrence_bonus = bonus
            break

    has_keyword = "SECRET_KEYWORD" in per_rule_points
    has_data = any(t != "SECRET_KEYWORD" for t in per_rule_points)
    keyword_amplifier = KEYWORD_WITH_DATA_AMPLIFIER if (has_keyword and has_data) else 0

    raw_total = base_subtotal + co_occurrence_bonus + keyword_amplifier
    final_score = max(0, min(100, raw_total))

    risk_level = classify_risk_level(final_score)
    decision = map_decision(risk_level)
    rule_based_label = (
        "SENSITIVE" if final_score >= RULE_BASED_SENSITIVE_THRESHOLD else "SAFE"
    )

    reason = _build_reason(
        findings=findings,
        distinct_types=distinct_types,
        final_score=final_score,
        risk_level=risk_level,
        decision=decision,
        keyword_amplifier=keyword_amplifier,
    )

    return RiskAssessment(
        risk_score=final_score,
        risk_level=risk_level,
        decision=decision,
        rule_based_label=rule_based_label,
        reason=reason,
        score_breakdown={
            "per_rule_points": per_rule_points,
            "base_subtotal": base_subtotal,
            "distinct_type_count": distinct_types,
            "co_occurrence_bonus": co_occurrence_bonus,
            "keyword_amplifier": keyword_amplifier,
            "raw_total": raw_total,
            "final_score": final_score,
        },
    )


def _build_reason(
    findings: List[Finding],
    distinct_types: int,
    final_score: int,
    risk_level: str,
    decision: str,
    keyword_amplifier: int,
) -> str:
    type_summary = ", ".join(f"{f.finding_type}({f.count})" for f in sorted(findings, key=lambda x: x.rule_id))
    parts = [f"Tespit edilen örüntüler: {type_summary}"]
    if distinct_types >= 2:
        parts.append(f"{distinct_types} farklı hassas veri türü birlikte bulundu")
    if keyword_amplifier > 0:
        parts.append("gizlilik anahtar kelimesi hassas veriyle birleşti")
    parts.append(f"risk skoru {final_score}/100 ({risk_level}) -> {decision}")
    return "; ".join(parts) + "."
