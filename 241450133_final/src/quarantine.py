"""Yüksek riskli (QUARANTINE) sentetik dokümanlar için güvenli karantina yönetimi."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from typing import List, Optional
import uuid

from src.config import BASE_DIR, QUARANTINE_DIR, QUARANTINE_LOG_PATH
from src.risk_scorer import RiskAssessment
from src.rules import Finding


@dataclass(frozen=True)
class QuarantineResult:
    """Karantina taşıma işleminin kontrollü sonucu."""

    quarantined: bool
    quarantine_relative_path: Optional[str]
    error_message: Optional[str] = None


def _build_unique_destination(quarantine_dir: Path, source_name: str) -> Path:
    """Aynı isimli dosyanın üzerine yazılmasını önleyen benzersiz hedef yolu üretir."""
    safe_base = Path(source_name).name
    stem = Path(safe_base).stem
    suffix = Path(safe_base).suffix

    candidate = quarantine_dir / safe_base
    if not candidate.exists():
        return candidate

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    short_id = uuid.uuid4().hex[:8]
    unique_name = f"{stem}__{timestamp}_{short_id}{suffix}"
    candidate = quarantine_dir / unique_name

    counter = 1
    while candidate.exists():
        candidate = quarantine_dir / f"{stem}__{timestamp}_{short_id}_{counter}{suffix}"
        counter += 1
    return candidate


def _append_quarantine_log(log_path: Path, entry: dict) -> None:
    """Karantina olayını JSON Lines formatında kayıt altına alır."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def quarantine_file(
    source_path: Path,
    relative_name: str,
    findings: List[Finding],
    assessment: RiskAssessment,
    base_dir: Optional[Path] = None,
    quarantine_dir: Optional[Path] = None,
    log_path: Optional[Path] = None,
) -> QuarantineResult:
    """QUARANTINE kararı verilen sentetik dosyayı güvenli karantina klasörüne taşır.

    Kontroller:
    1. Yalnızca `base_dir` içindeki dosyalar taşınabilir.
    2. Karantina klasörü `base_dir` klasöründen ayrı olmalıdır.
    3. Mevcut bir dosyanın üzerine asla yazılmaz.
    4. Taşıma nedeni, kurallar ve risk skoru loglanır.
    5. Taşıma başarısızlığı uygulamayı çökertmez.
    """
    if assessment.decision != "QUARANTINE":
        return QuarantineResult(quarantined=False, quarantine_relative_path=None)

    base_resolved = (base_dir or BASE_DIR).resolve()
    quarantine_resolved = (quarantine_dir or QUARANTINE_DIR).resolve()
    target_log = log_path or QUARANTINE_LOG_PATH

    if quarantine_resolved == base_resolved:
        return QuarantineResult(
            quarantined=False,
            quarantine_relative_path=None,
            error_message="Karantina klasörü normal tarama klasörüyle aynı olamaz.",
        )

    try:
        quarantine_resolved.relative_to(base_resolved)
    except ValueError:
        pass
    else:
        return QuarantineResult(
            quarantined=False,
            quarantine_relative_path=None,
            error_message="Karantina klasörü normal tarama klasörünün alt dizini olamaz.",
        )

    source_resolved = source_path.resolve()
    try:
        source_resolved.relative_to(base_resolved)
    except ValueError:
        return QuarantineResult(
            quarantined=False,
            quarantine_relative_path=None,
            error_message="Yalnızca güvenli tarama klasöründeki sentetik dosyalar karantinaya alınabilir.",
        )

    if not source_resolved.exists() or not source_resolved.is_file():
        return QuarantineResult(
            quarantined=False,
            quarantine_relative_path=None,
            error_message="Karantinaya taşınacak kaynak dosya bulunamadı.",
        )

    try:
        quarantine_resolved.mkdir(parents=True, exist_ok=True)
        destination = _build_unique_destination(quarantine_resolved, relative_name)
        shutil.move(str(source_resolved), str(destination))
    except OSError:
        return QuarantineResult(
            quarantined=False,
            quarantine_relative_path=None,
            error_message="Dosya karantina klasörüne taşınırken sistem hatası oluştu.",
        )

    rel_quarantine = f"quarantine/{destination.name}"
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "original_filename": relative_name,
        "quarantined_filename": destination.name,
        "quarantine_path": rel_quarantine,
        "risk_score": assessment.risk_score,
        "risk_level": assessment.risk_level,
        "decision": assessment.decision,
        "triggered_rules": [f.rule_id for f in findings],
        "detected_types": [f.finding_type for f in findings],
        "finding_counts": {f.finding_type: f.count for f in findings},
        "reason": assessment.reason,
    }
    try:
        _append_quarantine_log(target_log, log_entry)
    except OSError:
        return QuarantineResult(
            quarantined=True,
            quarantine_relative_path=rel_quarantine,
            error_message="Dosya taşındı ancak karantina günlüğü yazılamadı.",
        )

    return QuarantineResult(quarantined=True, quarantine_relative_path=rel_quarantine)
