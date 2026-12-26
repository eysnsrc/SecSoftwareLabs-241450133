"""Uçtan uca DLP analiz hattı (Validate -> Parse -> Rules -> Risk -> ML -> Decision -> Quarantine)."""

from datetime import datetime, timezone
import csv
from pathlib import Path
from threading import Lock
from typing import Dict, List, Optional

from src.config import BASE_DIR, LABELS_PATH, MODEL_PATH, QUARANTINE_DIR, QUARANTINE_LOG_PATH
from src.features import extract_features
from src.ml_model import DLPClassifier
from src.parser import parse_document
from src.quarantine import quarantine_file
from src.risk_scorer import assess_risk
from src.rules import scan_text_rules
from src.validator import validate_file_path


class DLPScanner:
    """Tüm DLP tarama aşamalarını yönetir ve çalışma zamanı olay/istatistik belleğini tutar."""

    def __init__(
        self,
        base_dir: Optional[Path] = None,
        quarantine_dir: Optional[Path] = None,
        quarantine_log_path: Optional[Path] = None,
        model_path: Optional[Path] = None,
    ) -> None:
        self.base_dir = base_dir or BASE_DIR
        self.quarantine_dir = quarantine_dir or QUARANTINE_DIR
        self.quarantine_log_path = quarantine_log_path or QUARANTINE_LOG_PATH
        self.classifier = DLPClassifier(model_path=model_path or MODEL_PATH)
        self._lock = Lock()
        self._scan_history: List[Dict[str, object]] = []

    def scan_file(
        self,
        filename: str,
        apply_quarantine: bool = False,
        record_history: bool = True,
    ) -> Dict[str, object]:
        """Tek bir dokümanı güvenli biçimde doğrular, ayrıştırır ve analiz eder."""
        validated = validate_file_path(
            raw_filename=filename,
            base_dir=self.base_dir,
            quarantine_dir=self.quarantine_dir,
        )
        parsed = parse_document(validated)
        findings = scan_text_rules(parsed.text)
        assessment = assess_risk(findings)
        features = extract_features(parsed, findings)

        ml_prediction, ml_confidence = self.classifier.predict(features)

        quarantined = False
        quarantine_path: Optional[str] = None
        quarantine_error: Optional[str] = None

        if apply_quarantine and assessment.decision == "QUARANTINE":
            q_result = quarantine_file(
                source_path=validated.resolved_path,
                relative_name=validated.relative_name,
                findings=findings,
                assessment=assessment,
                base_dir=self.base_dir,
                quarantine_dir=self.quarantine_dir,
                log_path=self.quarantine_log_path,
            )
            quarantined = q_result.quarantined
            quarantine_path = q_result.quarantine_relative_path
            quarantine_error = q_result.error_message

        timestamp = datetime.now(timezone.utc).isoformat()
        result: Dict[str, object] = {
            "filename": validated.relative_name,
            "file_type": parsed.file_type,
            "file_size": parsed.size_bytes,
            "risk_score": assessment.risk_score,
            "risk_level": assessment.risk_level,
            "decision": assessment.decision,
            "rule_based_label": assessment.rule_based_label,
            "findings": [finding.to_dict() for finding in findings],
            "detected_types": [finding.finding_type for finding in findings],
            "finding_counts": {finding.finding_type: finding.count for finding in findings},
            "score_breakdown": assessment.score_breakdown,
            "ml_prediction": ml_prediction,
            "ml_sensitive_probability": ml_confidence,
            "reason": assessment.reason,
            "quarantined": quarantined,
            "quarantine_path": quarantine_path,
            "quarantine_error": quarantine_error,
            "timestamp": timestamp,
        }

        if record_history:
            with self._lock:
                self._scan_history.append(result)

        return result

    def scan_directory_for_dataset(
        self,
        labels_path: Optional[Path] = None,
    ) -> List[Dict[str, object]]:
        """Veri seti manifestosundaki (labels.csv) tüm dosyaları karantina uygulamadan tarar."""
        target_labels = labels_path or LABELS_PATH
        records: List[Dict[str, object]] = []

        with target_labels.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                filename = row["filename"]
                validated = validate_file_path(
                    raw_filename=filename,
                    base_dir=self.base_dir,
                    quarantine_dir=self.quarantine_dir,
                )
                parsed = parse_document(validated)
                findings = scan_text_rules(parsed.text)
                assessment = assess_risk(findings)
                features = extract_features(parsed, findings)

                rec: Dict[str, object] = {
                    "filename": validated.relative_name,
                    "file_type": parsed.file_type,
                    "file_size": parsed.size_bytes,
                    "label": row["label"],
                    "category": row["category"],
                    "template_group": row["template_group"],
                    "split": row["split"],
                    "risk_score": assessment.risk_score,
                    "risk_level": assessment.risk_level,
                    "decision": assessment.decision,
                    "rule_based_label": assessment.rule_based_label,
                    "reason": assessment.reason,
                }
                rec.update(features)
                records.append(rec)

        return records

    def get_incidents(self) -> List[Dict[str, object]]:
        """REVIEW veya QUARANTINE kararı verilen tarama olaylarını döndürür."""
        with self._lock:
            incidents = [
                {
                    "filename": item["filename"],
                    "risk_score": item["risk_score"],
                    "risk_level": item["risk_level"],
                    "decision": item["decision"],
                    "detected_types": item["detected_types"],
                    "finding_counts": item["finding_counts"],
                    "ml_prediction": item["ml_prediction"],
                    "reason": item["reason"],
                    "quarantined": item["quarantined"],
                    "quarantine_path": item["quarantine_path"],
                    "timestamp": item["timestamp"],
                }
                for item in self._scan_history
                if item["decision"] in {"REVIEW", "QUARANTINE"}
            ]
        return incidents

    def get_stats(self) -> Dict[str, object]:
        """Uygulama çalıştığı sürece yapılan gerçek taramaların istatistiklerini döndürür."""
        with self._lock:
            history = list(self._scan_history)

        risk_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
        decision_dist = {"ALLOW": 0, "REVIEW": 0, "QUARANTINE": 0}
        finding_type_dist: Dict[str, int] = {}
        file_type_dist: Dict[str, int] = {}
        rule_counts: Dict[str, int] = {}
        quarantine_count = 0

        for item in history:
            rl = str(item["risk_level"])
            dec = str(item["decision"])
            ft = str(item["file_type"])
            risk_dist[rl] = risk_dist.get(rl, 0) + 1
            decision_dist[dec] = decision_dist.get(dec, 0) + 1
            file_type_dist[ft] = file_type_dist.get(ft, 0) + 1
            if item.get("quarantined"):
                quarantine_count += 1

            for finding in item["findings"]:  # type: ignore[union-attr]
                f_type = str(finding["type"])
                r_id = str(finding["rule_id"])
                f_count = int(finding["count"])
                finding_type_dist[f_type] = finding_type_dist.get(f_type, 0) + f_count
                rule_counts[r_id] = rule_counts.get(r_id, 0) + 1

        top_rules = [
            {"rule_id": r_id, "triggered_scans": cnt}
            for r_id, cnt in sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)
        ]

        return {
            "total_scanned": len(history),
            "risk_level_distribution": risk_dist,
            "decision_distribution": decision_dist,
            "finding_type_distribution": finding_type_dist,
            "file_type_distribution": file_type_dist,
            "top_triggered_rules": top_rules,
            "quarantine_count": quarantine_count,
        }

    def clear_history(self) -> None:
        """Test izolasyonu için çalışma zamanı tarama belleğini temizler."""
        with self._lock:
            self._scan_history.clear()
