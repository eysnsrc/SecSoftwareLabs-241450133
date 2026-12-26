"""Risk skoru, karar eşikleri, determinizm ve güvenli karantina testleri."""

from pathlib import Path
import json

from src.quarantine import quarantine_file
from src.risk_scorer import assess_risk
from src.rules import scan_text_rules


def test_low_medium_high_and_decisions() -> None:
    # LOW / ALLOW (0 bulgu)
    low = assess_risk(scan_text_rules("Normal kurumsal duyuru metni."))
    assert low.risk_score == 0
    assert low.risk_level == "LOW"
    assert low.decision == "ALLOW"

    # LOW / ALLOW (tek e-posta otomatik yüksek risk olmamalı)
    single_email = assess_risk(scan_text_rules("Genel bilgi için info@ornekfirma.example"))
    assert single_email.risk_level == "LOW"
    assert single_email.decision == "ALLOW"

    # MEDIUM / REVIEW (e-posta + telefon birlikte)
    medium = assess_risk(
        scan_text_rules("İletişim: ali@ornek.example ve telefon +90 500 222 33 44")
    )
    assert 30 <= medium.risk_score <= 59
    assert medium.risk_level == "MEDIUM"
    assert medium.decision == "REVIEW"

    # HIGH / QUARANTINE (kart benzeri + gizlilik kelimesi + e-posta)
    high = assess_risk(
        scan_text_rules(
            "CONFIDENTIAL kayıt: ali@ornek.example test kart 4111-1111-1111-1111"
        )
    )
    assert 60 <= high.risk_score <= 100
    assert high.risk_level == "HIGH"
    assert high.decision == "QUARANTINE"
    assert high.score_breakdown["co_occurrence_bonus"] > 0
    assert high.score_breakdown["keyword_amplifier"] > 0


def test_determinism_same_input_same_output() -> None:
    text = "SECRET: +90 500 999 88 77 ve test@ornek.example"
    r1 = assess_risk(scan_text_rules(text))
    r2 = assess_risk(scan_text_rules(text))
    assert r1 == r2


def test_quarantine_moves_logs_and_prevents_overwrite(isolated_dirs: dict[str, Path]) -> None:
    base = isolated_dirs["base_dir"]
    qdir = isolated_dirs["quarantine_dir"]
    log_path = isolated_dirs["log_path"]

    # Karantina klasöründe zaten aynı isimde bir dosya var olsun
    existing = qdir / "risky.txt"
    existing.write_text("eski karantina dosyası", encoding="utf-8")

    source = base / "risky.txt"
    content = "TOP SECRET test kart 4111-1111-1111-1111 demo@ornek.example"
    source.write_text(content, encoding="utf-8")

    findings = scan_text_rules(content)
    assessment = assess_risk(findings)
    assert assessment.decision == "QUARANTINE"

    result = quarantine_file(
        source_path=source,
        relative_name="risky.txt",
        findings=findings,
        assessment=assessment,
        base_dir=base,
        quarantine_dir=qdir,
        log_path=log_path,
    )

    assert result.quarantined is True
    assert not source.exists()
    # Eski dosya ezilmemiş olmalı
    assert existing.read_text(encoding="utf-8") == "eski karantina dosyası"
    assert result.quarantine_relative_path is not None
    assert result.quarantine_relative_path != "quarantine/risky.txt"

    # Log kaydı doğrula
    entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 1
    assert entries[0]["risk_score"] == assessment.risk_score
    assert "DLP-003" in entries[0]["triggered_rules"]


def test_quarantine_rejects_same_directory_as_base(isolated_dirs: dict[str, Path]) -> None:
    base = isolated_dirs["base_dir"]
    source = base / "risky.txt"
    content = "TOP SECRET test kart 4111-1111-1111-1111"
    source.write_text(content, encoding="utf-8")

    findings = scan_text_rules(content)
    assessment = assess_risk(findings)

    result = quarantine_file(
        source_path=source,
        relative_name="risky.txt",
        findings=findings,
        assessment=assessment,
        base_dir=base,
        quarantine_dir=base,
        log_path=isolated_dirs["log_path"],
    )
    assert result.quarantined is False
    assert source.exists()
