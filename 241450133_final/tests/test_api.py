"""FastAPI REST API uçtan uca entegrasyon testleri."""

from pathlib import Path
from fastapi.testclient import TestClient

from src.api import app, scanner


def test_api_scan_incidents_stats_and_security(
    isolated_dirs: dict[str, Path], monkeypatch
) -> None:
    base = isolated_dirs["base_dir"]
    qdir = isolated_dirs["quarantine_dir"]
    log_path = isolated_dirs["log_path"]

    # API scanner'ını izole test klasörlerine yönlendir
    monkeypatch.setattr(scanner, "base_dir", base)
    monkeypatch.setattr(scanner, "quarantine_dir", qdir)
    monkeypatch.setattr(scanner, "quarantine_log_path", log_path)
    scanner.clear_history()

    (base / "safe_doc.txt").write_text("Sıradan toplantı özeti ve proje takvimi.", encoding="utf-8")
    (base / "review_doc.txt").write_text(
        "Müşteri: ali@ornek.example telefon: +90 500 333 44 55", encoding="utf-8"
    )
    raw_card = "4111-1111-1111-1111"
    (base / "high_doc.txt").write_text(
        f"CONFIDENTIAL kayıt: test@ornek.example kart: {raw_card}", encoding="utf-8"
    )
    (base / "broken.json").write_text('{"bad": [', encoding="utf-8")
    (base / "malware.exe").write_text("not allowed", encoding="utf-8")

    client = TestClient(app)

    # 1. Health
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # 2. ALLOW
    r_safe = client.post("/api/scan", json={"filename": "safe_doc.txt"})
    assert r_safe.status_code == 200
    assert r_safe.json()["decision"] == "ALLOW"
    assert r_safe.json()["risk_level"] == "LOW"

    # 3. REVIEW
    r_review = client.post("/api/scan", json={"filename": "review_doc.txt"})
    assert r_review.status_code == 200
    assert r_review.json()["decision"] == "REVIEW"
    assert r_review.json()["risk_level"] == "MEDIUM"

    # 4. QUARANTINE + maskeleme kontrolü
    r_high = client.post("/api/scan", json={"filename": "high_doc.txt"})
    assert r_high.status_code == 200
    high_body = r_high.json()
    assert high_body["decision"] == "QUARANTINE"
    assert high_body["quarantined"] is True
    assert not (base / "high_doc.txt").exists()
    # Ham kart numarası API yanıtında sızmamalı!
    assert raw_card not in r_high.text

    # 5. Incidents yalnızca REVIEW ve QUARANTINE içermeli
    incidents = client.get("/api/incidents")
    assert incidents.status_code == 200
    inc_data = incidents.json()
    assert inc_data["total_incidents"] == 2
    assert {i["decision"] for i in inc_data["incidents"]} == {"REVIEW", "QUARANTINE"}

    # 6. Stats gerçek tarama sayılarını yansıtmalı
    stats = client.get("/api/stats")
    assert stats.status_code == 200
    st = stats.json()
    assert st["total_scanned"] == 3
    assert st["decision_distribution"]["ALLOW"] == 1
    assert st["decision_distribution"]["REVIEW"] == 1
    assert st["decision_distribution"]["QUARANTINE"] == 1
    assert st["quarantine_count"] == 1

    # 7. Güvenlik / hata durumları
    assert client.post("/api/scan", json={"filename": "../outside/secret.txt"}).status_code == 403
    assert client.post("/api/scan", json={"filename": "malware.exe"}).status_code == 415
    assert client.post("/api/scan", json={"filename": "broken.json"}).status_code == 422
    assert client.post("/api/scan", json={"filename": "missing.txt"}).status_code == 404
