"""Kural tabanlı DLP motoru, false positive kontrolleri ve maskeleme testleri."""

from src.rules import demonstrate_false_positive_improvements, passes_luhn, scan_text_rules


def test_clean_document_produces_no_findings() -> None:
    text = "Haftalık toplantı notları: Sürüm 2.4.1 yayın takvimi onaylandı ve depo envanteri güncellendi."
    assert scan_text_rules(text) == []


def test_individual_rules_detect_and_mask() -> None:
    email = "ayse.demir@sentetik.example"
    phone = "+90 500 123 45 67"
    # Standart Visa sentetik test numarası (Luhn geçerli)
    card = "4111-1111-1111-1111"
    keyword = "confidential"
    # '99' ön ekli, yapısal kontrol basamağı geçerli sentetik kimlik örneği
    # 9,9,1,2,3,4,5,6,7 -> odd: 9+1+3+5+7=25, even: 9+2+4+6=21 -> d10=(175-21)%10=4, sum=50 -> d11=0
    synth_id = "99123456740"

    assert passes_luhn(card) is True

    text = f"İletişim: {email} | Tel: {phone} | Kart: {card} | Sınıf: {keyword} | Kimlik: {synth_id}"
    findings = scan_text_rules(text)
    by_type = {f.finding_type: f for f in findings}

    assert set(by_type.keys()) == {"EMAIL", "PHONE", "CARD_LIKE", "SECRET_KEYWORD", "ID_LIKE"}

    # Maskeleme doğrulaması: ham değerler maskeli örneklerde ASLA bulunmamalı
    assert email not in by_type["EMAIL"].masked_samples
    assert phone not in by_type["PHONE"].masked_samples
    assert card not in by_type["CARD_LIKE"].masked_samples
    assert synth_id not in by_type["ID_LIKE"].masked_samples
    assert by_type["CARD_LIKE"].masked_samples[0].endswith("1111")

    # Tüm zorunlu alanlar dolu olmalı
    for finding in findings:
        d = finding.to_dict()
        assert d["rule_id"]
        assert d["rule_name"]
        assert d["finding_type"]
        assert d["count"] >= 1
        assert d["severity"] in {"LOW", "MEDIUM", "HIGH"}
        assert d["reason"]


def test_false_positive_controls_eliminate_naive_hits() -> None:
    fp_cases = demonstrate_false_positive_improvements()
    assert len(fp_cases) >= 4
    for case in fp_cases:
        assert int(case["naive_count"]) >= 1
        assert int(case["improved_count"]) == 0
