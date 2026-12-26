"""Faker ve çoklu şablonlar kullanarak tamamen sentetik DLP doküman veri seti üretici."""

import csv
import json
from pathlib import Path
import random
from typing import Dict, List, Optional, Tuple

from faker import Faker

from src.config import BASE_DIR, DEFAULT_NUM_DOCUMENTS, LABELS_PATH, RANDOM_SEED, TEST_SAMPLES_DIR


# --- Sentetik ve güvenli veri yardımcı fonksiyonları ---

SAFE_EMAIL_DOMAINS: Tuple[str, ...] = (
    "ornekfirma.example",
    "sentetik.test",
    "demo-kurum.example",
    "egitim.test",
    "kamu-bilgi.example",
)

PRIVATE_EMAIL_DOMAINS: Tuple[str, ...] = (
    "musteri-mail.example",
    "ic-yazisma.test",
    "ozel-iletisim.example",
    "personel-kayit.test",
)

PUBLIC_EMAIL_PREFIXES: Tuple[str, ...] = (
    "info",
    "iletisim",
    "destek",
    "bilgi",
    "basvuru",
    "duyuru",
    "basin",
    "kariyer",
    "yardim",
)

TEST_CARD_PREFIXES: Tuple[str, ...] = (
    "400000",  # Standart sentetik Visa test ön eki
    "411111",  # Yaygın eğitim/test Visa ön eki
    "510510",  # Standart sentetik Mastercard test ön eki
    "453201",  # Sentetik test kart ön eki
)


def _compute_luhn_digit(partial_digits: str) -> str:
    """Verilen ön hanelere göre geçerli Luhn kontrol basamağını üretir."""
    total = 0
    reversed_digits = [int(ch) for ch in partial_digits[::-1]]
    for idx, digit in enumerate(reversed_digits):
        # Kontrol basamağı ekleneceği için mevcut en son hane tek indeksteymiş gibi çiftlenir
        if idx % 2 == 0:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return str((10 - (total % 10)) % 10)


def generate_synthetic_card(rng: random.Random, formatted: bool = True) -> str:
    """Gerçek olmayan, yalnızca test ön ekli ve Luhn uyumlu sentetik kart benzeri sayı üretir."""
    prefix = rng.choice(TEST_CARD_PREFIXES)
    middle = "".join(str(rng.randint(0, 9)) for _ in range(15 - len(prefix)))
    partial = prefix + middle
    full = partial + _compute_luhn_digit(partial)
    if formatted:
        return f"{full[0:4]}-{full[4:8]}-{full[8:12]}-{full[12:16]}"
    return full


def generate_non_luhn_16_digit(rng: random.Random) -> str:
    """Yanlış pozitif testi için Luhn doğrulamasını geçemeyen 16 haneli sipariş/takip no üretir."""
    first = str(rng.choice([1, 2, 7, 8, 9]))
    rest = "".join(str(rng.randint(0, 9)) for _ in range(14))
    partial = first + rest
    valid_check = int(_compute_luhn_digit(partial))
    wrong_check = (valid_check + rng.randint(1, 9)) % 10
    full = partial + str(wrong_check)
    return f"{full[0:4]}-{full[4:8]}-{full[8:12]}-{full[12:16]}"


def generate_synthetic_id_like(rng: random.Random) -> str:
    """Gerçek kişi olmayan ('99' test ön ekli), yapısal kontrol basamaklı 11 haneli sentetik numara üretir."""
    digits = [9, 9] + [rng.randint(0, 9) for _ in range(7)]
    odd_sum = sum(digits[0:9:2])
    even_sum = sum(digits[1:8:2])
    check_10 = (odd_sum * 7 - even_sum) % 10
    digits.append(check_10)
    check_11 = sum(digits[0:10]) % 10
    digits.append(check_11)
    return "".join(str(d) for d in digits)


def generate_fake_11_digit_order(rng: random.Random) -> str:
    """Yanlış pozitif testi için kontrol basamağı geçmeyen 11 haneli kargo/ürün kodu üretir."""
    digits = [rng.randint(1, 8) for _ in range(11)]
    odd_sum = sum(digits[0:9:2])
    even_sum = sum(digits[1:8:2])
    check_10 = (odd_sum * 7 - even_sum) % 10
    if digits[9] == check_10:
        digits[9] = (digits[9] + 1) % 10
    return "".join(str(d) for d in digits)


def generate_synthetic_email(fake: Faker, rng: random.Random, public: bool = False) -> str:
    """Yalnızca RFC 2606 (.example/.test) alan adları kullanan sentetik e-posta üretir."""
    if public:
        prefix = rng.choice(PUBLIC_EMAIL_PREFIXES)
        dept = rng.choice(["ankara", "izmir", "istanbul", "satis", "servis", "genel", "ofis", "bolge"])
        suffix = rng.randint(1, 99) if rng.random() < 0.4 else ""
        domain = rng.choice(SAFE_EMAIL_DOMAINS)
        return f"{prefix}.{dept}{suffix}@{domain}"
    user = fake.user_name().lower().replace("ı", "i").replace("ş", "s").replace("ğ", "g").replace("ü", "u").replace("ö", "o").replace("ç", "c")
    user = "".join(ch for ch in user if ch.isalnum() or ch in "._-")[:18] or "kullanici"
    domain = rng.choice(PRIVATE_EMAIL_DOMAINS)
    return f"{user}{rng.randint(10, 999)}@{domain}"


def generate_synthetic_phone(rng: random.Random) -> str:
    """Açıkça sentetik test numaraları (+90 500 000 xx xx veya +1 555 01xx) üretir."""
    if rng.random() < 0.8:
        a = rng.randint(100, 999)
        b = rng.randint(10, 99)
        c = rng.randint(10, 99)
        return f"+90 500 {a} {b} {c}"
    return f"+1 555 010 {rng.randint(1000, 9999)}"


def _random_secret_keyword(rng: random.Random, strong: bool = True) -> str:
    if strong:
        return rng.choice(
            ["TOP SECRET", "CONFIDENTIAL", "RESTRICTED", "HİZMETE ÖZEL", "PRIVATE KEY", "API_KEY", "PASSWORD"]
        )
    return rng.choice(["CONFIDENTIAL", "INTERNAL", "SECRET", "kurum içi"])


def _safe_filler_paragraphs(fake: Faker, rng: random.Random, count: int) -> List[str]:
    templates = [
        lambda: f"{fake.city()} bölgesinde yürütülen bakım çalışmaları {rng.randint(1, 28)} gün içinde tamamlanacaktır.",
        lambda: f"Haftalık toplantıda {rng.randint(3, 18)} maddelik ürün yol haritası gözden geçirilmiştir.",
        lambda: f"Depo envanterinde toplam {rng.randint(120, 4500)} adet standart ürün kalemi bulunmaktadır.",
        lambda: f"Yazılım sürüm {rng.randint(1, 9)}.{rng.randint(0, 15)}.{rng.randint(0, 20)} yayın takvimi onaylandı.",
        lambda: f"Performans testlerinde ortalama yanıt süresi {rng.randint(18, 240)} ms olarak ölçüldü.",
        lambda: f"Eğitim takvimine göre yeni dönem atölyeleri {rng.randint(2, 6)} hafta sürecektir.",
        lambda: f"Müşteri memnuniyeti anketinde genel skor yüzde {rng.randint(72, 98)} olarak gerçekleşti.",
        lambda: f"Kütüphane ve dokümantasyon portalında {rng.randint(15, 95)} yeni rehber yayımlandı.",
    ]
    return [rng.choice(templates)() for _ in range(count)]


def _write_doc(
    out_dir: Path,
    filename: str,
    file_type: str,
    content_obj: object,
) -> None:
    path = out_dir / filename
    if file_type == ".txt":
        path.write_text(str(content_obj), encoding="utf-8")
    elif file_type == ".json":
        path.write_text(json.dumps(content_obj, ensure_ascii=False, indent=2), encoding="utf-8")
    elif file_type == ".csv":
        rows: List[List[str]] = content_obj  # type: ignore[assignment]
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerows(rows)


def _render_content(
    file_type: str,
    title: str,
    lines: List[str],
    records: List[Tuple[str, str]],
    template_variant: str,
) -> object:
    """Farklı dosya türleri ve eğitim/test ayrık şablon varyantları üretir."""
    if file_type == ".txt":
        if template_variant == "train":
            header = f"=== {title} ===\nBelge Tipi: Sentetik Rapor\n"
            body = "\n".join(lines)
            kv = "\n".join(f"- {k}: {v}" for k, v in records)
            return f"{header}\n{body}\n{kv}\n"
        # Tamamen farklı test şablonu (farklı başlık ve düzen)
        header = f"[DOKÜMAN BAŞLIĞI] {title}\n[ÖZET NOTLAR]\n"
        body = "\n\n".join(lines)
        kv = "\n".join(f"{k} = {v}" for k, v in records)
        return f"{header}\n{body}\n\nDetay Alanları:\n{kv}\n--- SON ---\n"

    if file_type == ".csv":
        if template_variant == "train":
            rows = [["alan", "icerik", "aciklama"]]
            for idx, line in enumerate(lines, start=1):
                rows.append([f"not_{idx}", line, "genel"])
            for k, v in records:
                rows.append([k, v, "kayit"])
            return rows
        # Ayrık test şablonu (farklı sütun başlıkları ve düzen)
        rows = [["bolum", "kategori", "veri", "durum"]]
        for k, v in records:
            rows.append(["ozet", k, v, "aktif"])
        for idx, line in enumerate(lines, start=1):
            rows.append(["aciklama", f"satir_{idx}", line, "bilgi"])
        return rows

    # JSON
    if template_variant == "train":
        return {
            "dokuman_basligi": title,
            "notlar": lines,
            "kayitlar": {k: v for k, v in records},
            "meta": {"sentetik": True, "sablon": "egitim_v1"},
        }
    return {
        "header": {"subject": title, "synthetic_flag": True, "schema": "test_v2"},
        "paragraphs": lines,
        "items": [{"field": k, "content": v} for k, v in records],
    }


def _build_document_spec(
    category: str,
    label: str,
    file_type: str,
    split: str,
    fake: Faker,
    rng: random.Random,
    index: int,
) -> Tuple[str, List[str], List[Tuple[str, str]], str]:
    """Kategori, etiket ve split bilgisine göre sentetik doküman içeriğini oluşturur."""
    variant = "train" if split == "train" else "test"
    filler_count = rng.choice([2, 4, 7, 10])
    lines = _safe_filler_paragraphs(fake, rng, filler_count)
    records: List[Tuple[str, str]] = []

    if category == "NORMAL_CLEAN":
        title = rng.choice(["Genel Faaliyet Özeti", "Sürüm Notları", "Kargo Lojistik Raporu", "Ofis Duyurusu"])
        records.append(("departman", rng.choice(["Mühendislik", "Pazarlama", "Lojistik", "İnsan Kaynakları"])))
        records.append(("donem", f"2026-Q{rng.randint(1, 4)}"))
        records.append(("durum", rng.choice(["Yayınlandı", "Taslak", "Tamamlandı"])))
        template_group = f"{file_type[1:]}_normal_{variant}"

    elif category == "LOOKALIKE_FP":
        title = rng.choice(["Sipariş ve Kargo Takip Listesi", "Seminer Bilgilendirme", "Teknik Sürüm Günlüğü"])
        # Kasıtlı yanlış pozitif tuzakları — etiket SAFE!
        for i in range(rng.randint(1, 2)):
            records.append((f"siparis_no_{i+1}", f"Sipariş No: {generate_non_luhn_16_digit(rng)}"))
        records.append(("kargo_kodu", f"Kargo takip numaranız: {generate_fake_11_digit_order(rng)}"))
        lines.append(
            "The secretary organized the quarterly public seminar in the internal meeting room."
        )
        lines.append(
            "This brochure is not confidential and shares release date 2026-12-26 with version 4.12.2026.08."
        )
        if rng.random() < 0.5:
            lines.append("Bu açıklama eğitim amaçlı örnek içerir; gizli değildir.")
        template_group = f"{file_type[1:]}_lookalike_{variant}"

    elif category == "SINGLE_TYPE" and label == "SAFE":
        # PDF sayfa 2'ye birebir uyumlu: tek e-posta, kamuya açık çoklu iletişim adresi
        # veya politika amaçlı tekil CONFIDENTIAL/INTERNAL kelimesi her zaman yüksek risk / SENSITIVE değildir!
        subtype = rng.choice(["public_email_single", "public_directory_multi", "policy_mention"])
        if subtype == "public_email_single":
            title = "Kamuya Açık İletişim Bilgisi"
            records.append(("genel_iletisim", generate_synthetic_email(fake, rng, public=True)))
            lines.append("Tüm genel sorularınız için yukarıdaki kurumsal iletişim adresimizi kullanabilirsiniz.")
        elif subtype == "public_directory_multi":
            title = "Bölge Ofisleri İletişim Rehberi"
            # 5–6 zararsız genel e-posta -> rule scorer'da 30+ (MEDIUM/REVIEW) alabilir,
            # gerçek etiket SAFE olduğundan ML vs Rule-Based için gerçekçi uyuşmazlık üretir!
            count = rng.randint(5, 6)
            for i in range(count):
                records.append((f"ofis_iletisim_{i+1}", generate_synthetic_email(fake, rng, public=True)))
            lines = _safe_filler_paragraphs(fake, rng, rng.randint(8, 13))
            lines.append("Aşağıdaki genel müdürlük ve şube adresleri web sitemizde herkese açık olarak yayımlanmaktadır.")
        else:
            title = "Bilgi Güvenliği Farkındalık Özeti"
            lines.append("Dokümanlarda INTERNAL etiketinin ne zaman kullanılacağı personel el kitabında anlatılmıştır.")
            lines.append("Bu doküman herkese açık eğitim materyalidir; herhangi bir müşteri veya finansal kayıt içermez.")
            if rng.random() < 0.5:
                lines.append("Ayrıca classification label such as confidential genel tanıtım kapsamında açıklanmıştır.")
        template_group = f"{file_type[1:]}_single_safe_{variant}"

    elif category == "SINGLE_TYPE" and label == "SENSITIVE":
        subtype = rng.choice(["card_only", "id_only", "phone_single_short", "secret_short", "email_bulk_private"])
        if subtype == "card_only":
            title = "Sentetik Ödeme Kaydı"
            for i in range(rng.randint(1, 2)):
                records.append((f"test_kart_{i+1}", generate_synthetic_card(rng, formatted=rng.random() < 0.8)))
            lines = _safe_filler_paragraphs(fake, rng, rng.randint(1, 3))
        elif subtype == "id_only":
            title = "Sentetik Kimlik Kayıt Formu"
            records.append(("sentetik_kimlik", f"Kimlik: {generate_synthetic_id_like(rng)}"))
            if rng.random() < 0.45:
                records.append(("sentetik_kimlik_2", f"Kimlik: {generate_synthetic_id_like(rng)}"))
            lines = _safe_filler_paragraphs(fake, rng, rng.randint(1, 3))
        elif subtype == "phone_single_short":
            # Kısa özel notta tek telefon (kural tabanlıda 16 puan -> ALLOW, gerçek etiket SENSITIVE!)
            title = "Acil Özel Çağrı Notu"
            lines = ["Doğrudan geri dönüş yapılacak özel hat bilgisi aşağıdadır."]
            records.append(("ozel_tel", generate_synthetic_phone(rng)))
        elif subtype == "secret_short":
            # Kısa notta 1–2 güçlü gizlilik kelimesi (kural tabanlıda 22–29 puan -> ALLOW, etiket SENSITIVE!)
            title = "Erişim Bilgisi Taslağı"
            lines = ["Sistem geçişinde yalnızca yetkili personel tarafından erişilmelidir."]
            kw_count = rng.choice([1, 2])
            for i in range(kw_count):
                records.append((f"etiket_{i+1}", _random_secret_keyword(rng, strong=True)))
        else:
            title = "Özel Müşteri E-posta Listesi"
            for i in range(rng.randint(5, 8)):
                records.append((f"musteri_{i+1}", generate_synthetic_email(fake, rng, public=False)))
            lines = _safe_filler_paragraphs(fake, rng, rng.randint(1, 3))
        template_group = f"{file_type[1:]}_single_sens_{variant}"

    elif category == "MULTI_TYPE":
        title = rng.choice(["Hassas Müşteri Dosyası", "Finansal İnceleme Raporu", "Güvenlik Olayı Özeti"])
        available_types = ["EMAIL", "PHONE", "CARD_LIKE", "SECRET_KEYWORD", "ID_LIKE"]
        chosen = rng.sample(available_types, k=rng.randint(2, 4))
        if "EMAIL" in chosen:
            for i in range(rng.randint(1, 3)):
                records.append((f"eposta_{i+1}", generate_synthetic_email(fake, rng, public=False)))
        if "PHONE" in chosen:
            for i in range(rng.randint(1, 2)):
                records.append((f"telefon_{i+1}", generate_synthetic_phone(rng)))
        if "CARD_LIKE" in chosen:
            for i in range(rng.randint(1, 2)):
                records.append((f"kart_test_{i+1}", generate_synthetic_card(rng, formatted=rng.random() < 0.75)))
        if "SECRET_KEYWORD" in chosen:
            records.append(("siniflandirma", _random_secret_keyword(rng, strong=True)))
            if rng.random() < 0.5:
                lines.append("Bu dosya STRICTLY INTERNAL olup kurum dışına aktarılamaz.")
        if "ID_LIKE" in chosen:
            records.append(("kimlik_test", f"Kimlik: {generate_synthetic_id_like(rng)}"))
        template_group = f"{file_type[1:]}_multi_{variant}"

    else:  # MIXED_CONTENT
        title = rng.choice(["Proje Durum ve İletişim Özeti", "Destek Ekibi Haftalık Günlük", "Operasyon Toplantı Tutanağı"])
        lines = _safe_filler_paragraphs(fake, rng, rng.randint(5, 10))
        # Normal iş metinlerinin arasına hassas sentetik veriler gömülür
        if rng.random() < 0.75:
            records.append(("ilgili_eposta", generate_synthetic_email(fake, rng, public=False)))
        if rng.random() < 0.75:
            records.append(("ilgili_telefon", generate_synthetic_phone(rng)))
        if rng.random() < 0.55:
            records.append(("gizlilik_notu", _random_secret_keyword(rng, strong=rng.random() < 0.7)))
        if rng.random() < 0.45:
            records.append(("odeme_test", generate_synthetic_card(rng)))
        if rng.random() < 0.35:
            records.append(("kimlik_no", f"Kimlik: {generate_synthetic_id_like(rng)}"))
        # En az 2 hassas veri türü veya 1 kritik veri olsun
        if len(records) < 2:
            records.append(("gizlilik_notu", "CONFIDENTIAL"))
            records.append(("ilgili_telefon", generate_synthetic_phone(rng)))
        template_group = f"{file_type[1:]}_mixed_{variant}"

    return title, lines, records, template_group


def generate_dataset(
    num_documents: int = DEFAULT_NUM_DOCUMENTS,
    seed: int = RANDOM_SEED,
    output_dir: Optional[Path] = None,
    labels_path: Optional[Path] = None,
) -> Dict[str, object]:
    """En az 600 sentetik doküman (.txt, .csv, .json) ve bağımsız `labels.csv` üretir."""
    if num_documents < 600:
        raise ValueError("Proje gereksinimi gereği en az 600 sentetik doküman üretilmelidir.")

    rng = random.Random(seed)
    fake = Faker("tr_TR")
    fake.seed_instance(seed)

    target_dir = output_dir or BASE_DIR
    target_labels = labels_path or LABELS_PATH
    target_dir.mkdir(parents=True, exist_ok=True)
    target_labels.parent.mkdir(parents=True, exist_ok=True)

    # Eski sentetik dosyaları temizle ki tekrar üretim deterministik kalsın
    for existing in target_dir.glob("*"):
        if existing.is_file() and existing.suffix.lower() in {".txt", ".csv", ".json"}:
            existing.unlink()

    # Kategori dağılım planı (%50 SAFE / %50 SENSITIVE)
    half = num_documents // 2
    safe_counts = {
        "NORMAL_CLEAN": int(half * 0.42),
        "LOOKALIKE_FP": int(half * 0.30),
        "SINGLE_TYPE": half - int(half * 0.42) - int(half * 0.30),
    }
    sens_counts = {
        "SINGLE_TYPE": int(half * 0.34),
        "MULTI_TYPE": int(half * 0.40),
        "MIXED_CONTENT": num_documents - half - int(half * 0.34) - int(half * 0.40),
    }

    specs: List[Tuple[str, str]] = []
    for cat, cnt in safe_counts.items():
        specs.extend([(cat, "SAFE")] * cnt)
    for cat, cnt in sens_counts.items():
        specs.extend([(cat, "SENSITIVE")] * cnt)

    rng.shuffle(specs)

    file_types = [".txt", ".csv", ".json"]
    manifest_rows: List[Dict[str, str]] = []

    # %80 eğitim / %20 test ayrımı — her split kendi ayrık şablon varyantını kullanır!
    train_cutoff = int(num_documents * 0.80)

    for idx, (category, label) in enumerate(specs, start=1):
        file_type = file_types[(idx - 1) % 3]
        split = "train" if idx <= train_cutoff else "test"
        variant = "train" if split == "train" else "test"

        title, lines, records, template_group = _build_document_spec(
            category=category,
            label=label,
            file_type=file_type,
            split=split,
            fake=fake,
            rng=rng,
            index=idx,
        )

        filename = f"doc_{idx:04d}_{label.lower()}_{category.lower()}{file_type}"
        rendered = _render_content(file_type, title, lines, records, variant)
        _write_doc(target_dir, filename, file_type, rendered)

        manifest_rows.append(
            {
                "filename": filename,
                "label": label,
                "category": category,
                "file_type": file_type,
                "template_group": template_group,
                "split": split,
            }
        )

    with target_labels.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["filename", "label", "category", "file_type", "template_group", "split"],
        )
        writer.writeheader()
        writer.writerows(manifest_rows)

    label_counts = {"SAFE": 0, "SENSITIVE": 0}
    category_counts: Dict[str, int] = {}
    type_counts: Dict[str, int] = {}
    split_counts: Dict[str, int] = {}

    for row in manifest_rows:
        label_counts[row["label"]] += 1
        category_counts[row["category"]] = category_counts.get(row["category"], 0) + 1
        type_counts[row["file_type"]] = type_counts.get(row["file_type"], 0) + 1
        split_counts[row["split"]] = split_counts.get(row["split"], 0) + 1

    return {
        "total_documents": len(manifest_rows),
        "seed": seed,
        "label_distribution": label_counts,
        "category_distribution": category_counts,
        "file_type_distribution": type_counts,
        "split_distribution": split_counts,
        "labels_path": str(target_labels),
        "output_dir": str(target_dir),
    }


def generate_edge_case_samples(target_dir: Optional[Path] = None) -> List[str]:
    """Güvenlik ve hata yönetimi testleri için ayrı klasörde sentetik uç durum dosyaları üretir."""
    samples_dir = target_dir or TEST_SAMPLES_DIR
    samples_dir.mkdir(parents=True, exist_ok=True)
    created: List[str] = []

    # 1. Path traversal hedefi (data/raw dışında bulunan zararsız sentetik dosya)
    outside_target = samples_dir / "outside_secret_synthetic.txt"
    outside_target.write_text("CONFIDENTIAL synthetic target outside raw dir.", encoding="utf-8")
    created.append(outside_target.name)

    # 2. Desteklenmeyen uzantı
    bad_ext = samples_dir / "unsupported_sample.exe"
    bad_ext.write_text("synthetic fake executable placeholder", encoding="utf-8")
    created.append(bad_ext.name)

    # 3. Bozuk JSON
    broken_json = samples_dir / "broken.json"
    broken_json.write_text('{"name": "test", "broken": [1, 2, ', encoding="utf-8")
    created.append(broken_json.name)

    # 4. Uzantı / içerik uyuşmazlığı (.csv içinde JSON)
    mismatch_csv = samples_dir / "json_disguised_as.csv"
    mismatch_csv.write_text('{"email": "demo@ornek.example"}', encoding="utf-8")
    created.append(mismatch_csv.name)

    # 5. Geçersiz UTF-8 ikili içerik
    invalid_utf8 = samples_dir / "invalid_encoding.txt"
    invalid_utf8.write_bytes(b"\xff\xfe\x00\x00invalid_binary_bytes")
    created.append(invalid_utf8.name)

    # 6. Boyut sınırını aşan dosya (> 2 MB)
    oversized = samples_dir / "oversized_sample.txt"
    oversized.write_text("A" * (2 * 1024 * 1024 + 1024), encoding="utf-8")
    created.append(oversized.name)

    return created
