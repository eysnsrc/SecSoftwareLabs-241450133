"""Kural tabanlı DLP hassas veri tespit motoru ve yanlış pozitif (false positive) kontrolleri."""

from dataclasses import dataclass, field
import re
from typing import Dict, List, Pattern, Tuple

from src.config import RULE_SCORE_CONFIG
from src.masking import mask_value


@dataclass(frozen=True)
class Finding:
    """Tek bir DLP kuralının dokümandaki tespit özeti."""

    rule_id: str
    rule_name: str
    finding_type: str
    count: int
    severity: str
    reason: str
    masked_samples: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        """API ve rapor çıktıları için maskeli sözlük temsili."""
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "type": self.finding_type,
            "finding_type": self.finding_type,
            "count": self.count,
            "severity": self.severity,
            "reason": self.reason,
            "masked_samples": list(self.masked_samples),
        }


# --- Derlenmiş regex örüntüleri ---

# DLP-001: E-posta örüntüsü (geçerli TLD uzunluğu, başında/sonunda nokta veya tire yok)
EMAIL_PATTERN: Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"[A-Za-z0-9][A-Za-z0-9._%+\-]{0,62}"
    r"@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,15}"
    r"(?![A-Za-z0-9._%+\-])"
)

# DLP-002: Telefon numarası örüntüsü (Türkiye +90/05xx/02xx/03xx veya uluslararası/yerel 10-12 haneli)
# Tarih (2026-12-26), saat ve sürüm numaralarından (1.2.3.4) kaçınacak şekilde tasarlanmıştır.
PHONE_PATTERN: Pattern[str] = re.compile(
    r"(?<!\d)(?<!\.)(?:"
    r"\+90[\s\-.]?(?:\(?\d{3}\)?[\s\-.]?)\d{3}[\s\-.]?\d{2}[\s\-.]?\d{2}"
    r"|0[\s\-.]?\(?[2-5]\d{2}\)?[\s\-.]?\d{3}[\s\-.]?\d{2}[\s\-.]?\d{2}"
    r"|\+1[\s\-.]?\(?[2-9]\d{2}\)?[\s\-.]?[2-9]\d{2}[\s\-.]?\d{4}"
    r"|\+[2-9]\d{1,2}[\s\-.]\(?\d{2,4}\)?[\s\-.]\d{3,4}[\s\-.]\d{2,4}"
    r"|\([2-5]\d{2}\)[\s\-.]?\d{3}[\s\-.]?\d{2,4}(?:[\s\-.]?\d{2})?"
    r")(?!\d)(?!\.)"
)

# DLP-003: Ödeme kartına benzeyen 13–19 haneli sayı dizileri
# Ham regex (false-positive karşılaştırması için) ve iyileştirilmiş Luhn+IIN doğrulaması ayrıdır.
NAIVE_CARD_PATTERN: Pattern[str] = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
CARD_CANDIDATE_PATTERN: Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:\d{4}[ \-]\d{4}[ \-]\d{4}[ \-]\d{4}"
    r"|\d{4}[ \-]\d{6}[ \-]\d{5}"
    r"|\d{13,19})"
    r"(?![A-Za-z0-9])"
)

# DLP-004: Gizlilik belirten anahtar kelimeler (büyük/küçük harf duyarsız, tam kelime sınırı)
NAIVE_SECRET_PATTERN: Pattern[str] = re.compile(
    r"(secret|confidential|internal|restricted|gizli)",
    re.IGNORECASE,
)

SECRET_KEYWORDS: Tuple[str, ...] = (
    "top secret",
    "secret",
    "confidential",
    "strictly internal",
    "internal only",
    "internal use only",
    "internal",
    "restricted",
    "private key",
    "api_key",
    "access_token",
    "password",
    "hizmete özel",
    "çok gizli",
    "gizli",
    "kurum içi",
)

SECRET_KEYWORD_PATTERN: Pattern[str] = re.compile(
    r"(?<!\w)(" + "|".join(re.escape(kw) for kw in SECRET_KEYWORDS) + r")(?!\w)",
    re.IGNORECASE,
)

# Olumsuzlayıcı veya zararsız bağlam ifadeleri (false positive azaltma)
BENIGN_KEYWORD_PREFIXES: Pattern[str] = re.compile(
    r"(?:not|non[\s\-]?|no\s+longer|değildir|değil|harici\s+ve)\s+$",
    re.IGNORECASE,
)
BENIGN_INTERNAL_FOLLOWERS: Pattern[str] = re.compile(
    r"^\s+(?:meeting\s+room|conference\s+room|cafe|stairs|garden|portal\s+help|"
    r"toplantı\s+odası|merdiven|bahçe|link|audit\s+guide|faq)",
    re.IGNORECASE,
)
BENIGN_POLICY_MARKERS: Tuple[str, ...] = (
    "policy regarding confidential",
    "example of a confidential",
    "classification label such as confidential",
    "not confidential",
    "gizli değildir",
    "eğitim amaçlı örnek",
)

# DLP-005: 11 haneli kimlik benzeri sentetik numara örüntüsü
NAIVE_ID_PATTERN: Pattern[str] = re.compile(r"\b\d{11}\b")
ID_CANDIDATE_PATTERN: Pattern[str] = re.compile(r"(?<![A-Za-z0-9\-])[1-9]\d{10}(?![A-Za-z0-9\-])")
ID_CONTEXT_RE: Pattern[str] = re.compile(
    r"(?:id|kimlik|tckn|tc\s*no|identity|national|vatandaş|personel\s*kimlik|ssn_tr|no)\s*[:=\-#]?\s*$",
    re.IGNORECASE,
)
NON_ID_CONTEXT_RE: Pattern[str] = re.compile(
    r"(?:sipariş|order|kargo|tracking|barkod|barcode|ürün|product|seri|serial|fatura|invoice|timestamp|ref)\s*[:=\-#]?\s*$",
    re.IGNORECASE,
)


def passes_luhn(number: str) -> bool:
    """Bir sayı dizisinin Luhn kontrol basamağı doğrulamasını geçip geçmediğini kontrol eder.

    Not: Luhn doğrulaması tek başına bir numaranın gerçek ödeme kartı olduğunu kanıtlamaz;
    yalnızca rastgele 16 haneli sayıların oluşturduğu yanlış pozitifleri azaltır.
    """
    digits_str = re.sub(r"\D", "", number)
    if not (13 <= len(digits_str) <= 19):
        return False
    # Tüm haneleri aynı olan yapay sayıları reddet (ör. 0000000000000000)
    if len(set(digits_str)) == 1:
        return False

    total = 0
    reverse_digits = [int(ch) for ch in digits_str[::-1]]
    for idx, digit in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


def _has_plausible_card_iin(digits_str: str) -> bool:
    """Ödeme kartı uzunluğu ve temel IIN ön eki kontrolü (sentetik test numaraları dahil)."""
    if len(digits_str) == 15:
        return digits_str.startswith(("34", "37"))
    if len(digits_str) in (13, 16, 19):
        return digits_str[0] in {"3", "4", "5", "6"}
    return False


def _passes_synthetic_id_checksum(digits_str: str) -> bool:
    """11 haneli kimlik benzeri sayıların yapısal kontrol basamağını doğrular.

    Not: Bu fonksiyon yalnızca sentetik veri üzerindeki matematiksel biçim kontrolüdür;
    gerçek kişi doğrulaması yapmaz.
    """
    if len(digits_str) != 11 or not digits_str.isdigit() or digits_str[0] == "0":
        return False
    if len(set(digits_str)) <= 2:
        return False
    digits = [int(ch) for ch in digits_str]
    odd_sum = sum(digits[0:9:2])
    even_sum = sum(digits[1:8:2])
    check_10 = (odd_sum * 7 - even_sum) % 10
    check_11 = sum(digits[0:10]) % 10
    return digits[9] == check_10 and digits[10] == check_11


def _detect_emails(text: str) -> List[str]:
    matches: List[str] = []
    for match in EMAIL_PATTERN.finditer(text):
        value = match.group(0)
        # Yanlış pozitif: dosya uzantısına benzeyen veya geçersiz placeholder'ları ele
        domain = value.split("@", 1)[1].lower()
        if domain.endswith((".png", ".jpg", ".gif", ".css", ".js", ".svg")):
            continue
        if ".." in value:
            continue
        matches.append(value)
    return matches


def _detect_phones(text: str) -> List[str]:
    matches: List[str] = []
    for match in PHONE_PATTERN.finditer(text):
        value = match.group(0).strip()
        digits = re.sub(r"\D", "", value)
        if not (10 <= len(digits) <= 14):
            continue
        # Tarih benzeri (YYYY-MM-DD) veya tekrarlayan tek hane (0000000000) yanlış pozitiflerini ele
        if len(set(digits)) <= 2:
            continue
        if re.match(r"^(?:19|20)\d{2}[\-.]", value):
            continue
        matches.append(value)
    return matches


def _detect_cards(text: str) -> List[str]:
    matches: List[str] = []
    for match in CARD_CANDIDATE_PATTERN.finditer(text):
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if not _has_plausible_card_iin(digits):
            continue
        # Yakın bağlamda açıkça sipariş/barkod/fatura gibi ifade varsa ve yalnızca düz sayıysa dikkatli ol
        start = max(0, match.start() - 24)
        context_before = text[start : match.start()]
        if NON_ID_CONTEXT_RE.search(context_before):
            continue
        if not passes_luhn(digits):
            continue
        matches.append(raw)
    return matches


def _detect_secret_keywords(text: str) -> List[str]:
    matches: List[str] = []
    lower_text = text.lower()
    is_policy_doc = any(marker in lower_text for marker in BENIGN_POLICY_MARKERS)

    for match in SECRET_KEYWORD_PATTERN.finditer(text):
        kw = match.group(0)
        start = max(0, match.start() - 24)
        end = min(len(text), match.end() + 30)
        before = text[start : match.start()]
        after = text[match.end() : end]

        # "not confidential", "non-secret", "gizli değildir" gibi olumsuzlamaları atla
        if BENIGN_KEYWORD_PREFIXES.search(before):
            continue
        # "internal meeting room" gibi fiziksel/zararsız tamlamaları atla
        if kw.lower() == "internal" and BENIGN_INTERNAL_FOLLOWERS.search(after):
            continue
        # Açık eğitim/politika açıklamasıysa tekil "confidential" sözcüğünü bastır
        if is_policy_doc and kw.lower() in {"confidential", "gizli", "secret"}:
            continue

        matches.append(kw)
    return matches


def _detect_id_like(text: str) -> List[str]:
    matches: List[str] = []
    for match in ID_CANDIDATE_PATTERN.finditer(text):
        raw = match.group(0)
        start = max(0, match.start() - 28)
        before = text[start : match.start()]

        # Sipariş / kargo / barkod / ürün kodu bağlamındaki 11 haneli sayıları ele
        if NON_ID_CONTEXT_RE.search(before):
            continue
        # Matematiksel sağlama toplamı geçmeli (rastgele 11 haneli sayıları ele)
        if not _passes_synthetic_id_checksum(raw):
            continue
        # Yalnızca sağlama toplamı geçen veya açık kimlik bağlamında bulunanları raporla
        if ID_CONTEXT_RE.search(before) or _passes_synthetic_id_checksum(raw):
            matches.append(raw)
    return matches


def _build_finding(
    rule_id: str,
    rule_name: str,
    finding_type: str,
    matches: List[str],
    reason: str,
    max_samples: int = 3,
) -> Finding:
    severity = str(RULE_SCORE_CONFIG[finding_type]["severity"])
    unique_masked: List[str] = []
    for item in matches:
        masked = mask_value(finding_type, item)
        if masked not in unique_masked:
            unique_masked.append(masked)
        if len(unique_masked) >= max_samples:
            break

    return Finding(
        rule_id=rule_id,
        rule_name=rule_name,
        finding_type=finding_type,
        count=len(matches),
        severity=severity,
        reason=reason,
        masked_samples=tuple(unique_masked),
    )


def scan_text_rules(text: str) -> List[Finding]:
    """Ortak metin üzerinde tüm kural tabanlı DLP kurallarını çalıştırır."""
    findings: List[Finding] = []

    emails = _detect_emails(text)
    if emails:
        findings.append(
            _build_finding(
                rule_id="DLP-001",
                rule_name="EMAIL_DETECTION",
                finding_type="EMAIL",
                matches=emails,
                reason=f"Dokümanda {len(emails)} adet e-posta adresi örüntüsü tespit edildi.",
            )
        )

    phones = _detect_phones(text)
    if phones:
        findings.append(
            _build_finding(
                rule_id="DLP-002",
                rule_name="PHONE_DETECTION",
                finding_type="PHONE",
                matches=phones,
                reason=f"Dokümanda {len(phones)} adet telefon numarası örüntüsü tespit edildi.",
            )
        )

    cards = _detect_cards(text)
    if cards:
        findings.append(
            _build_finding(
                rule_id="DLP-003",
                rule_name="CARD_LIKE_DETECTION",
                finding_type="CARD_LIKE",
                matches=cards,
                reason=(
                    f"Dokümanda uzunluk, IIN ön eki ve Luhn kontrolünden geçen "
                    f"{len(cards)} adet ödeme kartı benzeri sayı dizisi tespit edildi."
                ),
            )
        )

    keywords = _detect_secret_keywords(text)
    if keywords:
        findings.append(
            _build_finding(
                rule_id="DLP-004",
                rule_name="SECRET_KEYWORD_DETECTION",
                finding_type="SECRET_KEYWORD",
                matches=keywords,
                reason=(
                    f"Dokümanda bağlam filtresinden geçen {len(keywords)} adet "
                    f"gizlilik belirten anahtar kelime tespit edildi."
                ),
            )
        )

    ids = _detect_id_like(text)
    if ids:
        findings.append(
            _build_finding(
                rule_id="DLP-005",
                rule_name="ID_LIKE_DETECTION",
                finding_type="ID_LIKE",
                matches=ids,
                reason=(
                    f"Dokümanda biçim ve kontrol basamağı doğrulamasından geçen "
                    f"{len(ids)} adet sentetik kimlik benzeri örüntü tespit edildi."
                ),
            )
        )

    return findings


def demonstrate_false_positive_improvements() -> List[Dict[str, object]]:
    """Naif kurallar ile iyileştirilmiş kuralların yanlış pozitif karşılaştırmasını döndürür."""
    examples = [
        {
            "case_id": "FP-001",
            "category": "CARD_LIKE",
            "description": "16 basamaklı Luhn kontrolünden geçmeyen sipariş/takip numarası",
            "sample_text": "Sipariş No: 1234-5678-9012-3456 kargoya verildi.",
            "naive_count": len(NAIVE_CARD_PATTERN.findall("Sipariş No: 1234-5678-9012-3456 kargoya verildi.")),
            "improved_count": len(_detect_cards("Sipariş No: 1234-5678-9012-3456 kargoya verildi.")),
            "improvement": "IIN ön eki, bağlam filtresi ve Luhn algoritması eklendi.",
        },
        {
            "case_id": "FP-002",
            "category": "SECRET_KEYWORD",
            "description": "Alt dize olarak 'secret' içeren zararsız kelime ('secretary')",
            "sample_text": "The secretary scheduled the quarterly public seminar.",
            "naive_count": len(NAIVE_SECRET_PATTERN.findall("The secretary scheduled the quarterly public seminar.")),
            "improved_count": len(_detect_secret_keywords("The secretary scheduled the quarterly public seminar.")),
            "improvement": "Tam kelime sınırı (word boundary) eşleştirmesi uygulandı.",
        },
        {
            "case_id": "FP-003",
            "category": "SECRET_KEYWORD",
            "description": "Olumsuzlanmış gizlilik ifadesi ('not confidential') ve zararsız 'internal meeting room'",
            "sample_text": "This brochure is not confidential and invites guests to the internal meeting room.",
            "naive_count": len(
                NAIVE_SECRET_PATTERN.findall(
                    "This brochure is not confidential and invites guests to the internal meeting room."
                )
            ),
            "improved_count": len(
                _detect_secret_keywords(
                    "This brochure is not confidential and invites guests to the internal meeting room."
                )
            ),
            "improvement": "Olumsuzlama ön eki ve zararsız tamlama bağlam filtresi eklendi.",
        },
        {
            "case_id": "FP-004",
            "category": "ID_LIKE",
            "description": "11 basamaklı rastgele ürün/kargo takip numarası",
            "sample_text": "Kargo takip numaranız: 48291047362 olarak güncellenmiştir.",
            "naive_count": len(NAIVE_ID_PATTERN.findall("Kargo takip numaranız: 48291047362 olarak güncellenmiştir.")),
            "improved_count": len(_detect_id_like("Kargo takip numaranız: 48291047362 olarak güncellenmiştir.")),
            "improvement": "Kontrol basamağı doğrulaması ve sipariş/kargo bağlam elemesi eklendi.",
        },
    ]
    return examples
