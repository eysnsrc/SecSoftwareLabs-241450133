# Mimari, Güvenlik Politikası ve Eşik Gerekçeleri

## 1. Veri Akışı

```
Girdi Dosyası (data/raw/...)
        │
        ▼
[1] Path / Type / Size Validator (src/validator.py)
    - Göreli yol & URL-decode traversal engeli (../, ..\, %2e%2e, mutlak yol, NUL byte)
    - Canonical realpath sınır kontrolü (BASE_DIR dışına çıkış engeli)
    - Symlink bileşeni engeli
    - Karantina dizini dışlama kontrolü
    - Yalnızca .txt / .csv / .json uzantıları
    - Maksimum boyut: 2 MB
        │
        ▼
[2] Güvenli İçerik Ayrıştırıcı (src/parser.py)
    - İkili (binary) imza ve UTF-8 kodlama doğrulaması
    - TXT düz metin, CSV yapılandırılmış okuyucu, JSON şema doğrulamalı düzleştirici
    - Uzantı / içerik uyuşmazlığı tespiti (ör. .csv içinde JSON, .txt içinde PDF)
        │
        ▼
[3] Rule-Based DLP Motoru (src/rules.py + src/masking.py)
    - DLP-001: EMAIL_DETECTION
    - DLP-002: PHONE_DETECTION
    - DLP-003: CARD_LIKE_DETECTION (Uzunluk + IIN + Bağlam + Luhn)
    - DLP-004: SECRET_KEYWORD_DETECTION (Case-insensitive + kelime sınırı + olumsuzlama filtresi)
    - DLP-005: ID_LIKE_DETECTION (11 hane + bağlam + kontrol basamağı)
    - Tüm örnekler log ve API çıktılarında maskelenir.
        │
        ▼
[4] Açıklanabilir Risk Skoru Motoru (src/risk_scorer.py)
    - 0–100 deterministik puanlama
    - LOW (0–29) -> ALLOW
    - MEDIUM (30–59) -> REVIEW
    - HIGH (60–100) -> QUARANTINE
        │
        ▼
[5] ML Sınıflandırıcı (src/features.py + src/ml_model.py)
    - 18 sayısal ve yapısal özellik (risk_score ve label kesinlikle dahil edilmez!)
    - RandomForestClassifier (ana model) + DecisionTreeClassifier (yorumlanabilir temel)
    - SAFE / SENSITIVE tahmini ve olasılık değeri
        │
        ▼
[6] Karar & Güvenli Karantina (src/quarantine.py)
    - QUARANTINE kararında sentetik dosya data/quarantine/ dizinine taşınır
    - Üzerine yazma engeli (benzersiz adlandırma)
    - output/quarantine_log.jsonl kaydı
```

## 2. Risk Skoru Formülü ve Ağırlık Gerekçeleri

$$\text{raw\_total} = \sum_{r} \min\big(\text{base}_r + (\text{count}_r - 1)\cdot \text{extra}_r,\, \text{cap}_r\big) + \text{co\_occurrence\_bonus} + \text{keyword\_amplifier}$$

$$\text{risk\_score} = \operatorname{clip}(\text{raw\_total},\, 0,\, 100)$$

| Bulgu Türü | Rule ID | Severity | Base Puan | Ek Bulgu Başına | Tavan (Cap) | Gerekçe |
|---|---|---|---|---|---|---|
| `EMAIL` | `DLP-001` | `MEDIUM` | 14 | +4 | 30 | Tekil iletişim e-postası tek başına yüksek risk olmamalıdır (1 adet = 14 / `ALLOW`); toplu liste riski artırır. |
| `PHONE` | `DLP-002` | `MEDIUM` | 16 | +5 | 34 | Kişisel iletişim verisidir; e-posta veya gizlilik kelimesiyle birleştiğinde inceleme gerektirir. |
| `SECRET_KEYWORD` | `DLP-004` | `HIGH` | 22 | +7 | 42 | Tek başına `CONFIDENTIAL`/`INTERNAL` geçişi otomatik karantina üretmemelidir (22 / `ALLOW`); hassas veriyle birleşince riski büyütür. |
| `ID_LIKE` | `DLP-005` | `HIGH` | 42 | +12 | 68 | Yapısal kontrol basamağından geçen kimlik benzeri örüntü tek başına dahi inceleme (`REVIEW`) gerektirir. |
| `CARD_LIKE` | `DLP-003` | `HIGH` | 48 | +14 | 76 | Luhn+IIN doğrulamalı kart benzeri sayı yüksek etkilidir; herhangi bir ek bulguyla `QUARANTINE` eşiğini aşar. |

### Birlikte Bulunma (Co-Occurrence) ve Bağlam Bonusları
- **2 farklı hassas veri türü**: `+12`
- **3 farklı hassas veri türü**: `+22`
- **4+ farklı hassas veri türü**: `+30`
- **Gizlilik anahtar kelimesi + PII/Finansal veri birleşimi**: `+10`

### Karar Eşikleri
- **0–29 (`LOW` / `ALLOW`)**: Düşük risk; normal tekil iletişim adresi veya tekil anahtar kelime gibi bağlamlar engellenmeden izin verilir.
- **30–59 (`MEDIUM` / `REVIEW`)**: Orta risk; insan incelemesine alınır, olay kaydına (`/api/incidents`) düşer ancak otomatik karantinaya taşınmaz.
- **60–100 (`HIGH` / `QUARANTINE`)**: Yüksek risk; yalnızca sentetik proje dosyaları ayrı `data/quarantine/` klasörüne taşınır ve gerekçesi loglanır.
- **Rule-Based vs ML İkili Eşiği**: `risk_score >= 30` (`REVIEW` veya `QUARANTINE`) olan dokümanlar `SENSITIVE`, `risk_score < 30` (`ALLOW`) olanlar `SAFE` olarak değerlendirilir.
