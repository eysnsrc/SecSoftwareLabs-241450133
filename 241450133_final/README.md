# DLP ve Güvenli Doküman Risk Analizörü

> **Yazılım Laboratuvarı I — Final Projesi 3**  
> **Hazırlayan:** Eyşan Şireci (`241450133`)  
> Eğitim amaçlı, tamamen sentetik dokümanlar üzerinde çalışan; dosya yolu/tip doğrulama, güvenli içerik ayrıştırma, kural tabanlı hassas veri tespiti (DLP), açıklanabilir risk skoru (`0–100`), güvenli karantina simülasyonu, Pandas analizi, Makine Öğrenmesi (`RandomForestClassifier` / `DecisionTreeClassifier`) ve FastAPI REST servisi içeren uçtan uca proje.

> **Önemli Etik ve Güvenlik Notu:** Bu projede hiçbir gerçek kişisel veri, gerçek TC kimlik numarası, gerçek ödeme kartı numarası veya gerçek kurumsal gizli bilgi **kullanılmamıştır**. Tüm dokümanlar Python `Faker` ve sentetik test şablonlarıyla (`.example` / `.test` alan adları, `+90 500` / `+1 555` test numaraları, `400000`/`411111`/`510510` sentetik kart ön ekleri, `99` ön ekli sentetik kimlik kalıpları) üretilmiştir.

---

## 1. Proje Mimarisi

```text
FILE (data/raw/...)
  ↓
PATH / TYPE / SIZE VALIDATION   (src/validator.py — traversal, symlink, uzantı, 2 MB limit)
  ↓
CONTENT PARSE                   (src/parser.py — TXT / CSV / JSON, kodlama ve içerik uyumu)
  ↓
RULE-BASED DLP ENGINE           (src/rules.py + src/masking.py — 5 kural + false positive kontrolü)
  ↓
RISK SCORE                      (src/risk_scorer.py — 0–100 deterministik puanlama)
  ↓
ML CLASSIFIER                   (src/features.py + src/ml_model.py — Random Forest & Decision Tree)
  ↓
ALLOW / REVIEW / QUARANTINE     (src/quarantine.py — ayrı klasör, loglama, üzerine yazma engeli)
  ↓
REST API & ANALİZ               (src/api.py + src/analyzer.py — FastAPI + Pandas)
```

### Repository Yapısı

```text
241450133_final/
├── src/
│   ├── config.py           # Sabitler, yollar, ağırlıklar, eşikler ve RANDOM_SEED
│   ├── data_generator.py   # Faker + ayrık şablonlarla 720 sentetik doküman & uç durum üretici
│   ├── validator.py        # Path traversal, symlink, uzantı ve 2 MB boyut doğrulama
│   ├── parser.py           # Güvenli TXT, CSV, JSON ayrıştırıcı ve içerik/uzantı kontrolü
│   ├── masking.py          # Log ve API yanıtları için hassas veri maskeleme
│   ├── rules.py            # 5 DLP kuralı + Luhn/bağlam tabanlı false positive iyileştirmeleri
│   ├── risk_scorer.py      # Açıklanabilir 0–100 risk skoru ve ALLOW/REVIEW/QUARANTINE karar motoru
│   ├── quarantine.py       # Güvenli karantina taşıma, JSONL denetim günlüğü, çakışma önleme
│   ├── features.py         # Sızıntısız 18 sayısal/yapısal ML özelliği
│   ├── analyzer.py         # Pandas analizleri (6 tablo + özet grafik panosu)
│   ├── ml_model.py         # Random Forest, Decision Tree ve Rule-Based vs ML karşılaştırması
│   ├── pipeline.py         # Uçtan uca DLPScanner ve çalışma zamanı incidents/stats belleği
│   └── api.py              # FastAPI: POST /api/scan, GET /api/incidents, GET /api/stats
├── data/
│   ├── raw/                # 720 sentetik doküman (.txt, .csv, .json)
│   ├── quarantine/         # Karantinaya alınan dosyalar (normal taramadan tamamen ayrı)
│   ├── test_samples/       # Güvenlik/hata testleri için 6 sentetik uç durum dosyası
│   └── labels.csv          # Üretim anında kaydedilen bağımsız etiketler
├── tests/                  # Pytest birim ve entegrasyon test paketi
├── output/                 # CSV/JSON raporlar, grafikler, karantina logu ve eğitilmiş model
├── docs/                   # Detaylı mimari ve eşik gerekçeleri dokümanı
├── main.py                 # Uçtan uca CLI pipeline & isteğe bağlı sunucu başlatıcı
├── requirements.txt
└── .gitignore
```

Ayrıntılı mimari notlar ve matematiksel formül: [`docs/ARCHITECTURE_AND_POLICY.md`](docs/ARCHITECTURE_AND_POLICY.md).

---

## 2. Kurulum ve Sıfırdan Çalıştırma

### Kurulum

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Tüm Hattı Çalıştırma (Veri Üretimi → Tarama → Pandas → ML → Karşılaştırma)

```powershell
python main.py
```

İsteğe bağlı parametreler:
- `--docs 720`: Üretilecek sentetik doküman sayısı (en az `600`).
- `--seed 42`: Tekrarlanabilirlik tohumu.
- `--serve`: Pipeline sonrasında FastAPI sunucusunu `http://127.0.0.1:8000` adresinde başlatır.

### Sadece REST API Sunucusunu Başlatma

```powershell
uvicorn src.api:app --host 127.0.0.1 --port 8000
```

Etkileşimli Swagger dokümantasyonu: `http://127.0.0.1:8000/docs`

### Testleri Çalıştırma

```powershell
pytest -v
```

---

## 3. Sentetik Veri Seti ve Üretim Yöntemi

- **Araç:** Python [`Faker`](https://faker.readthedocs.io/) (`tr_TR` locale) + özel şablon motoru (`src/data_generator.py`).
- **Rastgelelik Ayarı:** `RANDOM_SEED = 42` (`random.Random(42)` ve `Faker.seed_instance(42)`). Aynı seed ile üretim deterministiktir.
- **Toplam Doküman:** **720** (`SAFE`: **360**, `SENSITIVE`: **360**).
- **Dosya Türleri:** `.txt`: **240**, `.csv`: **240**, `.json`: **240**.
- **Bağımsız Etiketler:** `data/labels.csv` (`filename,label,category,file_type,template_group,split`) dosyası **veri üretimi sırasında** oluşturulur; hiçbir şekilde DLP kural motoru çıktılarından türetilmez.
- **Eğitim / Test Ayrımı ve Sızıntı Önlemi:** %80 eğitim (**576**) / %20 test (**144**). Eğitim ve test kümelerinde tamamen farklı metin düzenleri, başlıklar, CSV sütun yapıları ve JSON şemaları (`template_group`) kullanılır. `overlap_filenames = []`, `overlap_template_groups = []`.

### PDF'te İstenen 5 Doküman Kategorisi

1. **Hiçbir hassas veri içermeyen normal dokümanlar (`NORMAL_CLEAN` -> `SAFE`)**: Sürüm notları, kargo raporları, duyurular.
2. **Tek bir hassas veri türü içeren dokümanlar (`SINGLE_TYPE` -> `SAFE` veya `SENSITIVE`)**:
   - *Nüanslı `SAFE` örnekleri:* Tek genel iletişim e-postası, 5–6 genel şube e-postası içeren iletişim rehberi veya politika amaçlı tekil `CONFIDENTIAL`/`INTERNAL` geçişi.
   - *`SENSITIVE` örnekleri:* Tekil Luhn-uyumlu sentetik kart kaydı, sentetik kimlik kaydı, kısa özel çağrı notunda tek telefon veya 1–2 güçlü gizlilik kelimesi.
3. **Birden fazla hassas veri türü içeren dokümanlar (`MULTI_TYPE` -> `SENSITIVE`)**: 2–4 hassas veri türünün birleşimleri.
4. **Hassas veriye benzeyen ancak eşleşmemesi gereken örnekler (`LOOKALIKE_FP` -> `SAFE`)**: Luhn doğrulamasını geçemeyen 16 haneli sipariş numaraları, kontrol basamağı geçmeyen 11 haneli kargo kodları, `secretary`, `not confidential`, `internal meeting room`, tarih/sürüm dizileri.
5. **Normal ve hassas verilerin bir arada bulunduğu dokümanlar (`MIXED_CONTENT` -> `SENSITIVE`)**: Uzun iş raporları ve toplantı tutanaklarının içine yerleştirilmiş sentetik hassas kayıtlar.

---

## 4. Dosya Güvenliği ve İçerik Ayrıştırma Kontrolleri

- **Path Validation (`src/validator.py`):**
  - `../`, `..\`, çift URL-decode edilmiş `%2e%2e%2f`, mutlak yollar (`/etc/passwd`, `C:\...`) ve NUL karakterleri engellenir.
  - Yalnızca metin kontrolü yapılmaz; `os.path.realpath` ve `Path.resolve()` ile çözümlenmiş yolun `data/raw/` içinde kaldığı doğrulanır.
  - Yol bileşenlerinde `is_symlink()` kontrolü ile sembolik bağlantılar reddedilir.
  - `data/quarantine/` klasöründeki dosyalar normal taramadan kesin olarak dışlanır.
- **Tip ve Boyut Kontrolü:**
  - Yalnızca `.txt`, `.csv` ve `.json` uzantıları kabul edilir (aksi halde `415`).
  - Maksimum dosya boyutu **2 MB** (`2 * 1024 * 1024` byte; aşılırsa `413`).
- **İçerik Ayrıştırma (`src/parser.py`):**
  - İkili (binary) imzalar (`%PDF-`, `PK`, `MZ`, `PNG`, `JPEG`, `GIF`, `ELF`) ve geçersiz UTF-8 içerikleri reddedilir (`422`).
  - `.csv` içine saklanmış JSON veya ayraçsız düz metin uzantı/içerik uyuşmazlığı olarak yakalanır (`422`).
  - Bozuk JSON dosyaları satır/sütun bilgisiyle kontrollü hata döndürür (`422`).
- **Maskeleme (`src/masking.py`):** E-posta (`a****@ornek.example`), telefon (`+90*********67`), kart (`****-****-****-1111`), kimlik (`99*******40`) ve gizlilik anahtar kelimeleri API yanıtları ile güvenlik loglarında **asla açık biçimde** yazdırılmaz.

---

## 5. Rule-Based DLP Kuralları ve False Positive İyileştirmeleri

| Rule ID | Rule Name | Finding Type | Severity | Önemli Doğrulama |
|---|---|---|---|---|
| `DLP-001` | `EMAIL_DETECTION` | `EMAIL` | `MEDIUM` | Geçerli TLD, görsel/kod uzantısı elemesi |
| `DLP-002` | `PHONE_DETECTION` | `PHONE` | `MEDIUM` | Tarih (`YYYY-MM-DD`) ve sürüm numarası elemesi |
| `DLP-003` | `CARD_LIKE_DETECTION` | `CARD_LIKE` | `HIGH` | Uzunluk + IIN ön eki + bağlam + **Luhn** kontrolü |
| `DLP-004` | `SECRET_KEYWORD_DETECTION` | `SECRET_KEYWORD` | `HIGH` | Büyük/küçük harf duyarsız, tam kelime sınırı, olumsuzlama/bağlam filtresi |
| `DLP-005` | `ID_LIKE_DETECTION` | `ID_LIKE` | `HIGH` | 11 hane + sipariş/kargo bağlam elemesi + yapısal kontrol basamağı |

### Somut False Positive İyileştirme Sonuçları (`output/false_positive_report.json`)

| ID | Örnek Metin | Naif Kural Eşleşmesi | İyileştirilmiş Kural | Uygulanan İyileştirme |
|---|---|---|---|---|
| `FP-001` | `Sipariş No: 1234-5678-9012-3456 kargoya verildi.` | 1 | **0** | IIN ön eki, bağlam filtresi ve Luhn algoritması eklendi. |
| `FP-002` | `The secretary scheduled the quarterly public seminar.` | 1 | **0** | Tam kelime sınırı (word boundary) eşleştirmesi uygulandı. |
| `FP-003` | `This brochure is not confidential and invites guests to the internal meeting room.` | 2 | **0** | Olumsuzlama ön eki ve zararsız tamlama bağlam filtresi eklendi. |
| `FP-004` | `Kargo takip numaranız: 48291047362 olarak güncellenmiştir.` | 1 | **0** | Kontrol basamağı doğrulaması ve sipariş/kargo bağlam elemesi eklendi. |

---

## 6. Risk Skoru, Eşikler ve Karantina Politikası

- **Formül:** Kural bazlı azalan verimli puanlar + birlikte bulunma bonusu (`2 tür: +12`, `3 tür: +22`, `4+ tür: +30`) + gizlilik kelimesi & veri birleşim çarpanı (`+10`), sonuç `[0, 100]` aralığına sınırlandırılır.
- **Determinizm:** Aynı doküman ve aynı kurallar her zaman birebir aynı `risk_score`, `risk_level` ve `decision` değerini üretir.

| Risk Skoru | Risk Seviyesi | DLP Kararı | Politika Açıklaması |
|---|---|---|---|
| `0 – 29` | `LOW` | `ALLOW` | Düşük risk; tekil zararsız e-posta veya tekil anahtar kelime otomatik karantina üretmez. |
| `30 – 59` | `MEDIUM` | `REVIEW` | Orta risk; olay kaydına (`/api/incidents`) eklenir, dosya silinmez/taşınmaz. |
| `60 – 100` | `HIGH` | `QUARANTINE` | Yüksek risk; sentetik dosya `data/quarantine/` dizinine taşınır ve gerekçesi loglanır. |

**Karantina Kontrolleri (`src/quarantine.py`):**
- Karantina dizini normal tarama dizininden (`data/raw/`) tamamen ayrıdır.
- Her taşıma `output/quarantine_log.jsonl` dosyasına kurallar, risk skoru, karar ve gerekçeyle kaydedilir.
- Aynı isimli dosya zaten varsa zaman damgası ve kısa benzersiz ek (`dosya__YYYYMMDD_HHMMSS_xxxxxxxx.txt`) ile üzerine yazma önlenir.
- Taşıma hatası oluşursa uygulama çökmez, kontrollü hata mesajı döndürülür.

---

## 7. Pandas Analiz Sonuçları (720 Doküman)

- **Risk Skoru Özeti:** Min = `0`, Max = `100`, Ortalama = **`37.77`**, Medyan = `22.0`, Std = `39.23`.

### Risk Seviyesi & Karar Dağılımı

| Risk Seviyesi | Karar | Doküman Sayısı | Yüzde |
|---|---|---|---|
| `LOW` | `ALLOW` | 380 | %52.78 |
| `MEDIUM` | `REVIEW` | 118 | %16.39 |
| `HIGH` | `QUARANTINE` | 222 | %30.83 |

### Hassas Veri Türü ve En Sık Tetiklenen Kurallar

| Rule ID | Veri Türü | Tetiklenen Doküman | Toplam Eşleşme | Tetiklenme Oranı |
|---|---|---|---|---|
| `DLP-001` | `EMAIL` | 242 | 591 | %33.61 |
| `DLP-004` | `SECRET_KEYWORD` | 215 | 282 | %29.86 |
| `DLP-003` | `CARD_LIKE` | 159 | 210 | %22.08 |
| `DLP-002` | `PHONE` | 158 | 189 | %21.94 |
| `DLP-005` | `ID_LIKE` | 131 | 145 | %18.19 |

### Dosya Türüne Göre Dağılım

| Dosya Türü | Doküman Sayısı | Ortalama Risk Skoru | Maksimum Risk | Ortalama Boyut (byte) |
|---|---|---|---|---|
| `.txt` | 240 | 35.12 | 100 | 676.3 |
| `.csv` | 240 | 36.99 | 100 | 684.0 |
| `.json` | 240 | 41.20 | 100 | 808.1 |

### Gerçek Etiket (`label`) vs DLP Karar Çapraz Tablosu

| Gerçek Etiket | `ALLOW` | `REVIEW` | `QUARANTINE` |
|---|---|---|---|
| `SAFE` | 326 | 34 | 0 |
| `SENSITIVE` | 54 | 84 | 222 |

Görsel özet: `output/pandas_analysis_dashboard.png`

---

## 8. Makine Öğrenmesi Modeli ve Rule-Based Karşılaştırması

- **Özellikler (18 adet, sızıntısız):** `email_count`, `phone_count`, `card_like_count`, `secret_keyword_count`, `id_like_count`, `total_finding_count`, `unique_finding_types`, `file_size`, `document_length`, `word_count`, `line_count`, `avg_line_length`, `digit_ratio`, `uppercase_ratio`, `finding_density_per_1000_chars`, `file_type_txt`, `file_type_csv`, `file_type_json`. (`risk_score`, `risk_level`, `decision` ve `label` **kesinlikle özellik olarak kullanılmamıştır**.)
- **Rule-Based İkili Eşiği:** `risk_score >= 30` (`REVIEW` veya `QUARANTINE`) → `SENSITIVE`; `risk_score < 30` (`ALLOW`) → `SAFE`.

### Aynı Test Kümesi Üzerindeki Metrikler (`n = 144`)

| Yaklaşım | Accuracy | Precision | Recall | F1 | TN | FP | FN | TP |
|---|---|---|---|---|---|---|---|---|
| **Rule-Based DLP (`risk >= 30`)** | 0.9028 | 0.9545 | 0.8514 | 0.9000 | 67 | 3 | 11 | 63 |
| **ML: Decision Tree (baseline)** | 0.9792 | 0.9863 | 0.9730 | 0.9796 | 69 | 1 | 2 | 72 |
| **ML: Random Forest (ana model)** | **0.9931** | **1.0000** | **0.9865** | **0.9932** | 70 | 0 | 1 | 73 |

### En Önemli 5 Özellik (Random Forest Feature Importance)

1. `finding_density_per_1000_chars`: **0.2373**
2. `unique_finding_types`: **0.1723**
3. `total_finding_count`: **0.1621**
4. `digit_ratio`: **0.0955**
5. `document_length`: **0.0528**

### Karar Ağacı Kural Özeti (`output/decision_tree_rules.txt`)

```text
|--- finding_density_per_1000_chars <= 2.69
|   |--- document_length <= 170.00 -> class: SENSITIVE (1)
|   |--- document_length >  170.00
|   |   |--- total_finding_count <= 1.50 -> class: SAFE (0)
|   |   |--- total_finding_count >  1.50 -> class: SENSITIVE (1)
|--- finding_density_per_1000_chars >  2.69
|   |--- file_size <= 1122.50 -> yoğun bulguda çoğunlukla SENSITIVE
|   |--- file_size >  1122.50
|   |   |--- unique_finding_types <= 1.50 -> class: SAFE (0)
|   |   |--- unique_finding_types >  1.50 -> class: SENSITIVE (1)
```

### Rule-Based vs ML Uyuşmazlık İncelemesi (`output/rule_vs_ml_comparison.json`)

- **Uyum Oranı:** **%90.97** (Uyum = **131**, Uyuşmazlık = **13**).
- **Örnek Uyuşmazlık 1 (`doc_0677_safe_single_type.csv` — Kural False Positive):**  
  Uzun (`1480` karakter) kamuya açık iletişim rehberinde yalnızca 5 genel e-posta bulunuyor. Rule-Based sistem `risk_score=30` (`MEDIUM` / `REVIEW` → `SENSITIVE`) dedi; Random Forest modeli ise uzun doküman ve yalnızca e-posta içeriğini değerlendirerek `%0.4` hassasiyet olasılığıyla **`SAFE`** tahmin etti. Gerçek etiket: **`SAFE`**.
- **Örnek Uyuşmazlık 2 (`doc_0610_sensitive_single_type.txt` — Kural False Negative):**  
  Kısa (`207` karakter) özel notta 2 adet güçlü gizlilik anahtar kelimesi bulunuyor. Rule-Based sistem `risk_score=29` (eşiğin 1 puan altı, `LOW` / `ALLOW` → `SAFE`) dedi; Random Forest modeli ise kısa içerik yoğunluğunu yakalayarak `%95.8` olasılıkla **`SENSITIVE`** tahmin etti. Gerçek etiket: **`SENSITIVE`**.
- **Örnek Uyuşmazlık 3 (`doc_0637_sensitive_single_type.txt` — Kural False Negative):**  
  Kısa (`179` karakter) özel çağrı notunda 1 sentetik telefon bulunuyor. Rule-Based sistem `risk_score=16` (`ALLOW` → `SAFE`) derken Random Forest `%97.2` olasılıkla **`SENSITIVE`** tahmin etti. Gerçek etiket: **`SENSITIVE`**.

Görseller: `output/confusion_matrix_comparison.png`, `output/feature_importance.png`.

---

## 9. REST API Kullanımı (`FastAPI`)

| Method | Endpoint | Açıklama |
|---|---|---|
| `GET` | `/api/health` | Servis sağlık ve ML model durumu |
| `POST` | `/api/scan` | `data/raw/` içindeki dosyayı tarar (isteğe bağlı `?apply_quarantine=false`) |
| `GET` | `/api/incidents` | `REVIEW` veya `QUARANTINE` kararı verilen olay kayıtlarını döndürür |
| `GET` | `/api/stats` | Çalışma zamanı tarama istatistiklerini döndürür |

### Örnek İstek

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"filename": "doc_0003_safe_normal_clean.json"}'
```

### Hata Kodları
- `400`: Geçersiz/boş dosya adı veya NUL karakter
- `403`: Path traversal, mutlak yol, symlink veya karantina klasörüne erişim denemesi
- `404`: Dosya `data/raw/` içinde bulunamadı
- `413`: Dosya boyutu 2 MB sınırını aşıyor
- `415`: Desteklenmeyen dosya uzantısı
- `422`: Bozuk JSON, ikili içerik, UTF-8 hatası veya uzantı/içerik uyuşmazlığı

---

## 10. Test Senaryoları

`tests/` altındaki `pytest` paketi PDF'teki tüm minimum teknik senaryoları kapsar:
- `test_validator.py`: Path traversal (`../`, `..\`, `%2e%2e%2f`), mutlak yol, NUL byte, symlink, desteklenmeyen uzantı, 2 MB üstü dosya, eksik dosya.
- `test_parser.py`: Geçerli `.txt`/`.csv`/`.json`, bozuk JSON, `.csv` içinde JSON uyuşmazlığı, ikili PDF imzası ve geçersiz UTF-8.
- `test_rules.py`: Normal doküman, 5 kuralın ayrı ayrı tespiti, maskeleme doğrulaması ve 4 false positive iyileştirme senaryosu.
- `test_risk_and_quarantine.py`: `LOW`/`MEDIUM`/`HIGH` ve `ALLOW`/`REVIEW`/`QUARANTINE` eşikleri, determinizm, karantinaya taşıma, loglama, üzerine yazma engeli ve karantina klasörü ayrım kontrolü.
- `test_ml_and_comparison.py`: 600+ doküman, dengeli dağılım, ayrık train/test şablon sızıntı kontrolü, ML metrikleri ve Rule-Based vs ML uyuşmazlık analizi.
- `test_api.py`: `POST /api/scan`, `GET /api/incidents`, `GET /api/stats`, karantina entegrasyonu, maskeli yanıt kontrolü ve hata HTTP durum kodları.

---

## 11. Bilinen Sınırlılıklar

1. **Sentetik Kapsam:** Elde edilen ML metrikleri (`Acc=0.9931`) yalnızca proje kapsamında üretilen sentetik şablonlar ve tanımlanan DLP politikaları üzerinde geçerlidir. Gerçek kurumsal verilerde farklı dil, yazım hatası, kısaltma ve çok daha yüksek gürültü nedeniyle performans düşecektir.
2. **Belge Formatları:** Proje gereksinimi uyarınca yalnızca `.txt`, `.csv` ve `.json` desteklenir; PDF, DOCX veya görsel içi OCR analizi kapsam dışındadır.
3. **Luhn & Kontrol Basamağı:** Luhn ve 11 haneli kontrol basamağı yalnızca biçim doğrulamasıdır; bir sayının gerçek ödeme kartı veya gerçek kimlik numarası olduğunu tek başına kanıtlamaz.
4. **Kalıcılık:** API tarama geçmişi bellek içi tutulur; uygulama yeniden başlatıldığında sıfırlanır (karantina günlüğü ise `output/quarantine_log.jsonl` dosyasında kalıcıdır).
5. **Yerel Geliştirme Ortamı:** REST API eğitim amaçlı yerel kullanım içindir; üretim ortamı için kimlik doğrulama, hız sınırlama (rate limiting) ve HTTPS eklenmelidir.

---

## 12. Önerilen Takım Görev Dağılımı (2–3 Kişi) ve Git İş Akışı

| Üye | Sorumluluk Alanı | Önerilen Feature Branch |
|---|---|---|
| Üye 1 | Veri üretimi (`data_generator.py`), Pandas analiz (`analyzer.py`), dokümantasyon | `feature/data-and-analysis` |
| Üye 2 | Güvenli doğrulama/ayrıştırma (`validator.py`, `parser.py`), DLP motoru (`rules.py`, `masking.py`), karantina (`quarantine.py`) | `feature/security-and-dlp-engine` |
| Üye 3 | Risk skoru (`risk_scorer.py`), ML hattı (`features.py`, `ml_model.py`), REST API (`api.py`) ve testler (`tests/`) | `feature/ml-and-api` |

> GitHub teslimi öncesinde her takım üyesi kendi `feature/*` branch'inde en az 8 anlamlı commit oluşturarak `main` branch'ine Pull Request ile birleştirmelidir.

---

## 13. AI / LLM Kullanım Beyanı

Proje kod iskeleti, test senaryoları, dokümantasyon şablonu ve hata/kenar durum kontrollerinin tasarımında yapay zekâ asistanından yararlanılmıştır. Üretilen tüm çıktılar; `main.py` ile uçtan uca yerel ortamda çalıştırılarak gerçek metrikler elde edilmiş, `pytest -v` test paketiyle doğrulanmış, üretilen grafikler görsel olarak incelenmiş ve hiçbir gerçek kişisel/hassas veri içermediği kontrol edilmiştir.
