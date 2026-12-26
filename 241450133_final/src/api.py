"""FastAPI tabanlı DLP ve Güvenli Doküman Risk Analizörü REST API ve Web Arayüzü."""

import json
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.config import (
    ALLOWED_EXTENSIONS,
    BASE_DIR,
    COMPARISON_JSON,
    FALSE_POSITIVE_REPORT_JSON,
    MODEL_METRICS_JSON,
    OUTPUT_DIR,
    PANDAS_SUMMARY_JSON,
    QUARANTINE_LOG_PATH,
    ensure_directories,
)
from src.pipeline import DLPScanner
from src.validator import FileValidationError

ensure_directories()

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="DLP ve Güvenli Doküman Risk Analizörü API",
    description=(
        "Eğitim amaçlı Mini DLP servisi: güvenli dosya doğrulama, içerik ayrıştırma, "
        "kural tabanlı hassas veri tespiti, açıklanabilir risk skoru, ML tahmini ve "
        "karantina işlemlerini gerçekleştirir."
    ),
    version="1.1.0",
)

# Statik web arayüzü ve analiz grafikleri
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
if OUTPUT_DIR.exists():
    app.mount("/output-charts", StaticFiles(directory=str(OUTPUT_DIR)), name="output-charts")

# Uygulama çalıştığı sürece gerçek tarama geçmişini tutan merkezi analizör örneği
scanner = DLPScanner()


class ScanRequest(BaseModel):
    """POST /api/scan istek gövdesi."""

    filename: str = Field(
        ...,
        min_length=1,
        max_length=255,
        description="Güvenli ana tarama klasörü (data/raw) içindeki göreli dosya yolu.",
    )


@app.exception_handler(FileValidationError)
async def file_validation_exception_handler(_, exc: FileValidationError) -> JSONResponse:
    """Doğrulama/güvenlik hatalarında sistem ayrıntısı sızdırmadan uygun HTTP kodu döndürür."""
    return JSONResponse(
        status_code=exc.http_status,
        content={
            "error_code": exc.code,
            "detail": exc.message,
        },
    )


@app.get("/", include_in_schema=False)
def serve_ui() -> FileResponse:
    """Sanatsal web arayüzünü (dashboard) sunar."""
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Web arayüzü dosyası bulunamadı.")
    return FileResponse(str(index_path))


@app.get("/api/health")
def health_check() -> dict:
    """API servisinin ayakta olduğunu ve ML modelinin yüklenebilirliğini bildirir."""
    model_ready = scanner.classifier.load()
    return {
        "status": "ok",
        "ml_model_loaded": model_ready,
    }


@app.get("/api/files")
def list_scannable_files(
    q: Optional[str] = Query(default=None, max_length=100, description="Dosya adı arama filtresi."),
    limit: int = Query(default=36, ge=1, le=200, description="Döndürülecek maksimum dosya sayısı."),
) -> dict:
    """Güvenli tarama klasöründeki (data/raw) taranabilir sentetik dosyaların listesini döndürür."""
    base_resolved = BASE_DIR.resolve()
    if not base_resolved.exists():
        return {"total_available": 0, "files": [], "highlights": {}}

    query_lower = q.strip().lower() if q else ""
    all_files = sorted(
        path.name
        for path in base_resolved.iterdir()
        if path.is_file() and not path.is_symlink() and path.suffix.lower() in ALLOWED_EXTENSIONS
    )

    # Demo için her kategoriden hızlı seçim örnekleri
    highlights = {
        "safe_clean": next((f for f in all_files if "safe_normal_clean" in f), None),
        "lookalike_fp": next((f for f in all_files if "safe_lookalike_fp" in f), None),
        "single_safe": next((f for f in all_files if "safe_single_type" in f), None),
        "single_sensitive": next((f for f in all_files if "sensitive_single_type" in f), None),
        "multi_sensitive": next((f for f in all_files if "sensitive_multi_type" in f), None),
        "mixed_sensitive": next((f for f in all_files if "sensitive_mixed_content" in f), None),
    }

    filtered = [name for name in all_files if not query_lower or query_lower in name.lower()]
    return {
        "total_available": len(all_files),
        "matched_count": len(filtered),
        "files": filtered[:limit],
        "highlights": {k: v for k, v in highlights.items() if v},
    }


@app.get("/api/analytics")
def get_analytics_reports() -> dict:
    """Önceden hesaplanmış Pandas, ML, false positive ve karşılaştırma raporlarını döndürür."""

    def _load_json(path: Path) -> Optional[object]:
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    return {
        "pandas_summary": _load_json(PANDAS_SUMMARY_JSON),
        "ml_metrics": _load_json(MODEL_METRICS_JSON),
        "comparison": _load_json(COMPARISON_JSON),
        "false_positives": _load_json(FALSE_POSITIVE_REPORT_JSON),
    }


@app.get("/api/quarantine-log")
def get_quarantine_log(limit: int = Query(default=50, ge=1, le=200)) -> dict:
    """Karantinaya alınan dosyaların güvenli denetim günlüğünü (en yeni en üstte) döndürür."""
    if not QUARANTINE_LOG_PATH.exists():
        return {"total_entries": 0, "entries": []}
    entries = []
    try:
        for line in QUARANTINE_LOG_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            entries.append(json.loads(line))
    except (OSError, json.JSONDecodeError):
        return {"total_entries": 0, "entries": []}

    entries.reverse()
    return {
        "total_entries": len(entries),
        "entries": entries[:limit],
    }


@app.post("/api/scan")
def scan_document_endpoint(
    payload: ScanRequest,
    apply_quarantine: bool = Query(
        default=True,
        description="True ise QUARANTINE kararı verilen sentetik dosya karantina klasörüne taşınır.",
    ),
) -> dict:
    """Güvenli tarama klasöründeki belirtilen dosyayı gerçek DLP motoru ile analiz eder."""
    try:
        return scanner.scan_file(
            filename=payload.filename,
            apply_quarantine=apply_quarantine,
            record_history=True,
        )
    except FileValidationError:
        raise
    except Exception:
        # Beklenmeyen hatalarda ham stack trace veya sistem yolu sızdırma
        raise HTTPException(
            status_code=500,
            detail="Dosya analizi sırasında beklenmeyen bir sunucu hatası oluştu.",
        )


@app.get("/api/incidents")
def list_incidents() -> dict:
    """REVIEW veya QUARANTINE kararı verilen tüm tarama olaylarını döndürür."""
    incidents = scanner.get_incidents()
    return {
        "total_incidents": len(incidents),
        "incidents": incidents,
    }


@app.get("/api/stats")
def get_statistics() -> dict:
    """Çalışma zamanında taranan dokümanların özet istatistiklerini döndürür."""
    return scanner.get_stats()
