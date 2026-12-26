"""TXT, CSV ve JSON dosyaları için güvenli içerik ayrıştırıcı."""

import csv
from dataclasses import dataclass, field
import io
import json
from pathlib import Path
from typing import Any, Dict, List

from src.validator import FileValidationError, ValidatedFile


@dataclass(frozen=True)
class ParsedDocument:
    """Farklı dosya türlerinden elde edilen ortak içerik analiz yapısı."""

    relative_name: str
    file_type: str
    size_bytes: int
    text: str
    metadata: Dict[str, Any] = field(default_factory=dict)


def _read_utf8_text(path: Path) -> str:
    """Dosyayı ikili içerik ve karakter kodlaması kontrolleriyle UTF-8 olarak okur."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise FileValidationError(
            code="FILE_READ_ERROR",
            message="Dosya okunurken sistem hatası oluştu.",
            http_status=500,
        ) from exc

    # NUL byte barındıran dosyalar büyük olasılıkla ikili (binary) içeriktir
    if b"\x00" in raw_bytes:
        raise FileValidationError(
            code="BINARY_CONTENT_DETECTED",
            message="İkili (binary) içerik tespit edildi; yalnızca metin tabanlı dosyalar desteklenir.",
            http_status=422,
        )

    # Bilinen ikili dosya sihirli bayt (magic header) imzalarını kontrol et
    binary_signatures = (
        (b"%PDF-", "PDF"),
        (b"PK\x03\x04", "ZIP/DOCX/XLSX"),
        (b"MZ", "PE/EXE"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"\xff\xd8\xff", "JPEG"),
        (b"GIF87a", "GIF"),
        (b"GIF89a", "GIF"),
        (b"\x7fELF", "ELF"),
    )
    for signature, sig_name in binary_signatures:
        if raw_bytes.startswith(signature):
            raise FileValidationError(
                code="CONTENT_TYPE_MISMATCH",
                message=f"Dosya uzantısı ile içerik türü uyuşmuyor ({sig_name} imzası tespit edildi).",
                http_status=422,
            )

    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FileValidationError(
            code="ENCODING_ERROR",
            message="Dosya UTF-8 karakter kodlamasıyla okunamadı.",
            http_status=422,
        ) from exc


def _looks_like_json(text: str) -> bool:
    """Metnin geçerli bir JSON nesnesi veya dizisi olup olmadığını kontrol eder."""
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return False
    try:
        parsed = json.loads(stripped)
        return isinstance(parsed, (dict, list))
    except json.JSONDecodeError:
        return False


def _flatten_json(obj: Any, values: List[str]) -> None:
    """JSON yapısındaki tüm değerleri (ve kritik alan adlarını kontrollü biçimde) metne çıkarır."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            # Yalnızca değerleri ekle; yapısal 'email'/'phone' anahtar adları yanlış pozitif üretmesin
            _flatten_json(value, values)
            if isinstance(key, str) and key.lower() in {"classification", "sensitivity", "gizlilik"}:
                if isinstance(value, str) and value.strip():
                    values.append(f"{key}: {value}")
    elif isinstance(obj, list):
        for item in obj:
            _flatten_json(item, values)
    elif isinstance(obj, str):
        if obj.strip():
            values.append(obj)
    elif isinstance(obj, bool):
        return
    elif isinstance(obj, (int, float)):
        values.append(str(obj))


def _parse_txt(text: str) -> tuple[str, Dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        return "", {"line_count": 0, "word_count": 0}
    lines = text.splitlines()
    words = text.split()
    return text, {"line_count": len(lines), "word_count": len(words)}


def _parse_csv(text: str) -> tuple[str, Dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        raise FileValidationError(
            code="EMPTY_CSV",
            message="CSV dosyası boş olduğu için ayrıştırılamadı.",
            http_status=422,
        )

    # Uzantısı .csv olup içeriği JSON olan dosyaları tespit et
    if _looks_like_json(stripped):
        raise FileValidationError(
            code="CONTENT_TYPE_MISMATCH",
            message="Dosya uzantısı .csv ancak içerik JSON biçiminde.",
            http_status=422,
        )

    reader = csv.reader(io.StringIO(text), delimiter=",")
    try:
        rows = list(reader)
    except csv.Error as exc:
        raise FileValidationError(
            code="MALFORMED_CSV",
            message="CSV içeriği bozuk olduğu için ayrıştırılamadı.",
            http_status=422,
        ) from exc

    if not rows:
        raise FileValidationError(
            code="EMPTY_CSV",
            message="CSV dosyasında ayrıştırılabilir satır bulunamadı.",
            http_status=422,
        )

    non_empty_rows = [row for row in rows if any(cell.strip() for cell in row)]
    if not non_empty_rows:
        raise FileValidationError(
            code="EMPTY_CSV",
            message="CSV dosyası yalnızca boş satırlardan oluşuyor.",
            http_status=422,
        )

    column_counts = [len(row) for row in non_empty_rows]
    # Ayraç bulunmayan, çok satırlı düz metni uzantı/içerik uyuşmazlığı olarak işaretle
    if max(column_counts) == 1 and len(non_empty_rows) > 1 and "," not in text:
        raise FileValidationError(
            code="CONTENT_TYPE_MISMATCH",
            message="Dosya uzantısı .csv ancak geçerli virgül ayracı/sütun yapısı bulunamadı.",
            http_status=422,
        )

    lines = [" | ".join(cell.strip() for cell in row if cell.strip()) for row in non_empty_rows]
    unified_text = "\n".join(line for line in lines if line)

    return unified_text, {
        "row_count": len(non_empty_rows),
        "column_count": max(column_counts),
        "has_inconsistent_columns": len(set(column_counts)) > 1,
    }


def _parse_json(text: str) -> tuple[str, Dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        raise FileValidationError(
            code="EMPTY_JSON",
            message="JSON dosyası boş olduğu için ayrıştırılamadı.",
            http_status=422,
        )

    try:
        data = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise FileValidationError(
            code="MALFORMED_JSON",
            message=f"Bozuk JSON içeriği tespit edildi (satır {exc.lineno}, sütun {exc.colno}).",
            http_status=422,
        ) from exc

    if not isinstance(data, (dict, list)):
        raise FileValidationError(
            code="INVALID_JSON_STRUCTURE",
            message="JSON kökü bir nesne (object) veya dizi (array) olmalıdır.",
            http_status=422,
        )

    values: List[str] = []
    _flatten_json(data, values)
    unified_text = "\n".join(values)

    return unified_text, {
        "json_root_type": type(data).__name__,
        "extracted_field_count": len(values),
    }


def parse_document(validated: ValidatedFile) -> ParsedDocument:
    """Doğrulanmış dosyayı uzantısına göre güvenli şekilde ayrıştırır."""
    raw_text = _read_utf8_text(validated.resolved_path)

    if validated.extension == ".txt":
        unified_text, meta = _parse_txt(raw_text)
    elif validated.extension == ".csv":
        unified_text, meta = _parse_csv(raw_text)
    elif validated.extension == ".json":
        unified_text, meta = _parse_json(raw_text)
    else:
        raise FileValidationError(
            code="UNSUPPORTED_EXTENSION",
            message="Desteklenmeyen dosya türü.",
            http_status=415,
        )

    return ParsedDocument(
        relative_name=validated.relative_name,
        file_type=validated.extension,
        size_bytes=validated.size_bytes,
        text=unified_text,
        metadata=meta,
    )
