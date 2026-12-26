"""Dosya yolu (path traversal / symlink), uzantı, boyut ve kodlama doğrulaması."""

from dataclasses import dataclass
import os
from pathlib import Path, PureWindowsPath
from typing import Optional
from urllib.parse import unquote

from src.config import ALLOWED_EXTENSIONS, BASE_DIR, MAX_FILE_SIZE_BYTES, QUARANTINE_DIR


class FileValidationError(ValueError):
    """Dosya doğrulama başarısız olduğunda güvenli hata kodu ile fırlatılır."""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


@dataclass(frozen=True)
class ValidatedFile:
    """Doğrulamadan başarıyla geçmiş dosyanın güvenli meta bilgileri."""

    relative_name: str
    resolved_path: Path
    extension: str
    size_bytes: int


def _check_raw_input(raw_filename: str) -> str:
    """Ham dosya adı girdisini tehlikeli karakter ve dizin kaçışlarına karşı denetler."""
    if not isinstance(raw_filename, str):
        raise FileValidationError(
            code="INVALID_FILENAME",
            message="Dosya adı metin formatında olmalıdır.",
            http_status=400,
        )

    cleaned = raw_filename.strip()
    if not cleaned:
        raise FileValidationError(
            code="EMPTY_FILENAME",
            message="Dosya adı boş olamaz.",
            http_status=400,
        )

    # URL-encoded path traversal denemelerini de yakala (%2e%2e%2f vb.)
    decoded = unquote(unquote(cleaned))

    if "\x00" in cleaned or "\x00" in decoded:
        raise FileValidationError(
            code="INVALID_CHARACTER",
            message="Dosya adında geçersiz kontrol karakteri tespit edildi.",
            http_status=400,
        )

    # Mutlak yolları (POSIX / Windows / UNC) reddet
    if (
        cleaned.startswith(("/", "\\"))
        or decoded.startswith(("/", "\\"))
        or PureWindowsPath(cleaned).is_absolute()
        or PureWindowsPath(decoded).is_absolute()
        or (len(decoded) >= 2 and decoded[1] == ":")
    ):
        raise FileValidationError(
            code="ABSOLUTE_PATH_BLOCKED",
            message="Mutlak dosya yolları güvenlik politikası gereği reddedilir.",
            http_status=403,
        )

    # '..' bileşenlerini hem ham hem çözülmüş (decode) formda engelle
    for candidate in (cleaned, decoded):
        normalized_parts = candidate.replace("\\", "/").split("/")
        if ".." in normalized_parts:
            raise FileValidationError(
                code="PATH_TRAVERSAL_BLOCKED",
                message="İzin verilen ana klasör dışına erişim (path traversal) engellendi.",
                http_status=403,
            )

    return cleaned.replace("\\", "/")


def _has_symlink_component(base_resolved: Path, target_path: Path) -> bool:
    """Ana dizin ile hedef dosya arasındaki herhangi bir bileşenin symlink olup olmadığını kontrol eder."""
    try:
        rel_parts = target_path.relative_to(base_resolved).parts
    except ValueError:
        return False

    current = base_resolved
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def validate_file_path(
    raw_filename: str,
    base_dir: Optional[Path] = None,
    quarantine_dir: Optional[Path] = None,
    max_size_bytes: int = MAX_FILE_SIZE_BYTES,
) -> ValidatedFile:
    """Dosya yolunu, symlink güvenliğini, uzantıyı ve maksimum boyutu doğrular.

    Yalnızca metin eşleştirmesiyle yetinmez; canonical/realpath çözümlemesi yaparak
    dosyanın gerçekten `base_dir` içinde bulunduğunu ve karantina klasörü dışında
    kaldığını garanti eder.
    """
    normalized_rel = _check_raw_input(raw_filename)

    base_path = (base_dir or BASE_DIR).resolve()
    quarantine_path = (quarantine_dir or QUARANTINE_DIR).resolve()

    if not base_path.exists():
        raise FileValidationError(
            code="BASE_DIR_MISSING",
            message="Tarama ana klasörü kullanılamıyor.",
            http_status=500,
        )

    candidate = base_path / normalized_rel

    # Symlink bileşenlerini gerçek yol çözümlemesinden önce ve sonra engelle
    if _has_symlink_component(base_path, candidate):
        raise FileValidationError(
            code="SYMLINK_BLOCKED",
            message="Sembolik bağlantılar (symlink) güvenlik politikası gereği reddedilir.",
            http_status=403,
        )

    # Canonical gerçek yolu çözümle (os.path.realpath symlinkleri de izler)
    resolved_str = os.path.realpath(str(candidate))
    resolved = Path(resolved_str).resolve(strict=False)

    # Ana klasör sınır kontrolü
    try:
        relative_verified = resolved.relative_to(base_path)
    except ValueError as exc:
        raise FileValidationError(
            code="PATH_TRAVERSAL_BLOCKED",
            message="Çözümlenmiş dosya yolu izin verilen ana klasör dışında.",
            http_status=403,
        ) from exc

    # Karantina klasöründeki dosyalar normal taramaya dahil edilmez
    try:
        resolved.relative_to(quarantine_path)
    except ValueError:
        pass
    else:
        raise FileValidationError(
            code="QUARANTINE_ACCESS_BLOCKED",
            message="Karantina klasöründeki dosyalar normal tarama akışında analiz edilemez.",
            http_status=403,
        )

    # Varlık ve düzenli dosya kontrolü
    if not resolved.exists():
        raise FileValidationError(
            code="FILE_NOT_FOUND",
            message="İstenen dosya güvenli tarama klasöründe bulunamadı.",
            http_status=404,
        )

    if resolved.is_symlink():
        raise FileValidationError(
            code="SYMLINK_BLOCKED",
            message="Sembolik bağlantılar (symlink) analiz edilemez.",
            http_status=403,
        )

    if not resolved.is_file():
        raise FileValidationError(
            code="NOT_A_FILE",
            message="Belirtilen yol düzenli bir dosya değil.",
            http_status=400,
        )

    # İzin verilen uzantı kontrolü
    extension = resolved.suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        allowed_list = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise FileValidationError(
            code="UNSUPPORTED_EXTENSION",
            message=f"Desteklenmeyen dosya uzantısı. İzin verilen uzantılar: {allowed_list}.",
            http_status=415,
        )

    # Dosya boyutu kontrolü
    try:
        size_bytes = resolved.stat().st_size
    except OSError as exc:
        raise FileValidationError(
            code="FILE_STAT_ERROR",
            message="Dosya bilgileri okunamadı.",
            http_status=500,
        ) from exc

    if size_bytes > max_size_bytes:
        max_mb = max_size_bytes / (1024 * 1024)
        raise FileValidationError(
            code="FILE_TOO_LARGE",
            message=f"Dosya boyutu maksimum sınırı ({max_mb:.1f} MB) aşıyor.",
            http_status=413,
        )

    return ValidatedFile(
        relative_name=relative_verified.as_posix(),
        resolved_path=resolved,
        extension=extension,
        size_bytes=size_bytes,
    )
