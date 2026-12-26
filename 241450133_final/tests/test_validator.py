"""Path validation, symlink, uzantı ve dosya boyutu güvenliği testleri."""

from pathlib import Path
import pytest

from src.validator import FileValidationError, validate_file_path


def test_valid_txt_file_passes(isolated_dirs: dict[str, Path]) -> None:
    target = isolated_dirs["base_dir"] / "normal.txt"
    target.write_text("Zararsız örnek metin.", encoding="utf-8")

    validated = validate_file_path(
        "normal.txt",
        base_dir=isolated_dirs["base_dir"],
        quarantine_dir=isolated_dirs["quarantine_dir"],
    )
    assert validated.relative_name == "normal.txt"
    assert validated.extension == ".txt"
    assert validated.size_bytes > 0


@pytest.mark.parametrize(
    "malicious_input,expected_code",
    [
        ("../outside/secret.txt", "PATH_TRAVERSAL_BLOCKED"),
        ("..\\outside\\secret.txt", "PATH_TRAVERSAL_BLOCKED"),
        ("%2e%2e%2foutside%2fsecret.txt", "PATH_TRAVERSAL_BLOCKED"),
        ("sub/../../outside/secret.txt", "PATH_TRAVERSAL_BLOCKED"),
        ("/etc/passwd", "ABSOLUTE_PATH_BLOCKED"),
        ("C:\\Windows\\System32\\drivers\\etc\\hosts", "ABSOLUTE_PATH_BLOCKED"),
        ("normal.txt\x00.pdf", "INVALID_CHARACTER"),
        ("   ", "EMPTY_FILENAME"),
    ],
)
def test_path_traversal_and_invalid_inputs_blocked(
    isolated_dirs: dict[str, Path], malicious_input: str, expected_code: str
) -> None:
    outside_secret = isolated_dirs["outside_dir"] / "secret.txt"
    outside_secret.write_text("CONFIDENTIAL synthetic", encoding="utf-8")

    with pytest.raises(FileValidationError) as exc_info:
        validate_file_path(
            malicious_input,
            base_dir=isolated_dirs["base_dir"],
            quarantine_dir=isolated_dirs["quarantine_dir"],
        )
    assert exc_info.value.code == expected_code


def test_symlink_blocked(isolated_dirs: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    target = isolated_dirs["base_dir"] / "link_like.txt"
    target.write_text("synthetic", encoding="utf-8")

    # Windows'ta geliştirici izni gerektirmeden deterministik symlink engelleme testi
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "link_like.txt":
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(FileValidationError) as exc_info:
        validate_file_path(
            "link_like.txt",
            base_dir=isolated_dirs["base_dir"],
            quarantine_dir=isolated_dirs["quarantine_dir"],
        )
    assert exc_info.value.code == "SYMLINK_BLOCKED"


def test_unsupported_extension_rejected(isolated_dirs: dict[str, Path]) -> None:
    bad_file = isolated_dirs["base_dir"] / "script.exe"
    bad_file.write_text("fake executable", encoding="utf-8")

    with pytest.raises(FileValidationError) as exc_info:
        validate_file_path(
            "script.exe",
            base_dir=isolated_dirs["base_dir"],
            quarantine_dir=isolated_dirs["quarantine_dir"],
        )
    assert exc_info.value.code == "UNSUPPORTED_EXTENSION"
    assert exc_info.value.http_status == 415


def test_oversized_file_rejected(isolated_dirs: dict[str, Path]) -> None:
    big_file = isolated_dirs["base_dir"] / "huge.txt"
    big_file.write_text("X" * (2 * 1024 * 1024 + 10), encoding="utf-8")

    with pytest.raises(FileValidationError) as exc_info:
        validate_file_path(
            "huge.txt",
            base_dir=isolated_dirs["base_dir"],
            quarantine_dir=isolated_dirs["quarantine_dir"],
        )
    assert exc_info.value.code == "FILE_TOO_LARGE"
    assert exc_info.value.http_status == 413


def test_missing_file_returns_404_error(isolated_dirs: dict[str, Path]) -> None:
    with pytest.raises(FileValidationError) as exc_info:
        validate_file_path(
            "does_not_exist.txt",
            base_dir=isolated_dirs["base_dir"],
            quarantine_dir=isolated_dirs["quarantine_dir"],
        )
    assert exc_info.value.code == "FILE_NOT_FOUND"
    assert exc_info.value.http_status == 404
