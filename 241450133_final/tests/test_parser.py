"""TXT, CSV ve JSON içerik ayrıştırma ve bozuk dosya yönetimi testleri."""

from pathlib import Path
import pytest

from src.parser import parse_document
from src.validator import FileValidationError, validate_file_path


def test_parse_valid_txt_csv_json(isolated_dirs: dict[str, Path]) -> None:
    base = isolated_dirs["base_dir"]
    qdir = isolated_dirs["quarantine_dir"]

    (base / "a.txt").write_text("Merhaba dünya\nİkinci satır", encoding="utf-8")
    (base / "b.csv").write_text("ad,eposta\nAli,ali@ornek.example\n", encoding="utf-8")
    (base / "c.json").write_text('{"mesaj": "Test", "email": "demo@ornek.example"}', encoding="utf-8")

    parsed_txt = parse_document(validate_file_path("a.txt", base, qdir))
    assert "Merhaba dünya" in parsed_txt.text
    assert parsed_txt.metadata["line_count"] == 2

    parsed_csv = parse_document(validate_file_path("b.csv", base, qdir))
    assert "ali@ornek.example" in parsed_csv.text
    assert parsed_csv.metadata["row_count"] == 2

    parsed_json = parse_document(validate_file_path("c.json", base, qdir))
    assert "demo@ornek.example" in parsed_json.text
    assert parsed_json.metadata["json_root_type"] == "dict"


def test_malformed_json_rejected(isolated_dirs: dict[str, Path]) -> None:
    base = isolated_dirs["base_dir"]
    (base / "broken.json").write_text('{"key": [1, 2,', encoding="utf-8")

    with pytest.raises(FileValidationError) as exc_info:
        parse_document(validate_file_path("broken.json", base, isolated_dirs["quarantine_dir"]))
    assert exc_info.value.code == "MALFORMED_JSON"


def test_extension_content_mismatch_json_in_csv_rejected(isolated_dirs: dict[str, Path]) -> None:
    base = isolated_dirs["base_dir"]
    (base / "fake.csv").write_text('{"user": "demo@ornek.example"}', encoding="utf-8")

    with pytest.raises(FileValidationError) as exc_info:
        parse_document(validate_file_path("fake.csv", base, isolated_dirs["quarantine_dir"]))
    assert exc_info.value.code == "CONTENT_TYPE_MISMATCH"


def test_binary_and_invalid_encoding_rejected(isolated_dirs: dict[str, Path]) -> None:
    base = isolated_dirs["base_dir"]
    qdir = isolated_dirs["quarantine_dir"]

    (base / "binary.txt").write_bytes(b"%PDF-1.7\nfake pdf inside txt")
    with pytest.raises(FileValidationError) as exc_info:
        parse_document(validate_file_path("binary.txt", base, qdir))
    assert exc_info.value.code == "CONTENT_TYPE_MISMATCH"

    (base / "bad_utf8.txt").write_bytes(b"\xff\xfe\x81\x82")
    with pytest.raises(FileValidationError) as exc_info:
        parse_document(validate_file_path("bad_utf8.txt", base, qdir))
    assert exc_info.value.code == "ENCODING_ERROR"
