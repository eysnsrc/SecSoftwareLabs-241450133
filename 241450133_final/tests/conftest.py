"""Pytest ortak fixture tanımları."""

from pathlib import Path
import pytest


@pytest.fixture
def isolated_dirs(tmp_path: Path) -> dict[str, Path]:
    """Her test için yalıtılmış sentetik tarama, karantina ve log dizinleri oluşturur."""
    base_dir = tmp_path / "raw"
    quarantine_dir = tmp_path / "quarantine"
    outside_dir = tmp_path / "outside"
    log_path = tmp_path / "output" / "quarantine_log.jsonl"

    base_dir.mkdir(parents=True, exist_ok=True)
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    outside_dir.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    return {
        "base_dir": base_dir,
        "quarantine_dir": quarantine_dir,
        "outside_dir": outside_dir,
        "log_path": log_path,
    }
