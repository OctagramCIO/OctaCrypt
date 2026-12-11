import json

import pytest

from octacrypt.core.dir_crypto import (
    MANIFEST_NAME,
    get_directory_info,
)


def test_legacy_manifest_rejected_by_default(tmp_path):
    directory = tmp_path / "legacy.enc"
    directory.mkdir()

    manifest = {
        "version": "1",
        "original_dir": "legacy",
        "algorithm": "aes",
        "created_at": "2026-01-01",
        "files": [],
        "total_files": 0,
        "total_bytes": 0,
    }

    (directory / MANIFEST_NAME).write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="heredado"):
        get_directory_info(directory, key="testpass")


def test_legacy_manifest_requires_explicit_permission(tmp_path):
    directory = tmp_path / "legacy.enc"
    directory.mkdir()

    manifest = {
        "version": "1",
        "original_dir": "legacy",
        "algorithm": "aes",
        "created_at": "2026-01-01",
        "files": [],
        "total_files": 0,
        "total_bytes": 0,
    }

    (directory / MANIFEST_NAME).write_text(
        json.dumps(manifest),
        encoding="utf-8",
    )

    with pytest.warns(UserWarning, match="v1"):
        info = get_directory_info(
            directory,
            key="testpass",
            allow_legacy=True,
        )

    assert info["version"] == "1"
    assert info["total_files"] == 0
