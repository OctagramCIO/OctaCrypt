
import json

import pytest

from octacrypt.core import container
from octacrypt.core.dir_crypto import (
    decrypt_directory,
    encrypt_directory,
    get_directory_info,
)


PASSWORD = "OctaCrypt-Test-Password-2026!"


@pytest.fixture
def encrypted_directory(tmp_path):
    source = tmp_path / "original"
    source.mkdir()
    (source / "documento.txt").write_text(
        "Documento de prueba de OctaCrypt",
        encoding="utf-8",
    )

    encrypted = tmp_path / "encrypted"
    encrypt_directory(source, encrypted, PASSWORD)

    return encrypted


def test_manifest_is_encrypted(encrypted_directory):
    raw = (encrypted_directory / ".octadir").read_bytes()

    assert container.is_container(raw)
    assert b"documento.txt" not in raw


def test_manifest_requires_password(encrypted_directory):
    with pytest.raises(ValueError):
        get_directory_info(encrypted_directory)


def test_wrong_password_rejected(encrypted_directory):
    with pytest.raises(Exception):
        get_directory_info(
            encrypted_directory,
            key="contrasena-incorrecta",
        )


def test_tampered_manifest_rejected(
    encrypted_directory, tmp_path
):
    manifest_path = encrypted_directory / ".octadir"
    raw = bytearray(manifest_path.read_bytes())

    raw[-1] ^= 0x01
    manifest_path.write_bytes(raw)

    destination = tmp_path / "restored"

    with pytest.raises(Exception):
        decrypt_directory(
            encrypted_directory, destination, PASSWORD
        )

    assert not destination.exists()


def test_valid_manifest_roundtrip(
    encrypted_directory, tmp_path
):
    destination = tmp_path / "restored"

    decrypt_directory(
        encrypted_directory, destination, PASSWORD
    )

    assert (
        destination / "documento.txt"
    ).read_text(encoding="utf-8") == (
        "Documento de prueba de OctaCrypt"
    )


def test_traversal_path_rejected(
    encrypted_directory, tmp_path
):
    manifest_path = encrypted_directory / ".octadir"

    manifest = get_directory_info(
        encrypted_directory, key=PASSWORD
    )

    manifest["files"][0]["original"] = "../escape.txt"

    modified = container.encrypt(
        json.dumps(manifest).encode("utf-8"),
        PASSWORD,
    )
    manifest_path.write_bytes(modified)

    destination = tmp_path / "restored"

    with pytest.raises(ValueError):
        decrypt_directory(
            encrypted_directory, destination, PASSWORD
        )

    assert not destination.exists()


def test_existing_destination_rejected(
    encrypted_directory, tmp_path
):
    destination = tmp_path / "restored"
    destination.mkdir()

    (destination / "important.txt").write_text(
        "No sobrescribir", encoding="utf-8"
    )

    with pytest.raises(FileExistsError):
        decrypt_directory(
            encrypted_directory, destination, PASSWORD
        )

    assert (
        destination / "important.txt"
    ).read_text(encoding="utf-8") == "No sobrescribir"
