
import pytest

from octacrypt.core.crypto import encrypt_file, decrypt_file


def test_encrypt_does_not_overwrite_existing_file(tmp_path):
    source = tmp_path / "original.txt"
    destination = tmp_path / "original.txt.enc"

    source.write_bytes(b"Informacion confidencial")
    destination.write_bytes(b"ARCHIVO EXISTENTE")

    with pytest.raises(FileExistsError):
        encrypt_file(source, destination, key="testpass")

    assert destination.read_bytes() == b"ARCHIVO EXISTENTE"


def test_decrypt_does_not_overwrite_existing_file(tmp_path):
    source = tmp_path / "original.txt"
    encrypted = tmp_path / "original.txt.enc"
    destination = tmp_path / "recuperado.txt"

    source.write_bytes(b"Informacion confidencial")
    encrypt_file(source, encrypted, key="testpass")

    destination.write_bytes(b"NO SOBRESCRIBIR")

    with pytest.raises(FileExistsError):
        decrypt_file(encrypted, destination, key="testpass")

    assert destination.read_bytes() == b"NO SOBRESCRIBIR"


def test_wrong_password_does_not_create_output(tmp_path):
    source = tmp_path / "original.txt"
    encrypted = tmp_path / "original.txt.enc"
    destination = tmp_path / "recuperado.txt"

    source.write_bytes(b"Informacion confidencial")
    encrypt_file(source, encrypted, key="correcta")

    with pytest.raises(Exception):
        decrypt_file(encrypted, destination, key="incorrecta")

    assert not destination.exists()
