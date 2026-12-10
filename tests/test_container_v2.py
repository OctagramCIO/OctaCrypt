# tests/test_container_v2.py
#
# Pruebas del contenedor autenticado v2 (Argon2id + AAD de cabecera) y de la
# compatibilidad de lectura con el formato antiguo v1.

import os
import struct

import pytest
from cryptography.exceptions import InvalidTag

from octacrypt.core import container
from octacrypt.core.crypto import decrypt_file, encrypt_file
from octacrypt.core.messenger import MessageCipher
from octacrypt.utils.kdf import KdfError, derive_key, generate_salt

MAGIC = b"OCF2"


# ─── Roundtrip ───────────────────────────────────────────

@pytest.mark.parametrize("algorithm", ["aes", "chacha20"])
@pytest.mark.parametrize("kdf", ["argon2id", "pbkdf2"])
def test_container_roundtrip(algorithm, kdf):
    params = {"iterations": 100_000} if kdf == "pbkdf2" else None
    blob = container.encrypt(
        b"contenido secreto", "pw", algorithm=algorithm, kdf=kdf, kdf_params=params
    )
    assert container.is_container(blob)
    header = container.parse_header(blob)
    assert header.algo == algorithm
    assert header.kdf == kdf
    assert container.decrypt(blob, "pw") == b"contenido secreto"


def test_container_wrong_password_raises():
    blob = container.encrypt(b"datos", "correcta")
    with pytest.raises(InvalidTag):
        container.decrypt(blob, "incorrecta")


# ─── Formato de archivo ─────────────────────────────────

def test_encrypt_file_writes_v2_container(tmp_path):
    src = tmp_path / "a.bin"
    src.write_bytes(b"hola")
    out = encrypt_file(src, tmp_path / "a.enc", key="pw", algorithm="chacha20")
    raw = out.read_bytes()
    assert raw[:4] == MAGIC
    h = container.parse_header(raw)
    assert h.algo == "chacha20"
    assert h.kdf == "argon2id"
    assert decrypt_file(out, tmp_path / "a.out", key="pw").read_bytes() == b"hola"


def test_legacy_v1_file_still_decrypts(tmp_path):
    # Construye manualmente un archivo en formato antiguo v1.
    salt = generate_salt()
    key = derive_key("pw", salt)
    from octacrypt.algorithms.aes import AESAlgorithm

    prefix = b"aes".ljust(10, b"\x00")
    legacy = prefix + salt + AESAlgorithm(key).encrypt(b"datos viejos")
    enc = tmp_path / "legacy.enc"
    enc.write_bytes(legacy)

    out = decrypt_file(enc, tmp_path / "legacy.out", key="pw")
    assert out.read_bytes() == b"datos viejos"


# ─── Autenticación de cabecera y validación ─────────────

def test_v2_rejects_nonzero_flags():
    blob = bytearray(container.encrypt(b"x", "pw"))
    blob[7] = 1  # flags
    with pytest.raises(container.ContainerError):
        container.parse_header(bytes(blob))


def test_v2_rejects_unknown_algo_id():
    blob = bytearray(container.encrypt(b"x", "pw"))
    blob[5] = 99  # algo_id
    with pytest.raises(container.ContainerError):
        container.parse_header(bytes(blob))


def test_v2_detects_header_tampering():
    blob = bytearray(container.encrypt(b"datos", "pw"))
    header = container.parse_header(bytes(blob))
    # Primer byte del salt: forma parte del AAD autenticado.
    salt_start = header.ct_offset - container.NONCE_SIZE - len(header.salt)
    blob[salt_start] ^= 0x01
    with pytest.raises(InvalidTag):
        container.decrypt(bytes(blob), "pw")


def test_v2_detects_ciphertext_tampering():
    blob = bytearray(container.encrypt(b"datos", "pw"))
    blob[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        container.decrypt(bytes(blob), "pw")


# ─── Anti-DoS en parámetros almacenados ─────────────────

def _raw_argon2_header(memory_cost, time_cost, parallelism):
    return (
        MAGIC
        + bytes([2, 1, 2, 0])
        + struct.pack(">III", memory_cost, time_cost, parallelism)
        + bytes([16, 12])
        + os.urandom(16)
        + os.urandom(12)
        + os.urandom(16)  # tag minimo
    )


def test_v2_rejects_absurd_argon2_memory_cost():
    evil = _raw_argon2_header(999_999_999, 3, 1)
    with pytest.raises(KdfError):
        container.parse_header(evil)


def test_v2_rejects_absurd_argon2_time_cost():
    evil = _raw_argon2_header(65_536, 5_000, 1)
    with pytest.raises(KdfError):
        container.parse_header(evil)


def test_v2_rejects_low_pbkdf2_iterations():
    evil = (
        MAGIC
        + bytes([2, 1, 1, 0])
        + struct.pack(">I", 1_000)
        + bytes([16, 12])
        + os.urandom(16)
        + os.urandom(12)
        + os.urandom(16)
    )
    with pytest.raises(KdfError):
        container.parse_header(evil)


# ─── Mensajes firmados en v2 ────────────────────────────

def test_signed_v2_message_roundtrip():
    from octacrypt.algorithms.signer import Ed25519Signer

    priv, pub = Ed25519Signer.generate_keypair()
    signer = Ed25519Signer(private_key_pem=priv)
    verifier = Ed25519Signer(public_key_pem=pub)

    enc = MessageCipher.encrypt_symmetric(b"firmado", "pw", signer=signer)
    assert container.is_container(enc)
    assert MessageCipher.decrypt_symmetric(enc, "pw", verifier=verifier) == b"firmado"
