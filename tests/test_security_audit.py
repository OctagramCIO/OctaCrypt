# tests/test_security_audit.py
#
# Tests de regresión para la auditoría de seguridad (v0.4.x).
#
# Fijan las garantías sobre:
#   1. Nonces/IVs AEAD (longitud y unicidad).
#   2. Salts de KDF (longitud y unicidad por operación, sin valores fijos).
#   3. Criptografía post-cuántica delegada a PyCA `cryptography`.
#   4. Cifrado de directorios con parámetros independientes por archivo.
#   5. Piso de dependencias que garantiza PQ en wheels.

from pathlib import Path

import pytest

from octacrypt.algorithms.aes import AESAlgorithm
from octacrypt.algorithms.chacha import ChaChaAlgorithm
from octacrypt.core.container import parse_header
from octacrypt.core.crypto import encrypt_file
from octacrypt.core.dir_crypto import encrypt_directory
from octacrypt.core.messenger import MessageCipher
from octacrypt.utils.memory import zeroize

SALT_SIZE = 16
NONCE_SIZE = 12
ALGO_PREFIX = 10  # formato antiguo v1 (solo lectura)


# ─── 1. Nonces / IVs ─────────────────────────────────────

def _nonces(cipher, samples=64):
    return [cipher.encrypt(b"mensaje fijo")[:NONCE_SIZE] for _ in range(samples)]


def test_aes_nonce_is_96_bits_and_unique():
    nonces = _nonces(AESAlgorithm(b"k" * 32))
    assert all(len(n) == NONCE_SIZE for n in nonces)
    assert len(set(nonces)) == len(nonces), "nonce AES-GCM reutilizado"


def test_chacha_nonce_is_96_bits_and_unique():
    nonces = _nonces(ChaChaAlgorithm(b"k" * 32))
    assert all(len(n) == NONCE_SIZE for n in nonces)
    assert len(set(nonces)) == len(nonces), "nonce ChaCha20 reutilizado"


# ─── 2. Salts de KDF ─────────────────────────────────────

def test_encrypt_file_salt_unique_per_file(tmp_path):
    src = tmp_path / "dato.bin"
    src.write_bytes(b"mismo contenido")
    salts = []
    for i in range(8):
        out = encrypt_file(src, tmp_path / f"dato{i}.enc", key="pw")
        header = parse_header(out.read_bytes())
        assert len(header.salt) == SALT_SIZE
        salts.append(header.salt)
    assert len(set(salts)) == len(salts), "salt de archivo reutilizado"


def test_message_salt_unique_per_message():
    salts = []
    for _ in range(8):
        blob = MessageCipher.encrypt_symmetric(b"mismo mensaje", "pw")
        header = parse_header(blob)
        assert len(header.salt) == SALT_SIZE
        salts.append(header.salt)
    assert len(set(salts)) == len(salts), "salt de mensaje reutilizado"


def test_pyproject_requires_cryptography_with_pq_wheels():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    assert "cryptography>=48" in text, (
        "cryptography>=48 es necesario: las wheels con ML-KEM/ML-DSA "
        "llegaron en 48.0.0 (OpenSSL 3.5+)."
    )


# ─── 3. PQC respaldada por PyCA cryptography ─────────────

def test_pq_algorithms_backed_by_cryptography():
    mlkem = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mlkem")
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

    from octacrypt.algorithms import mldsa as oc_mldsa
    from octacrypt.algorithms import mlkem as oc_mlkem

    # Las clases usadas deben venir de PyCA `cryptography`, no de Python puro.
    kem_cls = oc_mlkem.MLKEM_VARIANTS["mlkem768"]["private_key_class"]
    dsa_cls = oc_mldsa.MLDSA_VARIANTS["mldsa65"]["private_key_class"]
    assert kem_cls is mlkem.MLKEM768PrivateKey
    assert dsa_cls is mldsa.MLDSA65PrivateKey
    assert kem_cls.__module__.startswith("cryptography.")
    assert dsa_cls.__module__.startswith("cryptography.")


def test_pq_roundtrips_via_cryptography():
    from octacrypt.algorithms.mldsa import MLDSASigner

    priv, pub = MLDSASigner.generate_keypair("mldsa65")
    signer = MLDSASigner(private_key_pem=priv)
    verifier = MLDSASigner(public_key_pem=pub)
    sig = signer.sign(b"datos")
    assert verifier.verify(b"datos", sig) is True
    assert verifier.verify(b"otros", sig) is False


def test_mldsa_malformed_signature_returns_false():
    # Una firma truncada no debe lanzar: se trata como no válida.
    from octacrypt.algorithms.mldsa import MLDSASigner

    _, pub = MLDSASigner.generate_keypair("mldsa65")
    verifier = MLDSASigner(public_key_pem=pub)
    assert verifier.verify(b"datos", b"\x00" * 10) is False


# ─── 4. Directorios: parámetros independientes por archivo ─

def test_directory_encryption_uses_independent_salts(tmp_path):
    src = tmp_path / "docs"
    src.mkdir()
    for name in ("a.txt", "b.txt"):
        (src / name).write_bytes(b"contenido identico")

    out_dir = tmp_path / "docs.enc"
    encrypt_directory(src, out_dir, key="pw")

    salts = []
    for enc in sorted(out_dir.glob("*.enc")):
        header = parse_header(enc.read_bytes())
        assert len(header.salt) == SALT_SIZE
        salts.append(header.salt)
    assert len(salts) == 2
    assert len(set(salts)) == 2, "archivos del directorio comparten salt"


# ─── Borrado best-effort de secretos ─────────────────────

def test_zeroize_wipes_bytearray():
    buf = bytearray(b"secreto")
    zeroize(buf)
    assert buf == b"\x00" * len(b"secreto")


def test_zeroize_ignores_immutable_bytes():
    # `bytes` es inmutable: zeroize no debe fallar ni modificarlo.
    data = b"secreto"
    zeroize(data)
    assert data == b"secreto"
