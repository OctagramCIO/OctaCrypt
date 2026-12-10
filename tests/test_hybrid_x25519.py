# tests/test_hybrid_x25519.py
#
# Pruebas del cifrado híbrido clásico moderno:
#   X25519 + HKDF-SHA256 + AES-256-GCM
# y de la selección automática X25519 vs RSA.

import pytest
from click.testing import CliRunner
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, x25519

from octacrypt.algorithms.hybrid_dispatch import (
    hybrid_decrypt,
    hybrid_encrypt,
    hybrid_scheme,
)
from octacrypt.algorithms.hybrid_x25519 import (
    MAGIC,
    PUBLIC_KEY_SIZE,
    X25519HybridCipher,
    is_x25519_blob,
    public_key_is_x25519,
)
from octacrypt.cli.cli import cli
from octacrypt.core.messenger import MessageCipher



@pytest.fixture(scope="module")
def keypair():
    return X25519HybridCipher.generate_keypair()


@pytest.fixture(scope="module")
def rsa_keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


# ─── Roundtrip y formato ─────────────────────────────────

def test_roundtrip(keypair):
    private_pem, public_pem = keypair
    plaintext = b"OctaCrypt X25519 hybrid test"
    encrypted = X25519HybridCipher(public_key_pem=public_pem).encrypt(plaintext)
    assert is_x25519_blob(encrypted)
    assert encrypted[:4] == MAGIC
    decrypted = X25519HybridCipher(private_key_pem=private_pem).decrypt(encrypted)
    assert decrypted == plaintext


def test_empty_and_large(keypair):
    private_pem, public_pem = keypair
    enc = X25519HybridCipher(public_key_pem=public_pem)
    dec = X25519HybridCipher(private_key_pem=private_pem)
    assert dec.decrypt(enc.encrypt(b"")) == b""
    data = b"A" * 1_000_000
    assert dec.decrypt(enc.encrypt(data)) == data


def test_forward_secrecy(keypair):
    _, public_pem = keypair
    enc = X25519HybridCipher(public_key_pem=public_pem)
    a = enc.encrypt(b"mismo mensaje")
    b = enc.encrypt(b"mismo mensaje")
    # Clave efímera y ciphertext distintos aunque el plaintext sea igual.
    assert a[5 : 5 + PUBLIC_KEY_SIZE] != b[5 : 5 + PUBLIC_KEY_SIZE]
    assert a != b


# ─── Integridad y manipulación ───────────────────────────

def test_ciphertext_tampering_detected(keypair):
    private_pem, public_pem = keypair
    data = bytearray(X25519HybridCipher(public_key_pem=public_pem).encrypt(b"dato"))
    data[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        X25519HybridCipher(private_key_pem=private_pem).decrypt(bytes(data))


def test_salt_tampering_detected(keypair):
    private_pem, public_pem = keypair
    data = bytearray(X25519HybridCipher(public_key_pem=public_pem).encrypt(b"dato"))
    salt_start = len(MAGIC) + 1 + PUBLIC_KEY_SIZE
    data[salt_start] ^= 0x01
    with pytest.raises(InvalidTag):
        X25519HybridCipher(private_key_pem=private_pem).decrypt(bytes(data))


def test_ephemeral_key_tampering_detected(keypair):
    private_pem, public_pem = keypair
    data = bytearray(X25519HybridCipher(public_key_pem=public_pem).encrypt(b"dato"))
    data[len(MAGIC) + 1] ^= 0x01  # primer byte de la clave efímera
    with pytest.raises(InvalidTag):
        X25519HybridCipher(private_key_pem=private_pem).decrypt(bytes(data))


def test_low_order_ephemeral_key_rejected(keypair):
    private_pem, public_pem = keypair
    data = bytearray(X25519HybridCipher(public_key_pem=public_pem).encrypt(b"dato"))
    start = len(MAGIC) + 1
    data[start : start + PUBLIC_KEY_SIZE] = b"\x00" * PUBLIC_KEY_SIZE
    with pytest.raises(ValueError):
        X25519HybridCipher(private_key_pem=private_pem).decrypt(bytes(data))


def test_version_and_truncation_rejected(keypair):
    private_pem, public_pem = keypair
    data = bytearray(X25519HybridCipher(public_key_pem=public_pem).encrypt(b"dato"))
    data[4] = 99
    with pytest.raises(ValueError):
        X25519HybridCipher(private_key_pem=private_pem).decrypt(bytes(data))
    with pytest.raises(ValueError):
        X25519HybridCipher(private_key_pem=private_pem).decrypt(b"OCXH")


def test_wrong_private_key_fails(keypair):
    _, public_pem = keypair
    other_private_pem, _ = X25519HybridCipher.generate_keypair()
    encrypted = X25519HybridCipher(public_key_pem=public_pem).encrypt(b"secreto")
    with pytest.raises(Exception):
        X25519HybridCipher(private_key_pem=other_private_pem).decrypt(encrypted)


def test_missing_keys_raise():
    with pytest.raises(ValueError):
        X25519HybridCipher().encrypt(b"x")
    with pytest.raises(ValueError):
        X25519HybridCipher().decrypt(b"x")


def test_wrong_key_type_rejected(rsa_keypair):
    _, rsa_public = rsa_keypair
    with pytest.raises(ValueError):
        X25519HybridCipher(public_key_pem=rsa_public)


# ─── Detección y despacho ────────────────────────────────

def test_public_key_detection(keypair, rsa_keypair):
    _, x_public = keypair
    _, rsa_public = rsa_keypair
    assert public_key_is_x25519(x_public) is True
    assert public_key_is_x25519(rsa_public) is False
    assert hybrid_scheme(x_public).startswith("X25519")
    assert hybrid_scheme(rsa_public).startswith("RSA")


def test_dispatcher_x25519(keypair):
    private_pem, public_pem = keypair
    encrypted = hybrid_encrypt(b"dispatch", public_pem)
    assert is_x25519_blob(encrypted)
    assert hybrid_decrypt(encrypted, private_pem) == b"dispatch"


def test_dispatcher_rsa(rsa_keypair):
    private_pem, public_pem = rsa_keypair
    encrypted = hybrid_encrypt(b"dispatch", public_pem)
    assert not is_x25519_blob(encrypted)
    assert hybrid_decrypt(encrypted, private_pem) == b"dispatch"


# ─── Mensajes ────────────────────────────────────────────

def test_messenger_hybrid_x25519(keypair):
    private_pem, public_pem = keypair
    encrypted = MessageCipher.encrypt_hybrid(b"mensaje", public_pem)
    assert MessageCipher.decrypt_hybrid(encrypted, private_pem) == b"mensaje"


def test_messenger_hybrid_rsa_still_works(rsa_keypair):
    private_pem, public_pem = rsa_keypair
    encrypted = MessageCipher.encrypt_hybrid(b"mensaje", public_pem)
    assert MessageCipher.decrypt_hybrid(encrypted, private_pem) == b"mensaje"


# ─── Keygen y CLI ────────────────────────────────────────

def test_keygen_x25519_pem(tmp_path):
    from octacrypt.utils.keygen import generate_x25519, load_private_key, save_keys

    key = generate_x25519()
    assert isinstance(key, x25519.X25519PrivateKey)
    priv, pub = save_keys(key, str(tmp_path / "xkey"))
    loaded = load_private_key(priv)
    assert isinstance(loaded, x25519.X25519PrivateKey)

    with open(pub, "rb") as f:
        assert b"PUBLIC KEY" in f.read()


def test_cli_hybrid_x25519_roundtrip(tmp_path):
    runner = CliRunner()
    base = tmp_path / "xk"
    result = runner.invoke(cli, ["keygen", "--type", "x25519", "--out", str(base)])
    assert result.exit_code == 0, result.output

    data = tmp_path / "doc.txt"
    data.write_bytes(b"contenido x25519")
    enc = tmp_path / "doc.xenc"

    result = runner.invoke(
        cli,
        ["hybrid-encrypt", str(data), "--pub", str(base) + "_public.pem", "--out", str(enc)],
    )
    assert result.exit_code == 0, result.output
    assert is_x25519_blob(enc.read_bytes())
    assert "X25519" in result.output

    out = tmp_path / "doc.out"
    result = runner.invoke(
        cli,
        ["hybrid-decrypt", str(enc), "--priv", str(base) + "_private.pem", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert out.read_bytes() == b"contenido x25519"


def test_cli_encrypt_alg_hybrid_x25519(tmp_path):
    runner = CliRunner()
    base = tmp_path / "xk"
    runner.invoke(cli, ["keygen", "--type", "x25519", "--out", str(base)])

    data = tmp_path / "doc.txt"
    data.write_bytes(b"via encrypt")
    enc = tmp_path / "doc.enc"
    result = runner.invoke(
        cli,
        ["encrypt", str(data), "--alg", "hybrid", "--pub", str(base) + "_public.pem", "--out", str(enc)],
    )
    assert result.exit_code == 0, result.output

    out = tmp_path / "doc.out"
    result = runner.invoke(
        cli,
        ["decrypt", str(enc), "--alg", "hybrid", "--priv", str(base) + "_private.pem", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert out.read_bytes() == b"via encrypt"
