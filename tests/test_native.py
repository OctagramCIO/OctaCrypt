# tests/test_native.py
#
# Pruebas del puente opcional al núcleo nativo en Rust (`octacrypt_native`).
# El módulo nativo se compila con maturin; cuando no está instalado, los tests
# nativos se omiten y solo se verifican los fallbacks en Python.

import pytest

from octacrypt import native
from octacrypt.utils.memory import zeroize


def _native():
    return pytest.importorskip("octacrypt_native")


# ─── Fallback en Python (siempre se ejecuta) ─────────────

def test_available_flag_is_bool():
    assert isinstance(native.is_available(), bool)


def test_zeroize_falls_back_to_python(monkeypatch):
    monkeypatch.setattr(native, "secure_zeroize", lambda buf: False)
    buf = bytearray(b"secreto")
    zeroize(buf)
    assert buf == b"\x00" * len(b"secreto")


def test_zeroize_ignores_immutable_bytes():
    data = b"secreto"
    zeroize(data)
    assert data == b"secreto"


def test_native_secure_zeroize_rejects_non_bytearray():
    assert native.secure_zeroize(b"bytes") is False
    assert native.secure_zeroize(memoryview(b"view")) is False


# ─── Núcleo nativo (solo si está construido) ─────────────

@pytest.mark.skipif(not native.is_available(), reason="núcleo nativo no instalado")
def test_native_version_exposed():
    assert native.version()
    assert native.version() == _native().__version__


@pytest.mark.skipif(not native.is_available(), reason="núcleo nativo no instalado")
def test_native_secure_zeroize_wipes_buffer():
    buf = bytearray(b"password-super-secreta")
    assert native.secure_zeroize(buf) is True
    assert buf == b"\x00" * len(buf)


@pytest.mark.skipif(not native.is_available(), reason="núcleo nativo no instalado")
def test_native_zeroize_and_python_fallback_agree():
    a = bytearray(b"abc123")
    b = bytearray(b"abc123")
    assert native.secure_zeroize(a) is True
    zeroize(b)
    assert a == b == b"\x00" * 6


@pytest.mark.skipif(not native.is_available(), reason="núcleo nativo no instalado")
def test_native_aes_gcm_interop_with_cryptography():
    import os

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from octacrypt.algorithms.aes import AESAlgorithm

    mod = _native()
    key = os.urandom(32)
    plaintext = b"interop AES-256-GCM"

    # Rust cifra -> Python descifra
    blob = bytes(mod.aes_gcm_encrypt(key, plaintext))
    nonce, ct = blob[:12], blob[12:]
    assert AESGCM(key).decrypt(nonce, ct, None) == plaintext

    # Python cifra -> Rust descifra
    py_blob = AESAlgorithm(key).encrypt(plaintext)
    assert bytes(mod.aes_gcm_decrypt(key, py_blob)) == plaintext


@pytest.mark.skipif(not native.is_available(), reason="núcleo nativo no instalado")
def test_native_chacha_interop_with_cryptography():
    import os

    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    from octacrypt.algorithms.chacha import ChaChaAlgorithm

    mod = _native()
    key = os.urandom(32)
    plaintext = b"interop ChaCha20-Poly1305"

    blob = bytes(mod.chacha20_encrypt(key, plaintext))
    nonce, ct = blob[:12], blob[12:]
    assert ChaCha20Poly1305(key).decrypt(nonce, ct, None) == plaintext

    py_blob = ChaChaAlgorithm(key).encrypt(plaintext)
    assert bytes(mod.chacha20_decrypt(key, py_blob)) == plaintext


@pytest.mark.skipif(not native.is_available(), reason="núcleo nativo no instalado")
def test_native_ed25519_roundtrip():
    mod = _native()
    sk, pk = mod.ed25519_keypair()
    signature = mod.ed25519_sign(sk, b"mensaje")
    assert mod.ed25519_verify(pk, b"mensaje", signature) is True
    assert mod.ed25519_verify(pk, b"otro", signature) is False


@pytest.mark.skipif(not native.is_available(), reason="núcleo nativo no instalado")
def test_native_mlkem_roundtrip():
    mod = _native()
    sk, pk = mod.mlkem_keypair("mlkem768")
    shared_enc, ct = mod.mlkem_encapsulate(pk, "mlkem768")
    shared_dec = mod.mlkem_decapsulate(sk, ct, "mlkem768")
    assert bytes(shared_enc) == bytes(shared_dec)
    assert len(bytes(shared_enc)) == 32
