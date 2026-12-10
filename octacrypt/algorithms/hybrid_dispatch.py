# octacrypt/algorithms/hybrid_dispatch.py
#
# Despachador del cifrado híbrido clásico:
#   - X25519 + HKDF-SHA256 + AES-256-GCM (recomendado, más rápido)
#   - RSA-OAEP + AES-256-GCM (compatibilidad)
#
# La selección es automática:
#   * Al cifrar, se inspecciona el tipo de la clave pública PEM.
#   * Al descifrar, se inspecciona el magic del blob (OCXH => X25519).

from __future__ import annotations

from octacrypt.algorithms.hybrid import HybridCipher
from octacrypt.algorithms.hybrid_x25519 import (
    X25519HybridCipher,
    is_x25519_blob,
    public_key_is_x25519,
)


def hybrid_encrypt(plaintext: bytes, public_key_pem: bytes) -> bytes:
    """Cifra con X25519 o RSA según el tipo de la clave pública."""
    if public_key_is_x25519(public_key_pem):
        return X25519HybridCipher(public_key_pem=public_key_pem).encrypt(plaintext)
    return HybridCipher(public_key_pem=public_key_pem).encrypt(plaintext)


def hybrid_decrypt(
    data: bytes,
    private_key_pem: bytes,
    private_key_password: bytes | None = None,
) -> bytes:
    """Descifra un blob X25519 o RSA según su cabecera."""
    if is_x25519_blob(data):
        return X25519HybridCipher(
            private_key_pem=private_key_pem,
            private_key_password=private_key_password,
        ).decrypt(data)
    return HybridCipher(
        private_key_pem=private_key_pem,
        private_key_password=private_key_password,
    ).decrypt(data)


def hybrid_scheme(public_key_pem: bytes) -> str:
    """Nombre legible del esquema híbrido asociado a una clave pública."""
    return "X25519 + HKDF-SHA256 + AES-256-GCM" if public_key_is_x25519(
        public_key_pem
    ) else "RSA-OAEP + AES-256-GCM"
