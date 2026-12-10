# octacrypt/algorithms/hybrid_x25519.py
#
# Cifrado híbrido clásico moderno: X25519 (ECDH) + HKDF-SHA256 + AES-256-GCM.
#
# Motivación:
#   - RSA-OAEP sigue siendo seguro, pero es más lento y usa claves/ciphertexts
#     mucho más grandes. X25519 ofrece ~128 bits de seguridad con claves de
#     32 bytes y es de tiempo constante.
#   - Cada mensaje usa un par efímero X25519 => confidencialidad hacia delante
#     (forward secrecy) para los datos cifrados.
#   - El secreto ECDH nunca se usa directamente: se pasa por HKDF-SHA256 con un
#     salt aleatorio y un `info` de dominio.
#
# Formato del blob (enteros big-endian, autodescriptivo):
#   [4B  magic "OCXH"]
#   [1B  versión = 1]
#   [32B clave pública efímera X25519]
#   [16B salt HKDF]
#   [12B nonce AES-GCM]
#   [N   ciphertext + tag 16B]
#
# El AAD de AES-GCM es exactamente la cabecera (magic..salt): cualquier
# manipulación de la clave efímera, la versión o el salt invalida el tag.

from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from octacrypt.utils.memory import zeroize

MAGIC = b"OCXH"
VERSION = 1
PUBLIC_KEY_SIZE = 32
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16

_HKDF_INFO = b"octacrypt-x25519-hybrid-v1"
_HEADER_SIZE = len(MAGIC) + 1 + PUBLIC_KEY_SIZE + SALT_SIZE


def is_x25519_blob(data: bytes | bytearray) -> bool:
    """True si `data` comienza con la cabecera de un blob X25519."""
    return len(data) >= len(MAGIC) and bytes(data[: len(MAGIC)]) == MAGIC


def public_key_is_x25519(pem: bytes) -> bool:
    """True si el PEM contiene una clave pública X25519 (no RSA, etc.)."""
    try:
        return isinstance(_load_pem_public_key(pem), x25519.X25519PublicKey)
    except Exception:
        return False


def _load_pem_public_key(pem: bytes):
    return serialization.load_pem_public_key(pem)


def _load_pem_private_key(pem: bytes, password: bytes | None):
    return serialization.load_pem_private_key(pem, password=password)


def _derive_key(shared_secret: bytes, salt: bytes) -> bytearray:
    """Deriva una clave AES-256 con HKDF-SHA256 en un búfer mutable."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_HKDF_INFO,
    )
    # HKDF.derive() devuelve bytes inmutables; copiamos a bytearray para poder
    # borrar nuestra copia tras inicializar el cifrador.
    return bytearray(hkdf.derive(shared_secret))


class X25519HybridCipher:
    """
    Cifrado híbrido X25519 + HKDF-SHA256 + AES-256-GCM.

    Para cifrar se usa la clave pública X25519 del destinatario.
    Para descifrar se usa su clave privada X25519.
    """

    def __init__(
        self,
        public_key_pem: bytes | None = None,
        private_key_pem: bytes | None = None,
        private_key_password: bytes | None = None,
    ):
        self._public_key = None
        self._private_key = None

        if public_key_pem:
            key = _load_pem_public_key(public_key_pem)
            if not isinstance(key, x25519.X25519PublicKey):
                raise ValueError(
                    "Se esperaba una clave pública X25519, no "
                    f"{type(key).__name__}. Usa --alg hybrid para RSA."
                )
            self._public_key = key

        if private_key_pem:
            key = _load_pem_private_key(private_key_pem, private_key_password)
            if not isinstance(key, x25519.X25519PrivateKey):
                raise ValueError(
                    "Se esperaba una clave privada X25519, no "
                    f"{type(key).__name__}. Usa --alg hybrid para RSA."
                )
            self._private_key = key

    # ------------------------------------------------------------------
    # Generación de claves
    # ------------------------------------------------------------------

    @staticmethod
    def generate_keypair() -> tuple[bytes, bytes]:
        """
        Genera un par X25519.

        Returns:
            (private_key_pem, public_key_pem) como bytes PEM (PKCS#8 / SPKI).
        """
        private_key = x25519.X25519PrivateKey.generate()
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return private_pem, public_pem

    # ------------------------------------------------------------------
    # Encrypt
    # ------------------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Cifra `plaintext` con una clave efímera X25519.

        Returns:
            magic || versión || eph_pub || salt || nonce || ciphertext+tag
        """
        if self._public_key is None:
            raise ValueError("Se necesita una clave pública X25519 para cifrar.")
        if not isinstance(plaintext, (bytes, bytearray)):
            raise TypeError("plaintext debe ser bytes.")

        # 1. Par efímero: solo existe para este mensaje (forward secrecy).
        ephemeral_private = x25519.X25519PrivateKey.generate()
        ephemeral_public = ephemeral_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        # 2. Secreto ECDH + HKDF con salt aleatorio.
        shared_secret = ephemeral_private.exchange(self._public_key)
        salt = os.urandom(SALT_SIZE)
        header = MAGIC + bytes([VERSION]) + ephemeral_public + salt

        key = _derive_key(shared_secret, salt)
        try:
            aesgcm = AESGCM(key)
            nonce = os.urandom(NONCE_SIZE)
            ciphertext = aesgcm.encrypt(nonce, bytes(plaintext), header)
        finally:
            zeroize(key)

        return header + nonce + ciphertext

    # ------------------------------------------------------------------
    # Decrypt
    # ------------------------------------------------------------------

    def decrypt(self, data: bytes) -> bytes:
        """
        Descifra un blob de X25519HybridCipher.encrypt().
        """
        if self._private_key is None:
            raise ValueError("Se necesita una clave privada X25519 para descifrar.")
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("data debe ser bytes.")
        if not is_x25519_blob(data):
            raise ValueError("El blob no es un cifrado híbrido X25519 (magic inválido).")
        if len(data) < _HEADER_SIZE + NONCE_SIZE + TAG_SIZE:
            raise ValueError("Blob X25519 truncado o demasiado corto.")

        version = data[4]
        if version != VERSION:
            raise ValueError(f"Versión X25519 no soportada: {version}.")

        public_start = len(MAGIC) + 1
        ephemeral_public = bytes(data[public_start : public_start + PUBLIC_KEY_SIZE])
        salt = bytes(
            data[public_start + PUBLIC_KEY_SIZE : public_start + PUBLIC_KEY_SIZE + SALT_SIZE]
        )
        header = bytes(data[:_HEADER_SIZE])
        nonce = bytes(data[_HEADER_SIZE : _HEADER_SIZE + NONCE_SIZE])
        ciphertext = bytes(data[_HEADER_SIZE + NONCE_SIZE :])

        try:
            ephemeral_key = x25519.X25519PublicKey.from_public_bytes(ephemeral_public)
            shared_secret = self._private_key.exchange(ephemeral_key)
        except ValueError:
            raise ValueError("Clave efímera X25519 inválida.") from None

        key = _derive_key(shared_secret, salt)
        try:
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(nonce, ciphertext, header)
        finally:
            zeroize(key)
