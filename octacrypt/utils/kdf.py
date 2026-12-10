import os

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from octacrypt.utils.memory import zeroize

SALT_SIZE = 16        # 128 bits
ITERATIONS = 200_000  # seguro y razonable en 2025
KEY_SIZE = 32         # AES-256


def derive_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str):
        raise TypeError("Password must be a string")

    if not isinstance(salt, bytes):
        raise TypeError("Salt must be bytes")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend()
    )

    # Se trabaja sobre un búfer mutable para poder borrarlo de forma
    # best-effort tras derivar la clave (ver utils/memory.py).
    password_bytes = bytearray(password.encode("utf-8"))
    try:
        return kdf.derive(password_bytes)
    finally:
        zeroize(password_bytes)


def generate_salt() -> bytes:
    return os.urandom(SALT_SIZE)
