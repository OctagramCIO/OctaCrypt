import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from octacrypt.utils.memory import zeroize

# ── PBKDF2 (compatibilidad con el formato antiguo) ──────────────────────
SALT_SIZE = 16        # 128 bits
ITERATIONS = 200_000  # parámetro histórico del formato v1
KEY_SIZE = 32         # AES-256 / ChaCha20

# ── Argon2id (formato v2, recomendado) ──────────────────────────────────
# Parámetros por defecto: 64 MiB, 3 pasadas, 1 carril (OWASP: robusto).
ARGON2_SALT_SIZE = 16
ARGON2_MEMORY_COST = 65_536      # KiB = 64 MiB
ARGON2_TIME_COST = 3
ARGON2_PARALLELISM = 1

# Límites para evitar DoS al descifrar un archivo con parámetros maliciosos.
ARGON2_MIN_MEMORY_COST = 8
ARGON2_MAX_MEMORY_COST = 262_144      # 256 MiB (tope anti-DoS al descifrar)
ARGON2_MIN_TIME_COST = 1
ARGON2_MAX_TIME_COST = 10
ARGON2_MIN_PARALLELISM = 1
ARGON2_MAX_PARALLELISM = 16

# Límites para el PBKDF2 almacenado en archivos v2 (evita también DoS).
PBKDF2_MIN_ITERATIONS = 100_000
PBKDF2_MAX_ITERATIONS = 5_000_000


class KdfError(ValueError):
    """Parámetros de KDF inválidos o fuera de rango."""


def validate_argon2_params(memory_cost: int, time_cost: int, parallelism: int) -> None:
    if not (ARGON2_MIN_MEMORY_COST <= memory_cost <= ARGON2_MAX_MEMORY_COST):
        raise KdfError(
            f"memoria de Argon2id fuera de rango: {memory_cost} KiB "
            f"(permitido {ARGON2_MIN_MEMORY_COST}..{ARGON2_MAX_MEMORY_COST})."
        )
    if not (ARGON2_MIN_TIME_COST <= time_cost <= ARGON2_MAX_TIME_COST):
        raise KdfError(
            f"pasadas de Argon2id fuera de rango: {time_cost} "
            f"(permitido {ARGON2_MIN_TIME_COST}..{ARGON2_MAX_TIME_COST})."
        )
    if not (ARGON2_MIN_PARALLELISM <= parallelism <= ARGON2_MAX_PARALLELISM):
        raise KdfError(
            f"paralelismo de Argon2id fuera de rango: {parallelism} "
            f"(permitido {ARGON2_MIN_PARALLELISM}..{ARGON2_MAX_PARALLELISM})."
        )


def validate_pbkdf2_iterations(iterations: int) -> None:
    if not (PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS):
        raise KdfError(
            f"iteraciones PBKDF2 fuera de rango: {iterations} "
            f"(permitido {PBKDF2_MIN_ITERATIONS}..{PBKDF2_MAX_ITERATIONS})."
        )


def derive_key(password: str, salt: bytes) -> bytes:
    """PBKDF2-HMAC-SHA256 (formato antiguo). Mantener para compatibilidad."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string")

    if not isinstance(salt, bytes):
        raise TypeError("Salt must be bytes")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
    )

    # Se trabaja sobre un búfer mutable para poder borrarlo de forma
    # best-effort tras derivar la clave (ver utils/memory.py).
    password_bytes = bytearray(password.encode("utf-8"))
    try:
        return kdf.derive(password_bytes)
    finally:
        zeroize(password_bytes)


def derive_key_pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    """PBKDF2 con iteraciones explícitas (usado por archivos/mensajes v2)."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string")
    if not isinstance(salt, bytes):
        raise TypeError("Salt must be bytes")
    validate_pbkdf2_iterations(iterations)

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    password_bytes = bytearray(password.encode("utf-8"))
    try:
        return kdf.derive(password_bytes)
    finally:
        zeroize(password_bytes)


def derive_key_argon2id(
    password: str,
    salt: bytes,
    *,
    memory_cost: int = ARGON2_MEMORY_COST,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> bytes:
    """Argon2id (memory-hard). Formato v2 y recomendado para nuevos datos."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string")
    if not isinstance(salt, bytes):
        raise TypeError("Salt must be bytes")
    validate_argon2_params(memory_cost, time_cost, parallelism)

    kdf = Argon2id(
        salt=salt,
        length=KEY_SIZE,
        iterations=time_cost,
        lanes=parallelism,
        memory_cost=memory_cost,
    )
    password_bytes = bytearray(password.encode("utf-8"))
    try:
        return kdf.derive(password_bytes)
    finally:
        zeroize(password_bytes)


def generate_salt(size: int = SALT_SIZE) -> bytes:
    return os.urandom(size)
