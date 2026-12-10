from pathlib import Path

from octacrypt.core import container
from octacrypt.core.crypto_engine import CryptoEngine
from octacrypt.utils.kdf import SALT_SIZE, derive_key

# Tamaño del prefijo de algoritmo del formato antiguo (v1).
_LEGACY_ALGO_PREFIX = 10


def encrypt_file(input_path, output_path, key: str, algorithm: str = "aes", kdf: str = "argon2id"):
    """
    Cifra un archivo en el contenedor v2 (Argon2id por defecto, cabecera
    autenticada). Devuelve la ruta de salida.
    """
    input_path = Path(input_path)
    output_path = (
        Path(output_path) if output_path
        else input_path.with_suffix(input_path.suffix + ".enc")
    )
    blob = container.encrypt(input_path.read_bytes(), key, algorithm=algorithm, kdf=kdf)
    with output_path.open("xb") as destination:
        destination.write(blob)
    return output_path


def decrypt_file(input_path, output_path, key: str, algorithm: str = "aes"):
    """
    Descifra un archivo.

    Detecta automáticamente el contenedor v2 (autenticado, Argon2id/PBKDF2
    con parámetros propios) o el formato antiguo v1 (prefijo de 10 bytes +
    salt de 16 bytes + PBKDF2 de 200k iteraciones).
    """
    input_path = Path(input_path)
    output_path = Path(output_path) if output_path else input_path.with_suffix("")
    raw = input_path.read_bytes()

    # ── Formato v2 (contenedor autenticado) ──────────────────────────────
    if container.is_container(raw):
        plaintext = container.decrypt(raw, key)
        with output_path.open("xb") as destination:
            destination.write(plaintext)
        return output_path

    # ── Formato antiguo v1 (solo lectura, compatibilidad) ────────────────
    algo_prefix = raw[:_LEGACY_ALGO_PREFIX].rstrip(b"\x00").decode(errors="replace")
    if algo_prefix not in CryptoEngine._SYMMETRIC:
        raise ValueError(
            f"Archivo cifrado no válido: algoritmo desconocido '{algo_prefix}'. "
            "El archivo puede haber sido manipulado o no fue creado por OctaCrypt."
        )
    salt = raw[_LEGACY_ALGO_PREFIX:_LEGACY_ALGO_PREFIX + SALT_SIZE]
    if len(salt) != SALT_SIZE:
        raise ValueError(
            "Archivo cifrado no válido: salt incompleto (archivo truncado o corrupto)."
        )
    encrypted = raw[_LEGACY_ALGO_PREFIX + SALT_SIZE:]
    if not encrypted:
        raise ValueError("Archivo cifrado no válido: no hay datos cifrados.")
    derived_key = derive_key(key, salt)
    engine = CryptoEngine(algo_prefix, derived_key)
    plaintext = engine.decrypt(encrypted)
    with output_path.open("xb") as destination:
        destination.write(plaintext)
    return output_path
