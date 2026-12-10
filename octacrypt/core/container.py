# octacrypt/core/container.py
#
# Contenedor binario autenticado "v2" de OctaCrypt.
#
# Motivación de seguridad frente al formato antiguo (v1):
#   * KDF moderno memory-hard (Argon2id) por defecto, en vez de PBKDF2.
#   * Parámetros de KDF almacenados => se pueden endurecer en el futuro sin
#     romper la lectura de archivos existentes.
#   * La cabecera completa (magic, versión, algoritmo, KDF, parámetros,
#     salt y nonce) se autentica como AAD del AEAD: cualquier manipulación
#     invalida el tag en lugar de fallar de forma ambigua.
#
# Layout (enteros big-endian):
#   magic        4B  "OCF2"
#   version      1B  = 2
#   algo_id      1B  1=AES-256-GCM, 2=ChaCha20-Poly1305
#   kdf_id       1B  1=PBKDF2-SHA256, 2=Argon2id
#   flags        1B  = 0 (reservado)
#   [params KDF]
#       pbkdf2  -> 4B iteraciones
#       argon2id-> 4B memory_cost(KiB) | 4B time_cost | 4B parallelism
#   salt_len     1B
#   nonce_len    1B
#   salt         salt_len B
#   nonce        nonce_len B
#   ciphertext   resto (incluye el tag del AEAD)
#
# El AAD del AEAD es exactamente la cabecera (desde magic hasta el final del
# nonce).

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from octacrypt.algorithms.aes import AESAlgorithm
from octacrypt.algorithms.chacha import ChaChaAlgorithm
from octacrypt.utils.kdf import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    PBKDF2_MIN_ITERATIONS,
    SALT_SIZE,
    derive_key_argon2id,
    derive_key_pbkdf2,
    validate_argon2_params,
    validate_pbkdf2_iterations,
)

MAGIC = b"OCF2"
VERSION = 2

NONCE_SIZE = 12
TAG_SIZE = 16
MIN_SALT_SIZE = 16
MAX_SALT_SIZE = 64

ALGO_IDS = {"aes": 1, "chacha20": 2}
ALGO_NAMES = {v: k for k, v in ALGO_IDS.items()}
KDF_IDS = {"pbkdf2": 1, "argon2id": 2}
KDF_NAMES = {v: k for k, v in KDF_IDS.items()}

_FIXED_PREFIX = 8  # magic(4)+version(1)+algo(1)+kdf(1)+flags(1)


class ContainerError(ValueError):
    """Contenedor v2 inválido, truncado o manipulado."""


@dataclass(frozen=True)
class ContainerHeader:
    algo: str
    kdf: str
    salt: bytes
    nonce: bytes
    kdf_params: dict
    ct_offset: int
    authenticated: bytes  # bytes de cabecera usados como AAD


def is_container(data: bytes) -> bool:
    """True si `data` comienza con la cabecera de un contenedor v2."""
    return len(data) >= len(MAGIC) and data[:len(MAGIC)] == MAGIC


def _make_cipher(algo: str, key: bytes):
    if algo == "aes":
        return AESAlgorithm(key)
    if algo == "chacha20":
        return ChaChaAlgorithm(key)
    raise ContainerError(f"Algoritmo no soportado en contenedor v2: '{algo}'.")


def _build_header(algo: str, kdf: str, salt: bytes, nonce: bytes, params: dict) -> bytes:
    algo_id = ALGO_IDS[algo]
    kdf_id = KDF_IDS[kdf]
    if kdf == "pbkdf2":
        params_bytes = struct.pack(">I", params["iterations"])
    else:  # argon2id
        params_bytes = struct.pack(
            ">III",
            params["memory_cost"],
            params["time_cost"],
            params["parallelism"],
        )
    return (
        MAGIC
        + bytes([VERSION, algo_id, kdf_id, 0])
        + params_bytes
        + bytes([len(salt), len(nonce)])
        + salt
        + nonce
    )


def _derive(kdf: str, password: str, salt: bytes, params: dict) -> bytes:
    if kdf == "pbkdf2":
        return derive_key_pbkdf2(password, salt, params["iterations"])
    if kdf == "argon2id":
        return derive_key_argon2id(
            password,
            salt,
            memory_cost=params["memory_cost"],
            time_cost=params["time_cost"],
            parallelism=params["parallelism"],
        )
    raise ContainerError(f"KDF no soportado en contenedor v2: '{kdf}'.")


def encrypt(
    plaintext: bytes,
    password: str,
    algorithm: str = "aes",
    kdf: str = "argon2id",
    kdf_params: dict | None = None,
) -> bytes:
    """Cifra `plaintext` en un contenedor v2 autenticado."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext debe ser bytes.")
    if algorithm not in ALGO_IDS:
        raise ContainerError(
            f"Algoritmo no soportado: '{algorithm}'. Disponibles: {list(ALGO_IDS)}."
        )
    if kdf not in KDF_IDS:
        raise ContainerError(f"KDF no soportado: '{kdf}'. Disponibles: {list(KDF_IDS)}.")

    if kdf == "argon2id":
        params = {
            "memory_cost": ARGON2_MEMORY_COST,
            "time_cost": ARGON2_TIME_COST,
            "parallelism": ARGON2_PARALLELISM,
        }
        if kdf_params:
            params.update(kdf_params)
        validate_argon2_params(
            params["memory_cost"], params["time_cost"], params["parallelism"]
        )
    else:  # pbkdf2
        params = {"iterations": PBKDF2_MIN_ITERATIONS}
        if kdf_params and "iterations" in kdf_params:
            params["iterations"] = kdf_params["iterations"]
        validate_pbkdf2_iterations(params["iterations"])

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    header = _build_header(algorithm, kdf, salt, nonce, params)

    key = _derive(kdf, password, salt, params)
    cipher = _make_cipher(algorithm, key)
    ciphertext = cipher.encrypt_raw(nonce, bytes(plaintext), header)
    return header + ciphertext


def parse_header(data: bytes) -> ContainerHeader:
    """Parsea y valida la cabecera de un contenedor v2."""
    if len(data) < _FIXED_PREFIX:
        raise ContainerError("Contenedor v2 demasiado corto para la cabecera.")
    if data[:4] != MAGIC:
        raise ContainerError("Magic de contenedor v2 inválido.")
    version = data[4]
    if version != VERSION:
        raise ContainerError(
            f"Versión de contenedor no soportada: {version} (se esperaba {VERSION})."
        )
    algo_id, kdf_id, flags = data[5], data[6], data[7]
    if flags != 0:
        raise ContainerError("Banderas de contenedor v2 no soportadas (deben ser 0).")
    if algo_id not in ALGO_NAMES:
        raise ContainerError(f"algo_id desconocido en contenedor v2: {algo_id}.")
    if kdf_id not in KDF_NAMES:
        raise ContainerError(f"kdf_id desconocido en contenedor v2: {kdf_id}.")

    algo = ALGO_NAMES[algo_id]
    kdf = KDF_NAMES[kdf_id]
    off = _FIXED_PREFIX

    if kdf == "pbkdf2":
        if len(data) < off + 4:
            raise ContainerError("Contenedor v2 truncado en parámetros PBKDF2.")
        iterations = struct.unpack_from(">I", data, off)[0]
        off += 4
        validate_pbkdf2_iterations(iterations)
        params = {"iterations": iterations}
    else:  # argon2id
        if len(data) < off + 12:
            raise ContainerError("Contenedor v2 truncado en parámetros Argon2id.")
        memory_cost, time_cost, parallelism = struct.unpack_from(">III", data, off)
        off += 12
        validate_argon2_params(memory_cost, time_cost, parallelism)
        params = {
            "memory_cost": memory_cost,
            "time_cost": time_cost,
            "parallelism": parallelism,
        }

    if len(data) < off + 2:
        raise ContainerError("Contenedor v2 truncado en longitudes de salt/nonce.")
    salt_len = data[off]
    nonce_len = data[off + 1]
    off += 2

    if not (MIN_SALT_SIZE <= salt_len <= MAX_SALT_SIZE):
        raise ContainerError(f"salt_len inválido en contenedor v2: {salt_len}.")
    if nonce_len != NONCE_SIZE:
        raise ContainerError(f"nonce_len inválido en contenedor v2: {nonce_len}.")

    if len(data) < off + salt_len + nonce_len:
        raise ContainerError("Contenedor v2 truncado en salt o nonce.")
    salt = data[off:off + salt_len]
    off += salt_len
    nonce = data[off:off + nonce_len]
    off += nonce_len

    if len(data) < off + TAG_SIZE:
        raise ContainerError("Contenedor v2 sin ciphertext/tag suficiente.")

    return ContainerHeader(
        algo=algo,
        kdf=kdf,
        salt=salt,
        nonce=nonce,
        kdf_params=params,
        ct_offset=off,
        authenticated=data[:off],
    )


def decrypt(data: bytes, password: str) -> bytes:
    """Descifra y autentica un contenedor v2."""
    header = parse_header(data)
    key = _derive(header.kdf, password, header.salt, header.kdf_params)
    cipher = _make_cipher(header.algo, key)
    ciphertext = data[header.ct_offset:]
    return cipher.decrypt_raw(header.nonce, ciphertext, header.authenticated)
