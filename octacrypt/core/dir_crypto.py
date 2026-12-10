
# octacrypt/core/dir_crypto.py

import json
import warnings
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath

from octacrypt.core import container
from octacrypt.core.crypto import decrypt_file, encrypt_file

MANIFEST_NAME = ".octadir"
MANIFEST_VERSION = "2"
MAX_MANIFEST_BYTES = 16 * 1024 * 1024


def _inside(path: Path, base: Path) -> bool:
    """Comprueba que una ruta pertenece al directorio base."""
    return path.resolve().is_relative_to(base.resolve())


def _relative_path(value: str, field: str) -> Path:
    """Valida rutas relativas incluidas en un manifiesto."""
    if not isinstance(value, str) or not value:
        raise ValueError(
            f"Ruta invalida en manifiesto: {field}"
        )

    if "\\" in value or "\x00" in value:
        raise ValueError(
            f"Ruta invalida en manifiesto: {field}"
        )

    posix = PurePosixPath(value)
    windows = PureWindowsPath(value)

    if (
        posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or any(
            part in ("", ".", "..")
            for part in value.split("/")
        )
    ):
        raise ValueError(
            f"Ruta insegura en manifiesto: {field}"
        )

    return Path(*posix.parts)


def _safe_join(
    base: Path,
    relative: str,
    field: str,
) -> Path:
    """Une rutas evitando escapes del directorio base."""
    rel = _relative_path(relative, field)
    result = base / rel

    if not _inside(result, base):
        raise ValueError(
            f"Ruta fuera del directorio: {field}"
        )

    return result


def _read_manifest(
    input_dir: Path,
    key=None,
    allow_legacy: bool = False,
) -> dict:
    """
    Lee el manifiesto de un directorio cifrado.

    Los manifiestos v2 estan cifrados y autenticados.
    Los manifiestos v1 solo se permiten cuando
    allow_legacy=True.
    """
    path = input_dir / MANIFEST_NAME

    if not path.is_file():
        raise FileNotFoundError(
            f"Manifiesto no encontrado: {path}"
        )

    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError(
            "Manifiesto demasiado grande."
        )

    raw = path.read_bytes()

    if container.is_container(raw):
        if key is None:
            raise ValueError(
                "El manifiesto esta protegido. "
                "Debes proporcionar la contrasena."
            )

        plaintext = container.decrypt(raw, key)
        manifest = json.loads(
            plaintext.decode("utf-8")
        )

        if not isinstance(manifest, dict):
            raise ValueError(
                "Manifiesto corrupto."
            )

        if manifest.get("version") != MANIFEST_VERSION:
            raise ValueError(
                "Version de manifiesto no soportada."
            )

    else:
        if not allow_legacy:
            raise ValueError(
                "Manifiesto heredado sin autenticacion "
                "criptografica. Por seguridad, su lectura "
                "esta deshabilitada. Usa --allow-legacy "
                "solo si confias en su origen."
            )

        manifest = json.loads(
            raw.decode("utf-8")
        )

        if (
            not isinstance(manifest, dict)
            or manifest.get("version") != "1"
        ):
            raise ValueError(
                "Formato de manifiesto no soportado."
            )

        warnings.warn(
            "Manifiesto antiguo v1 sin autenticacion "
            "criptografica. Su contenido podria haber "
            "sido manipulado.",
            UserWarning,
            stacklevel=2,
        )

    return manifest


def _validate_manifest(
    manifest: dict,
    input_dir: Path,
    output_dir: Path,
):
    """Valida entradas, rutas y destinos del manifiesto."""
    entries = manifest.get("files")

    if not isinstance(entries, list):
        raise ValueError(
            "Manifiesto corrupto: lista de archivos invalida."
        )

    seen_sources = set()
    seen_destinations = set()
    validated = []

    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(
                "Entrada de manifiesto invalida."
            )

        source = _safe_join(
            input_dir,
            entry.get("encrypted"),
            "encrypted",
        )

        destination = _safe_join(
            output_dir,
            entry.get("original"),
            "original",
        )

        size = entry.get("size")

        if type(size) is not int or size < 0:
            raise ValueError(
                "Tamano de archivo invalido."
            )

        if (
            source in seen_sources
            or destination in seen_destinations
        ):
            raise ValueError(
                "Rutas duplicadas en el manifiesto."
            )

        if not source.is_file():
            raise FileNotFoundError(
                f"Archivo cifrado no encontrado: {source}"
            )

        if (
            destination.exists()
            or destination.is_symlink()
        ):
            raise FileExistsError(
                "El archivo de destino ya existe: "
                f"{destination}"
            )

        seen_sources.add(source)
        seen_destinations.add(destination)

        validated.append(
            (source, destination, size)
        )

    if manifest.get("version") == MANIFEST_VERSION:
        if manifest.get("total_files") != len(validated):
            raise ValueError(
                "Cantidad de archivos inconsistente."
            )

        if manifest.get("total_bytes") != sum(
            item[2] for item in validated
        ):
            raise ValueError(
                "Tamano total inconsistente."
            )

    return validated


def encrypt_directory(
    input_dir,
    output_dir,
    key: str,
    algorithm: str = "aes",
):
    """
    Cifra un directorio completo.

    Conserva la estructura original y genera
    un manifiesto v2 cifrado y autenticado.
    """
    input_dir = Path(input_dir)

    if not input_dir.is_dir():
        raise ValueError(
            f"No es un directorio: {input_dir}"
        )

    if output_dir is None:
        output_dir = (
            input_dir.parent
            / (input_dir.name + ".enc")
        )
    else:
        output_dir = Path(output_dir)

    if _inside(output_dir, input_dir):
        raise ValueError(
            "La salida no puede estar dentro "
            "del directorio original."
        )

    if _inside(input_dir, output_dir):
        raise ValueError(
            "La salida no puede contener "
            "el directorio original."
        )

    if output_dir.exists():
        raise FileExistsError(
            "El directorio de salida ya existe: "
            f"{output_dir}"
        )

    source_files = sorted(
        path
        for path in input_dir.rglob("*")
        if path.is_file()
    )

    for path in source_files:
        if (
            path.is_symlink()
            or not _inside(path, input_dir)
        ):
            raise ValueError(
                "No se permiten archivos simbolicos."
            )

    output_dir.mkdir(
        parents=True,
        exist_ok=False,
    )

    entries = []
    total_bytes = 0

    for path in source_files:
        relative = path.relative_to(
            input_dir
        ).as_posix()

        encrypted_name = relative + ".enc"

        destination = _safe_join(
            output_dir,
            encrypted_name,
            "encrypted",
        )

        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        encrypt_file(
            path,
            destination,
            key=key,
            algorithm=algorithm,
        )

        size = path.stat().st_size
        total_bytes += size

        entries.append({
            "original": relative,
            "encrypted": encrypted_name,
            "size": size,
        })

    manifest = {
        "version": MANIFEST_VERSION,
        "algorithm": algorithm,
        "original_dir": input_dir.name,
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "files": entries,
        "total_files": len(entries),
        "total_bytes": total_bytes,
    }

    plaintext = json.dumps(
        manifest,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    if len(plaintext) > MAX_MANIFEST_BYTES:
        raise ValueError(
            "Manifiesto demasiado grande."
        )

    encrypted_manifest = container.encrypt(
        plaintext,
        key,
        algorithm=algorithm,
    )

    with (
        output_dir / MANIFEST_NAME
    ).open("xb") as destination:
        destination.write(
            encrypted_manifest
        )

    return (
        output_dir,
        len(entries),
        total_bytes,
    )


def decrypt_directory(
    input_dir,
    output_dir,
    key: str,
    allow_legacy: bool = False,
):
    """
    Descifra un directorio OctaCrypt.

    Rechaza manifiestos v1 por defecto.
    Para permitirlos, se requiere
    allow_legacy=True.
    """
    input_dir = Path(input_dir)

    if not input_dir.is_dir():
        raise ValueError(
            f"No es un directorio: {input_dir}"
        )

    manifest = _read_manifest(
        input_dir,
        key,
        allow_legacy=allow_legacy,
    )

    if output_dir is None:
        original_name = manifest.get(
            "original_dir"
        )

        if (
            not isinstance(original_name, str)
            or not original_name
            or "/" in original_name
            or "\\" in original_name
            or original_name in (".", "..")
        ):
            original_name = (
                input_dir.name.removesuffix(".enc")
            )

        output_dir = (
            input_dir.parent / original_name
        )
    else:
        output_dir = Path(output_dir)

    if _inside(output_dir, input_dir):
        raise ValueError(
            "Salida dentro del directorio cifrado."
        )

    if _inside(input_dir, output_dir):
        raise ValueError(
            "Salida contiene el directorio cifrado."
        )

    if output_dir.exists():
        raise FileExistsError(
            "El directorio de salida ya existe: "
            f"{output_dir}"
        )

    validated = _validate_manifest(
        manifest,
        input_dir,
        output_dir,
    )

    output_dir.mkdir(
        parents=True,
        exist_ok=False,
    )

    total_bytes = 0

    for source, destination, size in validated:
        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        decrypt_file(
            source,
            destination,
            key=key,
        )

        total_bytes += size

    return (
        output_dir,
        len(validated),
        total_bytes,
    )


def get_directory_info(
    input_dir,
    key=None,
    allow_legacy: bool = False,
) -> dict:
    """
    Consulta los metadatos del directorio cifrado.

    Los manifiestos heredados requieren
    autorizacion explicita.
    """
    return _read_manifest(
        Path(input_dir),
        key,
        allow_legacy=allow_legacy,
    )
