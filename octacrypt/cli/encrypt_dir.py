
from pathlib import Path

import click

from octacrypt.core.dir_crypto import (
    decrypt_directory,
    encrypt_directory,
    get_directory_info,
)


def _fmt(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024**2:
        return f"{n / 1024:.1f} KB"
    if n < 1024**3:
        return f"{n / 1024**2:.1f} MB"
    return f"{n / 1024**3:.2f} GB"


@click.command("encrypt-dir")
@click.argument("input_dir")
@click.option(
    "--key",
    required=True,
    help="Contrasena de cifrado",
)
@click.option(
    "--out",
    default=None,
    help="Directorio de salida (default: input.enc)",
)
@click.option(
    "--alg",
    default="aes",
    type=click.Choice(["aes", "chacha20"]),
    help="Algoritmo",
)
def encrypt_dir(input_dir, key, out, alg):
    """Cifra un directorio preservando su estructura."""

    input_path = Path(input_dir)

    if not input_path.is_dir():
        raise click.ClickException(
            f"No es un directorio valido: {input_path}"
        )

    label = (
        "AES-256-GCM"
        if alg == "aes"
        else "ChaCha20-Poly1305"
    )

    click.echo(f"Cifrando con {label}...")

    try:
        result, files, total = encrypt_directory(
            input_path,
            Path(out) if out else None,
            key=key,
            algorithm=alg,
        )

        click.echo("Directorio cifrado correctamente")
        click.echo(f"   -> Entrada  : {input_path}")
        click.echo(f"   -> Salida   : {result}")
        click.echo(f"   -> Archivos : {files}")
        click.echo(f"   -> Tamano   : {_fmt(total)}")

    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@click.command("decrypt-dir")
@click.argument("input_dir")
@click.option(
    "--key",
    required=True,
    help="Contrasena de descifrado",
)
@click.option(
    "--out",
    default=None,
    help="Directorio de salida",
)
@click.option(
    "--allow-legacy",
    is_flag=True,
    default=False,
    help=(
        "Permitir manifiestos v1 sin autenticacion. "
        "Usar solo con archivos de confianza."
    ),
)
def decrypt_dir(input_dir, key, out, allow_legacy):
    """Descifra un directorio cifrado con OctaCrypt."""

    input_path = Path(input_dir)

    if not input_path.is_dir():
        raise click.ClickException(
            f"No es un directorio valido: {input_path}"
        )

    if allow_legacy:
        click.echo(
            "ADVERTENCIA: compatibilidad heredada habilitada.",
            err=True,
        )

    click.echo("Descifrando directorio...")

    try:
        result, files, total = decrypt_directory(
            input_path,
            Path(out) if out else None,
            key=key,
            allow_legacy=allow_legacy,
        )

        click.echo("Directorio descifrado correctamente")
        click.echo(f"   -> Entrada  : {input_path}")
        click.echo(f"   -> Salida   : {result}")
        click.echo(f"   -> Archivos : {files}")
        click.echo(f"   -> Tamano   : {_fmt(total)}")

    except (FileNotFoundError, FileExistsError) as exc:
        raise click.ClickException(str(exc)) from exc

    except Exception as exc:
        raise click.ClickException(
            "No se pudo descifrar. Verifica la contrasena, "
            "la integridad del manifiesto y su version."
        ) from exc


@click.command("dir-info")
@click.argument("input_dir")
@click.option(
    "--key",
    default=None,
    help="Contrasena para manifiestos protegidos",
)
@click.option(
    "--allow-legacy",
    is_flag=True,
    default=False,
    help=(
        "Permitir consultar manifiestos v1 no autenticados."
    ),
)
def dir_info(input_dir, key, allow_legacy):
    """Muestra informacion de un directorio cifrado."""

    try:
        info = get_directory_info(
            Path(input_dir),
            key=key,
            allow_legacy=allow_legacy,
        )

        click.echo("Directorio OctaCrypt")
        click.echo(
            f"   -> Original  : {info['original_dir']}"
        )
        click.echo(
            f"   -> Algoritmo : {info['algorithm'].upper()}"
        )
        click.echo(
            f"   -> Archivos  : {info['total_files']}"
        )
        click.echo(
            f"   -> Tamano    : {_fmt(info['total_bytes'])}"
        )
        click.echo(
            f"   -> Creado    : {info['created_at']}"
        )

        click.echo("\nArchivos:")

        for entry in info["files"]:
            click.echo(
                f"   {entry['original']} "
                f"({_fmt(entry['size'])})"
            )

    except (ValueError, UnicodeError) as exc:
        raise click.ClickException(str(exc)) from exc

    except Exception as exc:
        raise click.ClickException(
            "No se pudo leer el manifiesto. "
            "Verifica la contrasena o su integridad."
        ) from exc
