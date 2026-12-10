# octacrypt/cli/decrypt.py

from pathlib import Path

import click

from octacrypt.core.container import ALGO_NAMES, MAGIC
from octacrypt.core.crypto import decrypt_file


def _read_algo_prefix(input_path: Path) -> str | None:
    """
    Detecta el algoritmo de un archivo cifrado.

    Soporta el contenedor v2 (magic "OCF2", algo_id en el byte 5) y el
    formato antiguo v1 (prefijo ASCII de 10 bytes con el nombre del algoritmo).
    """
    with open(input_path, "rb") as f:
        head = f.read(16)
    if head[:len(MAGIC)] == MAGIC:
        if len(head) < 6:
            return None
        return ALGO_NAMES.get(head[5])
    if len(head) < 10:
        return None
    return head[:10].rstrip(b"\x00").decode(errors="replace") or None


@click.command("decrypt")
@click.argument("input_file")
@click.option("--key", default=None, help="Contrasena de descifrado")
@click.option("--out", default=None, help="Archivo de salida (default: elimina .enc)")
@click.option(
    "--alg",
    default=None,
    type=click.Choice(["aes", "chacha20", "hybrid"]),
    help="Algoritmo usado al cifrar: hybrid requiere --priv; aes/chacha20 se detectan automaticamente",
)
@click.option("--priv", "priv_key", default=None, help="Clave privada X25519 o RSA para modo hybrid")
@click.option("--password", default=None, help="Contrasena de la clave privada (si esta cifrada)")
def decrypt(input_file, key, out, alg, priv_key, password):
    """
    Descifra un archivo cifrado con encrypt.

    El algoritmo simetrico (aes/chacha20) se detecta automaticamente desde
    el propio archivo. Usa --alg solo para validar o para el modo hybrid.

    \b
    Ejemplos:
      octacrypt decrypt doc.pdf.enc --key mipassword
      octacrypt decrypt doc.pdf.enc --key mipassword --alg chacha20
      octacrypt decrypt doc.pdf.enc --alg hybrid --priv key_private.pem --password mipassword
    """
    input_path = Path(input_file)
    if not input_path.exists():
        raise click.ClickException(f"Archivo no encontrado: {input_path}")

    output_path = Path(out) if out else (
        input_path.with_suffix("") if input_path.suffix == ".enc"
        else input_path.with_suffix(".dec")
    )
    if output_path.resolve() == input_path.resolve():
        raise click.ClickException(
            "La ruta de salida coincide con la de entrada; especifica --out."
        )

    if alg == "hybrid":
        if not priv_key:
            raise click.ClickException("El modo hybrid requiere --priv <clave_privada.pem>")
        priv_path = Path(priv_key)
        if not priv_path.exists():
            raise click.ClickException(f"Clave privada no encontrada: {priv_path}")
        from octacrypt.algorithms.hybrid_dispatch import hybrid_decrypt
        from octacrypt.algorithms.hybrid_x25519 import is_x25519_blob
        try:
            raw = input_path.read_bytes()
            output_path.write_bytes(
                hybrid_decrypt(
                    raw,
                    priv_path.read_bytes(),
                    password.encode() if password else None,
                )
            )
            scheme = "X25519 + AES-256-GCM" if is_x25519_blob(raw) else "RSA-OAEP + AES-256-GCM"
            click.echo(f"Archivo descifrado correctamente ({scheme})")
            click.echo(f"   -> Entrada : {input_path}")
            click.echo(f"   -> Salida  : {output_path}")
            click.echo(f"   -> Clave   : {priv_path}")
        except Exception as e:
            raise click.ClickException(f"No se pudo descifrar: {e}")
    else:
        if not key:
            raise click.ClickException(f"El modo {alg or 'aes'} requiere --key <contrasena>")

        embedded_alg = _read_algo_prefix(input_path)
        if alg and embedded_alg and alg != embedded_alg:
            raise click.ClickException(
                f"El archivo fue cifrado con '{embedded_alg}', no con '{alg}'. "
                f"Usa --alg {embedded_alg} o elimina --alg."
            )

        try:
            result = decrypt_file(
                input_path=input_path,
                output_path=output_path,
                key=key,
            )
            click.echo("Archivo descifrado correctamente")
            click.echo(f"   -> Entrada : {input_path}")
            click.echo(f"   -> Salida  : {result}")
        except Exception as e:
            raise click.ClickException(
                f"No se pudo descifrar. Verifica la contrasena y el algoritmo. ({type(e).__name__})"
            )
