# octacrypt/cli/hybrid.py
#
# Comandos CLI para cifrado híbrido:
#   octacrypt hybrid-encrypt <file> --pub key_public.pem [--out output]
#   octacrypt hybrid-decrypt <file> --priv key_private.pem [--out output] [--password ...]

from pathlib import Path

import click

from octacrypt.algorithms.hybrid_dispatch import (
    hybrid_decrypt as _hybrid_decrypt,
    hybrid_encrypt as _hybrid_encrypt,
    hybrid_scheme,
)
from octacrypt.algorithms.hybrid_x25519 import is_x25519_blob


@click.command("hybrid-encrypt")
@click.argument("input_file")
@click.option("--pub", "pub_key", required=True, help="Ruta a la clave pública X25519 o RSA (.pem)")
@click.option("--out", default=None, help="Archivo de salida (default: input.henc)")
def hybrid_encrypt(input_file, pub_key, out):
    """
    Cifra un archivo con cifrado híbrido.

    Detecta el esquema desde la clave pública: X25519 (recomendado, más
    rápido y con forward secrecy) o RSA-OAEP. Ambos usan AES-256-GCM.
    """
    input_path = Path(input_file)
    pub_path = Path(pub_key)

    if not input_path.exists():
        raise click.ClickException(f"Archivo no encontrado: {input_path}")

    if not pub_path.exists():
        raise click.ClickException(f"Clave pública no encontrada: {pub_path}")

    output_path = Path(out) if out else input_path.with_suffix(input_path.suffix + ".henc")

    # Leer clave pública y datos
    pub_pem = pub_path.read_bytes()
    data = input_path.read_bytes()

    # Cifrar
    try:
        scheme = hybrid_scheme(pub_pem)
        encrypted = _hybrid_encrypt(data, pub_pem)
    except Exception as e:
        raise click.ClickException(f"No se pudo cifrar: {e}")

    output_path.write_bytes(encrypted)

    click.echo(f"✅ Archivo cifrado con {scheme}")
    click.echo(f"   → Entrada : {input_path}")
    click.echo(f"   → Salida  : {output_path}")
    click.echo(f"   → Clave   : {pub_path}")


@click.command("hybrid-decrypt")
@click.argument("input_file")
@click.option("--priv", "priv_key", required=True, help="Ruta a la clave privada X25519 o RSA (.pem)")
@click.option("--out", default=None, help="Archivo de salida (default: sin extensión .henc)")
@click.option("--password", default=None, help="Contraseña de la clave privada (si aplica)")
def hybrid_decrypt(input_file, priv_key, out, password):
    """
    Descifra un archivo cifrado con hybrid-encrypt.

    Detecta automáticamente X25519 o RSA según la cabecera del archivo y usa
    la clave privada correspondiente.
    """
    input_path = Path(input_file)
    priv_path = Path(priv_key)

    if not input_path.exists():
        raise click.ClickException(f"Archivo no encontrado: {input_path}")

    if not priv_path.exists():
        raise click.ClickException(f"Clave privada no encontrada: {priv_path}")

    # Output: quitar .henc si existe
    if out:
        output_path = Path(out)
    elif input_path.suffix == ".henc":
        output_path = input_path.with_suffix("")
    else:
        output_path = input_path.with_suffix(".dec")

    # Leer clave privada y datos cifrados
    priv_pem = priv_path.read_bytes()
    password_bytes = password.encode() if password else None
    data = input_path.read_bytes()

    # Descifrar
    try:
        decrypted = _hybrid_decrypt(data, priv_pem, password_bytes)
    except Exception as e:
        raise click.ClickException(
            f"No se pudo descifrar. Verifica la clave y la contrasena. ({type(e).__name__})"
        )

    output_path.write_bytes(decrypted)

    scheme = "X25519 + AES-256-GCM" if is_x25519_blob(data) else "RSA-OAEP + AES-256-GCM"
    click.echo(f"✅ Archivo descifrado correctamente ({scheme})")
    click.echo(f"   → Entrada : {input_path}")
    click.echo(f"   → Salida  : {output_path}")
    click.echo(f"   → Clave   : {priv_path}")
