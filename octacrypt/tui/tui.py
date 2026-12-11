# octacrypt/tui/tui.py

import sys
from pathlib import Path

import questionary
from questionary import Style
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()

STYLE = Style([
    ("qmark",        "fg:#00ff99 bold"),
    ("question",     "fg:#ffffff bold"),
    ("answer",       "fg:#00ff99 bold"),
    ("pointer",      "fg:#00ff99 bold"),
    ("highlighted",  "fg:#00ff99 bold"),
    ("selected",     "fg:#00ff99"),
    ("separator",    "fg:#444444"),
    ("instruction",  "fg:#888888"),
])

VERSION = "0.5.0"


# ─── Helpers ─────────────────────────────────────────────────────────────────

def show_banner():
    console.clear()
    banner = Text()
    banner.append("\n")
    banner.append("  ██████╗  ██████╗████████╗ █████╗  ██████╗██████╗██╗   ██╗██████╗ ████████╗\n", style="bold green")
    banner.append(" ██╔═══██╗██╔════╝╚══██╔══╝██╔══██╗██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝\n", style="bold green")
    banner.append(" ██║   ██║██║        ██║   ███████║██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   \n", style="bold green")
    banner.append(" ██║   ██║██║        ██║   ██╔══██║██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   \n", style="bold green")
    banner.append(" ╚██████╔╝╚██████╗   ██║   ██║  ██║╚██████╗██║  ██║   ██║   ██║        ██║   \n", style="bold green")
    banner.append("  ╚═════╝  ╚═════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝\n", style="bold green")
    banner.append("\n")
    banner.append("         Maximum-grade encryption by Octagram\n", style="dim green")
    banner.append("         security through transparency\n\n", style="dim green")
    console.print(banner)


def success(msg: str):
    console.print(f"\n[bold green]OK[/bold green] {msg}")


def error(msg: str):
    console.print(f"\n[bold red]ERROR[/bold red] {msg}")


def info(msg: str):
    console.print(f"\n[bold cyan]->[/bold cyan] {msg}")


def warning(msg: str):
    console.print(f"\n[bold yellow]AVISO[/bold yellow] {msg}")


def pause():
    console.print()
    questionary.press_any_key_to_continue("  Presiona cualquier tecla para continuar...").ask()


def ask_file(prompt: str) -> Path | None:
    path_str = questionary.path(prompt, style=STYLE).ask()
    if not path_str:
        return None
    path = Path(path_str.strip())
    if not path.exists():
        error(f"Archivo no encontrado: {path}")
        return None
    return path


def ask_directory(prompt: str) -> Path | None:
    path_str = questionary.path(prompt, style=STYLE).ask()
    if not path_str:
        return None
    path = Path(path_str.strip())
    if not path.exists():
        error(f"Directorio no encontrado: {path}")
        return None
    if not path.is_dir():
        error(f"No es un directorio: {path}")
        return None
    return path


def ask_password(prompt: str = "Contrasena", required: bool = True) -> str | None:
    pw = questionary.password(prompt, style=STYLE).ask()
    if not pw:
        if required:
            error("La contrasena no puede estar vacia.")
        return None
    return pw


def fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    elif n < 1024 ** 2:
        return f"{n / 1024:.1f} KB"
    elif n < 1024 ** 3:
        return f"{n / 1024 ** 2:.1f} MB"
    else:
        return f"{n / 1024 ** 3:.2f} GB"


# ─── Menús ───────────────────────────────────────────────────────────────────

def menu_file_encrypt():
    console.print(Panel("[bold green]Cifrar Archivo[/bold green]", box=box.ROUNDED))
    input_file = ask_file("Archivo a cifrar:")
    if not input_file:
        return

    alg = questionary.select("Algoritmo:", choices=[
        "AES-256-GCM (recomendado)",
        "ChaCha20-Poly1305 (mas rapido en moviles)",
        "Hibrido X25519/RSA + AES (para un destinatario)",
        "Post-cuantico ML-KEM + AES (resiste computadoras cuanticas)",
    ], style=STYLE).ask()
    if alg is None:
        return

    if "Post-cuantico" in alg:
        pub_key = ask_file("Clave publica ML-KEM (.pem):")
        if not pub_key:
            return
        from octacrypt.algorithms.mlkem import MLKEMCipher
        output_path = input_file.with_suffix(input_file.suffix + ".pqenc")
        try:
            cipher = MLKEMCipher(public_key_pem=pub_key.read_bytes())
            output_path.write_bytes(cipher.encrypt(input_file.read_bytes()))
            success("Archivo cifrado con ML-KEM + AES-256-GCM (post-cuantico)")
            info(f"Salida: {output_path}")
            info(f"Tamano: {fmt_bytes(output_path.stat().st_size)}")
        except Exception as e:
            error(f"No se pudo cifrar: {e}")
    elif "Hibrido" in alg:
        pub_key = ask_file("Clave publica X25519 o RSA (.pem):")
        if not pub_key:
            return
        from octacrypt.algorithms.hybrid_dispatch import hybrid_encrypt, hybrid_scheme
        output_path = input_file.with_suffix(input_file.suffix + ".enc")
        try:
            pub_pem = pub_key.read_bytes()
            scheme = hybrid_scheme(pub_pem)
            output_path.write_bytes(hybrid_encrypt(input_file.read_bytes(), pub_pem))
            success(f"Archivo cifrado con {scheme}")
            info(f"Salida: {output_path}")
            info(f"Tamano: {fmt_bytes(output_path.stat().st_size)}")
        except Exception as e:
            error(f"No se pudo cifrar: {e}")
    else:
        algorithm = "aes" if "AES" in alg else "chacha20"
        password = ask_password()
        if not password:
            return
        from octacrypt.core.crypto import encrypt_file
        try:
            result = encrypt_file(input_file, None, key=password, algorithm=algorithm)
            label = "AES-256-GCM" if algorithm == "aes" else "ChaCha20-Poly1305"
            success(f"Archivo cifrado con {label} + Argon2id")
            info(f"Salida: {result}")
            info(f"Tamano: {fmt_bytes(result.stat().st_size)}")
        except Exception as e:
            error(f"No se pudo cifrar: {e}")
    pause()


def menu_file_decrypt():
    console.print(Panel("[bold green]Descifrar Archivo[/bold green]", box=box.ROUNDED))
    input_file = ask_file("Archivo cifrado (.enc):")
    if not input_file:
        return

    mode = questionary.select("Modo:", choices=[
        "Simetrico (password)",
        "Hibrido RSA (clave privada)",
        "Post-cuantico ML-KEM (clave privada)",
    ], style=STYLE).ask()
    if mode is None:
        return

    if "Post-cuantico" in mode:
        priv_key = ask_file("Clave privada ML-KEM (.pem):")
        if not priv_key:
            return
        pw = ask_password("Contrasena de la clave privada (Enter si no tiene):", required=False)
        output_path = (
            input_file.with_suffix("") if input_file.suffix == ".pqenc"
            else input_file.with_suffix(".dec")
        )
        from octacrypt.algorithms.mlkem import MLKEMCipher
        try:
            pw_bytes = pw.encode() if pw else None
            cipher = MLKEMCipher(
                private_key_pem=priv_key.read_bytes(),
                private_key_password=pw_bytes,
            )
            output_path.write_bytes(cipher.decrypt(input_file.read_bytes()))
            success("Archivo descifrado correctamente (ML-KEM post-cuantico)")
            info(f"Salida: {output_path}")
        except Exception as e:
            error(f"No se pudo descifrar: {e}")
    elif "Hibrido" in mode:
        priv_key = ask_file("Clave privada X25519 o RSA (.pem):")
        if not priv_key:
            return
        pw = ask_password("Contrasena de la clave privada (Enter si no tiene):", required=False)
        output_path = (
            input_file.with_suffix("") if input_file.suffix == ".enc"
            else input_file.with_suffix(".dec")
        )
        from octacrypt.algorithms.hybrid_dispatch import hybrid_decrypt
        from octacrypt.algorithms.hybrid_x25519 import is_x25519_blob
        try:
            pw_bytes = pw.encode() if pw else None
            raw = input_file.read_bytes()
            output_path.write_bytes(hybrid_decrypt(raw, priv_key.read_bytes(), pw_bytes))
            scheme = "X25519 + AES-256-GCM" if is_x25519_blob(raw) else "RSA-OAEP + AES-256-GCM"
            success(f"Archivo descifrado correctamente ({scheme})")
            info(f"Salida: {output_path}")
        except Exception as e:
            error(f"No se pudo descifrar: {e}")
    else:
        password = ask_password()
        if not password:
            return
        from octacrypt.core.crypto import decrypt_file
        try:
            result = decrypt_file(input_file, None, key=password)
            success("Archivo descifrado correctamente")
            info(f"Salida: {result}")
        except Exception as e:
            error(f"No se pudo descifrar. Verifica la contrasena. ({type(e).__name__})")
    pause()


def menu_dir_encrypt():
    console.print(Panel("[bold green]Cifrar Directorio[/bold green]", box=box.ROUNDED))
    input_dir = ask_directory("Directorio a cifrar:")
    if not input_dir:
        return

    alg = questionary.select("Algoritmo:", choices=[
        "AES-256-GCM (recomendado)",
        "ChaCha20-Poly1305 (mas rapido en moviles)",
    ], style=STYLE).ask()
    if alg is None:
        return

    algorithm = "aes" if "AES" in alg else "chacha20"
    password = ask_password()
    if not password:
        return

    from octacrypt.core.dir_crypto import encrypt_directory
    try:
        info("Cifrando directorio...")
        result, files, total = encrypt_directory(
            input_dir=input_dir,
            output_dir=None,
            key=password,
            algorithm=algorithm,
        )
        label = "AES-256-GCM" if algorithm == "aes" else "ChaCha20-Poly1305"
        success(f"Directorio cifrado con {label} + Argon2id")
        info(f"Salida   : {result}")
        info(f"Archivos : {files}")
        info(f"Tamano   : {fmt_bytes(total)}")
    except Exception as e:
        error(f"No se pudo cifrar el directorio: {e}")
    pause()


def menu_dir_decrypt():
    console.print(Panel("[bold green]Descifrar Directorio[/bold green]", box=box.ROUNDED))
    input_dir = ask_directory("Directorio cifrado (.enc):")
    if not input_dir:
        return

    password = ask_password()
    if not password:
        return

    from octacrypt.core.dir_crypto import decrypt_directory
    try:
        info("Descifrando directorio...")
        result, files, total = decrypt_directory(
            input_dir=input_dir,
            output_dir=None,
            key=password,
        )
        success("Directorio descifrado correctamente")
        info(f"Salida   : {result}")
        info(f"Archivos : {files}")
        info(f"Tamano   : {fmt_bytes(total)}")
    except FileNotFoundError as e:
        error(f"Manifiesto o archivo cifrado no encontrado: {e}")
    except ValueError as e:
        if "legacy" in str(e).lower() or "v1" in str(e).lower():
            error(
                "Manifiesto antiguo v1 rechazado por seguridad. "
                "Utiliza la CLI con --allow-legacy solo si "
                "confias en el origen del archivo."
            )
        else:
            error(
                "No se pudo descifrar. Comprueba la contrasena "
                "y la integridad de los archivos."
            )
    except Exception as e:
        error(f"No se pudo completar el descifrado ({type(e).__name__}).")
    pause()

def menu_message():
    console.print(Panel("[bold green]Cifrar / Descifrar Mensaje[/bold green]", box=box.ROUNDED))
    action = questionary.select(
        "Accion:", choices=["Cifrar mensaje", "Descifrar mensaje"], style=STYLE
    ).ask()
    if action is None:
        return

    from octacrypt.core.messenger import MessageCipher

    if "Cifrar" in action:
        message = questionary.text("Mensaje a cifrar:", style=STYLE).ask()
        if not message:
            error("El mensaje no puede estar vacio.")
            pause()
            return

        mode = questionary.select(
            "Modo:", choices=[
                "Simetrico (password)",
                "Hibrido X25519/RSA (clave publica)",
                "Post-cuantico ML-KEM (clave publica)",
            ], style=STYLE
        ).ask()
        if mode is None:
            return

        try:
            if "Post-cuantico" in mode:
                pub_key = ask_file("Clave publica ML-KEM (.pem):")
                if not pub_key:
                    return
                encrypted = MessageCipher.encrypt_pq(message, pub_key.read_bytes())
            elif "Hibrido" in mode:
                pub_key = ask_file("Clave publica RSA (.pem):")
                if not pub_key:
                    return
                encrypted = MessageCipher.encrypt_hybrid(message, pub_key.read_bytes())
            else:
                alg_choice = questionary.select(
                    "Algoritmo:", choices=["AES-256-GCM", "ChaCha20-Poly1305"], style=STYLE
                ).ask()
                if alg_choice is None:
                    return
                algorithm = "aes" if "AES" in alg_choice else "chacha20"
                password = ask_password()
                if not password:
                    return
                encrypted = MessageCipher.encrypt_symmetric(message, password, algorithm=algorithm)

            b64 = MessageCipher.to_base64(encrypted)
            success("Mensaje cifrado:")
            console.print(Panel(b64, title="[green]Ciphertext (base64)[/green]", box=box.ROUNDED))
        except Exception as e:
            error(f"No se pudo cifrar: {e}")

    else:
        ciphertext = questionary.text("Pega el ciphertext (base64):", style=STYLE).ask()
        if not ciphertext:
            error("El ciphertext no puede estar vacio.")
            pause()
            return

        mode = questionary.select(
            "Modo:", choices=[
                "Simetrico (password)",
                "Hibrido X25519/RSA (clave privada)",
                "Post-cuantico ML-KEM (clave privada)",
            ], style=STYLE
        ).ask()
        if mode is None:
            return

        try:
            data = MessageCipher.from_base64(ciphertext.strip())
        except Exception:
            error("El ciphertext no es base64 valido.")
            pause()
            return

        try:
            if "Post-cuantico" in mode:
                priv_key = ask_file("Clave privada ML-KEM (.pem):")
                if not priv_key:
                    return
                pw = ask_password("Contrasena de la clave privada (Enter si no tiene):", required=False)
                pw_bytes = pw.encode() if pw else None
                plaintext = MessageCipher.decrypt_pq(
                    data, priv_key.read_bytes(), private_key_password=pw_bytes
                )
            elif "Hibrido" in mode:
                priv_key = ask_file("Clave privada RSA (.pem):")
                if not priv_key:
                    return
                pw = ask_password("Contrasena de la clave privada (Enter si no tiene):", required=False)
                pw_bytes = pw.encode() if pw else None
                plaintext = MessageCipher.decrypt_hybrid(
                    data, priv_key.read_bytes(), private_key_password=pw_bytes
                )
            else:
                password = ask_password()
                if not password:
                    return
                plaintext = MessageCipher.decrypt_symmetric(data, password)

            success("Mensaje descifrado:")
            console.print(Panel(plaintext.decode(), title="[green]Plaintext[/green]", box=box.ROUNDED))
        except ValueError as e:
            error(f"Error de integridad: {e}")
        except Exception as e:
            error(f"No se pudo descifrar. Verifica la clave. ({type(e).__name__})")
    pause()


def menu_sign():
    console.print(Panel("[bold green]Firmas Digitales[/bold green]", box=box.ROUNDED))
    action = questionary.select(
        "Accion:", choices=[
            "Firmar archivo",
            "Verificar firma",
            "Firmar archivo (ML-DSA post-cuantico)",
            "Verificar firma (ML-DSA post-cuantico)",
        ], style=STYLE
    ).ask()
    if action is None:
        return

    post_quantum = "ML-DSA" in action
    label = "ML-DSA" if post_quantum else "Ed25519"

    if post_quantum:
        from octacrypt.algorithms.mldsa import MLDSASigner as SignerClass
        sig_ext = ".pqsig"
    else:
        from octacrypt.algorithms.signer import Ed25519Signer as SignerClass
        sig_ext = ".sig"

    if "Firmar" in action:
        target = ask_file("Archivo a firmar:")
        if not target:
            return
        priv_key = ask_file(f"Clave privada {label} (.pem):")
        if not priv_key:
            return
        pw = ask_password("Contrasena de la clave privada (Enter si no tiene):", required=False)
        try:
            pw_bytes = pw.encode() if pw else None
            signer = SignerClass(
                private_key_pem=priv_key.read_bytes(),
                private_key_password=pw_bytes,
            )
            sig_path = target.with_suffix(target.suffix + sig_ext)
            sig_path.write_bytes(signer.sign(target.read_bytes()))
            success(f"Archivo firmado con {label}")
            info(f"Firma guardada en: {sig_path}")
        except Exception as e:
            error(f"No se pudo firmar: {e}")
    else:
        target = ask_file("Archivo a verificar:")
        if not target:
            return
        sig_file = ask_file(f"Archivo de firma ({sig_ext}):")
        if not sig_file:
            return
        pub_key = ask_file(f"Clave publica {label} (.pem):")
        if not pub_key:
            return
        try:
            verifier = SignerClass(public_key_pem=pub_key.read_bytes())
            valid = verifier.verify(target.read_bytes(), sig_file.read_bytes())
            if valid:
                success(f"Firma {label} VALIDA — contenido integro.")
            else:
                error(f"Firma {label} INVALIDA — contenido puede haber sido manipulado.")
        except Exception as e:
            error(f"Error al verificar: {e}")
    pause()


def menu_keygen():
    console.print(Panel("[bold green]Generar Claves[/bold green]", box=box.ROUNDED))
    key_type = questionary.select("Tipo de clave:", choices=[
        "RSA-4096 (para cifrado hibrido clasico)",
        "X25519 (cifrado hibrido moderno)",
        "Ed25519 (para firmas digitales)",
        "ML-KEM-768 (post-cuantico, para cifrado)",
        "ML-KEM-1024 (post-cuantico, maximo nivel)",
        "ML-DSA-65 (post-cuantico, para firmas)",
    ], style=STYLE).ask()
    if key_type is None:
        return

    name = questionary.text("Nombre base del archivo:", default="key", style=STYLE).ask()
    if not name or not name.strip():
        error("El nombre no puede estar vacio.")
        pause()
        return

    name = name.strip()
    protect = questionary.confirm(
        "Proteger la clave privada con password?", default=True, style=STYLE
    ).ask()

    password = None
    if protect:
        password = questionary.password("Contrasena:", style=STYLE).ask()
        if not password:
            error("La contrasena no puede estar vacia.")
            pause()
            return
        confirm = questionary.password("Confirmar contrasena:", style=STYLE).ask()
        if password != confirm:
            error("Las contrasenas no coinciden.")
            pause()
            return

    from octacrypt.utils.keygen import (
        generate_ed25519,
        generate_mldsa,
        generate_mlkem,
        generate_rsa,
        generate_x25519,
        save_keys,
    )
    try:
        if "RSA" in key_type:
            info("Generando RSA-4096... (puede tomar unos segundos)")
            private_key = generate_rsa(4096)
        elif "X25519" in key_type:
            info("Generando X25519...")
            private_key = generate_x25519()
        elif "ML-KEM-768" in key_type:
            info("Generando ML-KEM-768... (post-cuantico)")
            private_key = generate_mlkem("mlkem768")
        elif "ML-KEM-1024" in key_type:
            info("Generando ML-KEM-1024... (post-cuantico)")
            private_key = generate_mlkem("mlkem1024")
        elif "ML-DSA" in key_type:
            info("Generando ML-DSA-65... (post-cuantico)")
            private_key = generate_mldsa("mldsa65")
        else:
            private_key = generate_ed25519()

        priv_path, pub_path = save_keys(private_key, name, password=password)
        success("Par de claves generado")
        info(f"Privada: {priv_path}" + (" [CIFRADA]" if password else " [SIN proteccion]"))
        info(f"Publica: {pub_path}")

        if not password:
            warning("Se recomienda proteger la clave privada con password.")
    except Exception as e:
        error(f"No se pudo generar la clave: {e}")
    pause()


def menu_hash():
    console.print(Panel("[bold green]Hashing[/bold green]", box=box.ROUNDED))
    target = questionary.text("Texto o ruta de archivo:", style=STYLE).ask()
    if not target or not target.strip():
        error("El campo no puede estar vacio.")
        pause()
        return

    target = target.strip()
    alg = questionary.select(
        "Algoritmo:", choices=["SHA-256", "SHA-512", "bcrypt", "scrypt"], style=STYLE
    ).ask()
    if alg is None:
        return

    from octacrypt.utils.hash import bcrypt_hash, scrypt_hash, sha256, sha512
    path = Path(target)

    try:
        data = path.read_bytes() if path.exists() else target.encode()
        if alg == "SHA-256":
            result = sha256(data)
        elif alg == "SHA-512":
            result = sha512(data)
        elif alg == "bcrypt":
            result = bcrypt_hash(data)
        else:
            result = scrypt_hash(data)
        success(f"Hash [{alg}]:")
        console.print(Panel(result, box=box.ROUNDED))
    except Exception as e:
        error(f"No se pudo hashear: {e}")
    pause()


def show_about():
    table = Table(box=box.ROUNDED, show_header=False, padding=(0, 2))
    table.add_column("Campo", style="bold green")
    table.add_column("Valor", style="white")
    table.add_row("Version",           VERSION)
    table.add_row("Proyecto",          "OctaCrypt")
    table.add_row("Autor",             "Octagram")
    table.add_row("Licencia",          "MIT")
    table.add_row("Repo",              "github.com/OctagramCIO/OctaCrypt")
    table.add_row("", "")
    table.add_row("AES-256-GCM",           "[green]activo[/green]")
    table.add_row("ChaCha20-Poly1305",     "[green]activo[/green]")
    table.add_row("RSA-OAEP + AES",        "[green]activo[/green]")
    table.add_row("X25519 + AES",          "[green]activo[/green]")
    table.add_row("Ed25519",               "[green]activo[/green]")
    table.add_row("ML-KEM + AES (cuantico)",   "[green]activo[/green]")
    table.add_row("ML-DSA (cuantico)",         "[green]activo[/green]")
    table.add_row("Argon2id (64 MiB)",     "[green]activo[/green]")
    table.add_row("PBKDF2 (legado)",       "[green]lectura[/green]")
    table.add_row("bcrypt / scrypt",       "[green]activo[/green]")
    table.add_row("Cifrado directorios",   "[green]activo[/green]")
    console.print(Panel(table, title="[bold green]Acerca de OctaCrypt[/bold green]", box=box.ROUNDED))
    pause()


# ─── Menú principal ──────────────────────────────────────────────────────────

def main():
    while True:
        show_banner()
        choice = questionary.select(
            "Selecciona una opcion:",
            choices=[
                "Cifrar archivo",
                "Descifrar archivo",
                "Cifrar directorio",
                "Descifrar directorio",
                "Cifrar / Descifrar mensaje",
                "Firmar / Verificar archivo",
                "Generar claves",
                "Hash",
                "Acerca de OctaCrypt",
                "Salir",
            ],
            style=STYLE,
        ).ask()

        if choice is None or choice == "Salir":
            console.print("\n[bold green]Hasta luego. Stay encrypted.[/bold green]\n")
            sys.exit(0)
        elif choice == "Cifrar archivo":
            menu_file_encrypt()
        elif choice == "Descifrar archivo":
            menu_file_decrypt()
        elif choice == "Cifrar directorio":
            menu_dir_encrypt()
        elif choice == "Descifrar directorio":
            menu_dir_decrypt()
        elif choice == "Cifrar / Descifrar mensaje":
            menu_message()
        elif choice == "Firmar / Verificar archivo":
            menu_sign()
        elif choice == "Generar claves":
            menu_keygen()
        elif choice == "Hash":
            menu_hash()
        elif choice == "Acerca de OctaCrypt":
            show_about()


if __name__ == "__main__":
    main()
