# Changelog

All notable changes to OctaCrypt are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - Current

### Security
- **Argon2id** (64 MiB, t=3, p=1; RFC 9106) is now the default KDF for new
  files and messages, replacing PBKDF2-HMAC-SHA256 for new data.
- New authenticated **v2 container format** (`OCF2`): the whole header
  (algorithm, KDF id, KDF parameters, salt and nonce) is authenticated as
  AEAD associated data, so any header tampering fails tag verification.
- Stored KDF parameters are range-validated before use (Argon2id memory
  8 KiB..256 MiB, t 1..10, p 1..16; PBKDF2 100k..5M), preventing resource
  exhaustion from malicious files.
- Best-effort zeroization of password material via `utils/memory.py`
  (mutable `bytearray` buffers).
- Native Rust core now uses the `zeroize` crate for in-place secret wiping:
  `secure_zeroize()` overwrites mutable Python buffers and native functions
  wipe their owned copies (`Zeroizing`) before returning. `utils/memory.py`
  uses the native path when `octacrypt_native` is importable and falls back to
  Python otherwise.
- New classic hybrid mode **X25519 + HKDF-SHA256 + AES-256-GCM**: ephemeral key
  per payload (forward secrecy), random HKDF salt, authenticated header as AAD,
  and rejection of invalid/low-order ephemeral public keys.
- `cryptography>=48` required (first wheels shipping ML-KEM/ML-DSA).

### Added
- `core/container.py`: v2 container encoder/decoder with authenticated
  header and versioned KDF parameters.
- `algorithms/hybrid_x25519.py`: X25519 + HKDF-SHA256 + AES-256-GCM cipher
  with `OCXH` blob format.
- `algorithms/hybrid_dispatch.py`: automatic X25519/RSA selection for the
  `hybrid-*`, `encrypt --alg hybrid` and message flows.
- `native.py`: optional bridge to the Rust `octacrypt_native` extension.
- `native/pyproject.toml`: maturin packaging for the Rust crate.
- `tests/test_hybrid_x25519.py` and `tests/test_native.py`: roundtrip,
  tampering, forward-secrecy, CLI, native interop and zeroization tests.
- `tests/test_container_v2.py`: roundtrip, header/ciphertext tampering,
  anti-DoS parameter validation and legacy v1 compatibility.
- `tests/test_security_audit.py`: nonce/salt uniqueness and PQC provenance
  regression tests.

### Changed
- `encrypt_file`, `MessageCipher.encrypt_symmetric` and directory encryption
  now write the v2 container by default.
- Classic hybrid encryption now accepts X25519 keys (recommended) and keeps
  RSA-OAEP support. Existing RSA blobs remain fully readable.
- `keygen` and the TUI gained `x25519` key generation.
- Legacy v1 files/messages remain readable (PBKDF2 path preserved).
- CLI/TUI labels updated from PBKDF2 to Argon2id.
- Version bumped to 0.5.0.

## [Unreleased]

### Fixed
- TUI: cifrado de mensajes simétricos fallaba con `TypeError` y la opción
  ChaCha20-Poly1305 no tenía efecto. `MessageCipher.encrypt_symmetric` ahora
  acepta `algorithm` y el mensaje guarda un prefijo de algoritmo para
  selección automática en el descifrado.
- TUI: `ask_password` con `"Enter si no tiene"` mostraba un error falso para
  claves privadas sin contraseña.
- `python -m octacrypt` y `python -m octacrypt.cli` ofrecían un parser
  obsoleto con `--alg xor` (algoritmo inexistente). Ahora delegan en la CLI real.
- `decrypt --alg hybrid` no aceptaba `--password`, imposibilitando descifrar
  claves privadas protegidas (flujo documentado en las guías).
- `decrypt` sobrescribía el archivo de entrada cuando el cifrado no tenía
  extensión `.enc`.
- Los comandos `hybrid-*`, `pq-*`, `sign`, `verify` y `msg-decrypt`
  mostraban trazas de Python ante errores de contraseña, clave o datos. Ahora
  emiten mensajes claros.
- `msg-encrypt`/`msg-decrypt`: el modo simétrico soporta `--alg aes|chacha20`.
- `hash --bcrypt/--scrypt` ahora hashea el contenido del archivo (coherente con
  SHA-256/SHA-512), no la ruta.
- `scrypt` usa un salt propio y comparación en tiempo constante; se mantiene
  compatibilidad con hashes del formato antiguo.
- `decrypt_directory`: se valida el manifiesto y se previene path traversal
  (rutas `..` o absolutas).
- Validación de longitud mínima en `AESAlgorithm.decrypt`, `HybridCipher.decrypt`
  y `MLKEMCipher.decrypt`.
- `MessageCipher`: un mensaje firmado descifrado sin clave de verificación ya
  no ignora la firma en silencio; lanza `ValueError`.
- Logger interno bajado de `DEBUG` a `INFO`.

### Changed
- `decrypt --alg` valida contra el algoritmo embebido en el archivo en lugar de
  ser ignorado.
- `pyproject.toml`: añadido extra `[dev]` (pytest, pytest-cov, ruff).
- `build.py`: `hiddenimports` completos para ML-KEM, ML-DSA y todos los comandos CLI.

### Documentation
- Añadido `CHANGELOG.md`.
- Corregido el formato de mensajes en `docs/ARCHITECTURE.md`.
- Corregidos ejemplos con `--password` en claves protegidas.
- Corregido `bcrypt` descrito erróneamente como "memory-hard".
- Corregidos comandos de desarrollo en `docs/CONTRIBUTING.md`.

## [0.4.0] - Current

### Added
- Post-quantum encryption: ML-KEM (FIPS 203), variants `mlkem768` and `mlkem1024`.
- Post-quantum signatures: ML-DSA (FIPS 204), variants `mldsa44`, `mldsa65`, `mldsa87`.
- `keygen` support for ML-KEM / ML-DSA keys.
- CLI + TUI support for post-quantum operations (`pq-encrypt`, `pq-decrypt`,
  `pq-sign`, `pq-verify`).

## [0.3.x]

### Added
- Directory encryption (`encrypt-dir`, `decrypt-dir`, `dir-info`).
- Portable executables (`.exe`) via PyInstaller.
- GitHub Actions CI/CD across Windows, Linux and macOS.
- Security policy (`SECURITY.md`).
- Internal code audit.
