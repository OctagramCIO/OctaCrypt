# 🔐 OctaCrypt — Cryptography Reference

Quick reference for every cryptographic primitive used in OctaCrypt, with parameters, standards, and security notes.

---

## Post-Quantum Cryptography

### ML-KEM (FIPS 203) — Key Encapsulation Mechanism

| Parameter | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|
| Security level | ~192-bit | ~256-bit |
| Public key (raw) | 1,184 bytes | 1,568 bytes |
| Private key (raw) | 2,400 bytes | 3,168 bytes |
| Ciphertext per encapsulation | 1,088 bytes | 1,568 bytes |
| Shared secret | 32 bytes (AES-256 key) | 32 bytes |
| Standard | NIST FIPS 203 | NIST FIPS 203 |

**Key properties:**
- Post-quantum secure — based on the Module-Lattice Learning With Errors (MLWE) problem
- Used only to *encapsulate* the AES session key (hybrid mode with AES-256-GCM)
- ML-KEM-768 is **NIST's recommended** general-purpose parameter set
- Decapsulation with the wrong key always succeeds but produces a *different* shared secret — integrity is enforced by the AES-GCM authentication tag

**Hybrid usage (`pq-encrypt` / `MLKEMCipher.encrypt`):**
```
[2B KEM ciphertext length][KEM ciphertext][12B nonce][AES-256-GCM ciphertext + tag]
```

---

### ML-DSA (FIPS 204) — Digital Signatures

| Parameter | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Security level | ~128-bit | ~192-bit | ~256-bit |
| Public key (raw) | 1,312 bytes | 1,952 bytes | 2,592 bytes |
| Signature size (approx) | 2,420 bytes | 3,309 bytes | 4,627 bytes |
| Standard | NIST FIPS 204 | NIST FIPS 204 | NIST FIPS 204 |

**Key properties:**
- Post-quantum secure — based on the Module-Lattice Discrete Logarithm problem
- **Probabilistic** — the same message produces a *different* signature each time (unlike Ed25519)
- ML-DSA-65 is **NIST's recommended** general-purpose parameter set
- Supports optional context separation in some implementations

**Verification:** a valid ML-DSA signature proves that the signer holds the private key and that the message has not been modified since signing, with resistance to quantum adversaries.

---

## Symmetric Encryption

### AES-256-GCM

| Parameter | Value |
|---|---|
| Key size | 256 bits (32 bytes) |
| Nonce size | 96 bits (12 bytes) |
| Tag size | 128 bits (16 bytes) |
| Mode | Galois/Counter Mode (GCM) |
| Standard | NIST FIPS 197, SP 800-38D |
| Security level | 128-bit equivalent |

**Key properties:**
- Authenticated encryption — detects tampering automatically
- Nonce must be unique per (key, message) pair — OctaCrypt uses `os.urandom(12)`
- Tag is appended to ciphertext and verified on decryption

**Output:** `nonce (12B) || ciphertext || tag (16B)`

---

### ChaCha20-Poly1305

| Parameter | Value |
|---|---|
| Key size | 256 bits (32 bytes) — only valid size |
| Nonce size | 96 bits (12 bytes) |
| Tag size | 128 bits (16 bytes) |
| Standard | RFC 8439 |
| Security level | 128-bit equivalent |

**Key properties:**
- Equivalent security to AES-256-GCM
- Faster on devices without AES hardware acceleration (ARM, mobile)
- Constant-time implementation — resistant to timing attacks
- Used by: TLS 1.3, Signal Protocol, WireGuard, SSH

**Output:** `nonce (12B) || ciphertext || tag (16B)`

---

## Asymmetric Encryption

### X25519 (ECDH) + HKDF-SHA256

| Parameter | Value |
|---|---|
| Curve | Curve25519 (Montgomery form) |
| Key size | 32 bytes private, 32 bytes public |
| Shared secret | 32 bytes |
| KDF | HKDF-SHA256, random 16-byte salt, domain-separated `info` |
| AEAD | AES-256-GCM, random 12-byte nonce |
| Standard | RFC 7748 (X25519), RFC 5869 (HKDF) |
| Security level | ~128-bit |

**Key properties:**
- Each message generates a **fresh ephemeral key pair** → forward secrecy for
  the encrypted data.
- The raw ECDH output is never used as an AES key; HKDF-SHA256 with a fresh salt
  and a domain-separation label derives the 32-byte key.
- The header (`OCXH`, version, ephemeral public key, salt) is authenticated as
  AES-GCM associated data.
- Blob layout: `"OCXH" || version || eph_pub(32) || salt(16) || nonce(12) || ciphertext+tag`.
- Decryption rejects low-order / invalid ephemeral public keys.

**Why X25519 over RSA-OAEP for new deployments?** It is faster, constant-time,
uses much smaller keys and ciphertexts, and provides forward secrecy. RSA-OAEP
remains supported for compatibility with existing keys and blobs.

---

### RSA-OAEP

| Parameter | Value |
|---|---|
| Key sizes | 2048 bits (minimum), 4096 bits (recommended) |
| Padding | OAEP (Optimal Asymmetric Encryption Padding) |
| Hash function | SHA-256 |
| MGF | MGF1 with SHA-256 |
| Standard | PKCS#1 v2.2 (RFC 8017) |

**Key properties:**
- Only used to encrypt the AES session key (hybrid mode)
- Maximum plaintext size: `(key_size / 8) - 2 * hash_size - 2` bytes
  - RSA-2048 → max 190 bytes
  - RSA-4096 → max 446 bytes
- OAEP is probabilistic — same plaintext encrypts differently each time

**Why 4096 bits recommended?**
RSA-2048 provides ~112-bit security. RSA-4096 provides ~140-bit security. Given that private keys may be stored for years, 4096 bits provides a larger safety margin against future advances in factoring algorithms.

---

## Digital Signatures

### Ed25519

| Parameter | Value |
|---|---|
| Curve | Edwards25519 |
| Key size | 32 bytes private, 32 bytes public |
| Signature size | 64 bytes |
| Standard | RFC 8032 |
| Security level | 128-bit equivalent |

**Key properties:**
- Deterministic — same message + key always produces same signature
- No random number generator needed during signing (unlike ECDSA)
- Constant-time implementation — immune to timing attacks
- Fast: ~70,000 signatures/second on modern hardware

**Verification:**
A valid signature proves that:
1. The signer had access to the private key
2. The signed data has not been modified since signing

---

## Key Derivation

### Argon2id (default, v2 container)

| Parameter | Value |
|---|---|
| Memory cost | 65,536 KiB (64 MiB) |
| Time cost | 3 passes |
| Parallelism | 1 lane |
| Salt size | 128 bits (16 bytes) |
| Output key size | 256 bits (32 bytes) |
| Standard | RFC 9106 |

**Why Argon2id?**

Argon2id is memory-hard: every password guess requires a large, configurable amount of RAM in addition to CPU time. This removes the massive parallelism advantage that GPUs and dedicated ASICs have against PBKDF2. The `id` variant combines data-independent and data-dependent memory access, giving resistance to both side-channel and time-memory trade-off attacks. It is the OWASP-recommended password-based KDF.

**Stored and validated parameters:**

The Argon2id parameters are written into the authenticated container header, so a file always declares how it was derived. This allows stronger defaults in the future without breaking old files. On decryption the values are range-checked before use:

| Parameter | Accepted range |
|---|---|
| Memory cost | 8 KiB .. 256 MiB |
| Time cost | 1 .. 10 |
| Parallelism | 1 .. 16 |

A malicious file advertising e.g. a 1 TiB memory cost is rejected with `KdfError` **before** any allocation happens, preventing a denial-of-service.

**The salt:**
- 16 random bytes generated per encryption operation
- Stored in the container header alongside the KDF parameters
- Prevents precomputed rainbow table attacks
- Even the same password produces different keys for different files

### PBKDF2-HMAC-SHA256 (legacy read)

| Parameter | Value |
|---|---|
| Hash function | SHA-256 |
| Iterations | 200,000 |
| Salt size | 128 bits (16 bytes) |
| Output key size | 256 bits (32 bytes) |
| Standard | NIST SP 800-132, RFC 8018 |

PBKDF2 is used only to read files/messages created before v0.5 and by explicit `kdf="pbkdf2"` requests. New data always defaults to Argon2id.

---

## Password Hashing

### bcrypt

| Parameter | Value |
|---|---|
| Cost factor | Default (bcrypt.gensalt()) |
| Output | 60-character hash string |
| Standard | Niels Provos and David Mazières (1999) |

Used for: password storage verification (`octacrypt hash --bcrypt`)

**Key properties:**
- Adaptive — cost factor can be increased as hardware gets faster
- Computationally expensive — more resistant to GPU attacks than PBKDF2
- Built-in salt (embedded in the output string)

---

### scrypt

| Parameter | Value |
|---|---|
| N (CPU/memory cost) | 2^14 (16,384) |
| r (block size) | 8 |
| p (parallelization) | 1 |
| Output | `scrypt$N$r$p$salt$key` string |
| Standard | RFC 7914 |

Used for: password hashing (`octacrypt hash --scrypt`)

**Key properties:**
- Memory-hard — requires significant RAM, making ASIC attacks expensive
- More resistant to hardware acceleration than bcrypt
- Slower than bcrypt on the same hardware (by design)

---

## Private Key Storage

| Parameter | Value |
|---|---|
| Format | PKCS#8 PEM |
| Encryption | AES-256-CBC (when password set) |
| Key derivation | PBKDF2 (via BestAvailableEncryption) |
| Standard | RFC 5958 |

**BestAvailableEncryption** from the `cryptography` library selects the strongest available encryption scheme for the platform. Currently this is AES-256-CBC with PBKDF2.

Private keys without a password are stored as `BEGIN PRIVATE KEY`. With a password: `BEGIN ENCRYPTED PRIVATE KEY`.

---

## File Integrity

### SHA-256 / SHA-512

| Algorithm | Output size | Standard |
|---|---|---|
| SHA-256 | 256 bits (32 bytes) | NIST FIPS 180-4 |
| SHA-512 | 512 bits (64 bytes) | NIST FIPS 180-4 |

Used for: file integrity verification (`octacrypt hash --sha256`)

**Note:** SHA hashes verify integrity but not authenticity. Anyone can compute a SHA hash. For authenticated integrity, use AES-GCM or ChaCha20-Poly1305 (which include authentication tags) or Ed25519 signatures.

---

## Random Number Generation

All random values in OctaCrypt (nonces, salts, session keys) are generated using `os.urandom()`, which uses the operating system's cryptographically secure random number generator:

- Linux/macOS: `/dev/urandom` (seeded from kernel entropy pool)
- Windows: `CryptGenRandom` / `BCryptGenRandom`

**Never use `random` module for cryptographic purposes.** OctaCrypt does not.

---

## Security Levels Summary

| Operation | Security Level | Quantum Resistance |
|---|---|---|
| AES-256-GCM | 128-bit | ~128-bit (Grover's algorithm halves it) |
| ChaCha20-Poly1305 | 128-bit | ~128-bit |
| X25519 + HKDF-SHA256 | 128-bit | ❌ Broken by Shor's algorithm |
| RSA-4096 | ~140-bit | ❌ Broken by Shor's algorithm |
| Ed25519 | 128-bit | ❌ Broken by Shor's algorithm |
| ML-KEM-768 | 192-bit | ✅ Strong (FFLWE/MLWE, quantum-resistant) |
| ML-KEM-1024 | 256-bit | ✅ Strong (quantum-resistant) |
| ML-DSA-44 | 128-bit | ✅ Strong (quantum-resistant) |
| ML-DSA-65 | 192-bit | ✅ Strong (quantum-resistant) |
| ML-DSA-87 | 256-bit | ✅ Strong (quantum-resistant) |
| Argon2id (64 MiB, t=3) | Password-dependent | ✅ Memory-hard, resistant to GPU/ASIC |
| PBKDF2-HMAC-SHA256 (legacy read) | Password-dependent | Partially resistant |

**Post-quantum note:** RSA, X25519 and Ed25519 are vulnerable to quantum computers running Shor's algorithm. OctaCrypt ships ML-KEM (FIPS 203) for encryption and ML-DSA (FIPS 204) for signatures as quantum-resistant alternatives: use `keygen --type mlkem`/`--type mldsa`, `pq-encrypt`/`pq-decrypt`, and `pq-sign`/`pq-verify` for future-proof operations. X25519 is the modern *classical* hybrid option; it does not replace PQC.

---

## Auditoría de seguridad (v0.5.x)

Resumen de los puntos auditados y las garantías implementadas, con los tests que las fijan (`tests/test_security_audit.py`, `tests/test_container_v2.py`).

### 1. Nonces / IVs (AES-256-GCM y ChaCha20-Poly1305)

- Nonce de **96 bits (12 bytes)** generado con `os.urandom()` en **cada** operación de cifrado (`algorithms/aes.py`, `algorithms/chacha.py`, `algorithms/hybrid.py`, `algorithms/hybrid_x25519.py`, `algorithms/mlkem.py`).
- En el contenedor v2 (`core/container.py`) se genera un salt y un nonce nuevos por operación, y ambos se autentican en la cabecera.
- En el núcleo nativo Rust se usa `getrandom::fill()` (CSPRNG del sistema).
- La reutilización de nonce queda descartada en el uso normal porque **cada archivo/mensaje deriva una clave distinta** a partir de un salt aleatorio nuevo: clave única por operación ⇒ nonce único irrelevante para colisiones entre operaciones.
- Salida estándar: `nonce (12B) || ciphertext || tag (16B)`.

### 2. Derivación de claves (Argon2id)

- Salt de **128 bits (16 bytes)** aleatorio (`os.urandom`) **por cada** archivo/mensaje; se almacena junto al ciphertext.
- **No existe salt fijo/hardcodeado** en el código.
- **Argon2id** con 64 MiB, t=3, p=1 (memory-hard, RFC 9106) en el contenedor v2. PBKDF2-SHA256 200k se mantiene solo para leer datos legacy.
- Los parámetros de KDF viajan en la cabecera autenticada y se validan contra rangos seguros antes de derivar, evitando DoS por parámetros maliciosos.
- El material de contraseña se manipula en un `bytearray` y se sobrescribe best-effort tras derivar (`utils/kdf.py`, `utils/memory.py`).

### 3. Criptografía post-cuántica

- ML-KEM y ML-DSA se delegan **íntegramente a PyCA `cryptography`** (OpenSSL 3.5+, AWS-LC o BoringSSL), nunca a una implementación en Python puro. Las implementaciones son nativas y de tiempo constante.
- Un test verifica que las clases usadas provienen del paquete `cryptography` (`__module__`), evitando regresiones hacia implementaciones caseras.

### 4. Cifrado de directorios

- Cada archivo se cifra con `encrypt_file`, que genera **su propio salt y nonce**; no se reutilizan parámetros entre archivos.
- El descifrado sanea todas las rutas del manifiesto con `_safe_join`: rechaza rutas absolutas, segmentos `..` y cualquier resolución que escape del directorio base (`resolve()` + `is_relative_to`), mitigando **Path Traversal**.

### 5. Dependencias

- Toda la matemática criptográfica recae en `cryptography` (PyCA); no se implementan primitivas propias.
- Requisito: **`cryptography>=48`**. Es la primera versión cuyas *wheels* incluyen ML-KEM (FIPS 203) y ML-DSA (FIPS 204) sobre OpenSSL 3.5+. Con la versión 47 los módulos existen, pero las wheels no traen soporte post-cuántico.

### Limitaciones conocidas (memoria y asimetría clásica)

- **Memoria en Python:** los secretos (`str`/`bytes`) son inmutables y no pueden borrarse de forma garantizada; el recolector de basura puede dejar copias. OctaCrypt aplica borrado best-effort en búferes mutables y, cuando el núcleo nativo en Rust (`octacrypt_native`) está instalado, delega el borrado en la crate `zeroize`, que evita que el compilador optimice la limpieza. Si no está instalado, se mantiene el fallback Python.
- **RSA vs X25519:** el modo híbrido clásico acepta **X25519 + HKDF-SHA256 + AES-256-GCM** (recomendado: forward secrecy, claves de 32 bytes) y **RSA-OAEP + AES-256-GCM** (compatibilidad). La selección es automática según la clave pública al cifrar y según la cabecera (`OCXH`) al descifrar. Ambos esquemas siguen siendo clásicos: para resistencia cuántica usa ML-KEM.

