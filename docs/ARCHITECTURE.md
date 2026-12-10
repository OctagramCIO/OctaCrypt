# 🧱 OctaCrypt — Architecture & Design Decisions

This document explains the technical architecture of OctaCrypt, the reasoning behind every cryptographic decision, and how the components interact.

---

## Overview

OctaCrypt is structured as a layered toolkit:

```
┌─────────────────────────────────────────┐
│           User Interface Layer          │
│         CLI (Click) + TUI (Rich)        │
├─────────────────────────────────────────┤
│              Core Layer                 │
│   CryptoEngine · crypto.py · messenger  │
│         dir_crypto · kdf                │
├─────────────────────────────────────────┤
│           Algorithm Layer               │
│   AES-GCM · ChaCha20 · Hybrid · MLKEM  │
│        MLDSA · Signer                   │
├─────────────────────────────────────────┤
│           Utilities Layer               │
│     keygen · hash · kdf · logger        │
└─────────────────────────────────────────┘
```

Each layer only communicates with the layer directly below it. This makes each component independently testable and replaceable.

---

## Algorithm Layer

### AES-256-GCM (`algorithms/aes.py`)

**Why AES-256-GCM?**

AES-256-GCM is an Authenticated Encryption with Associated Data (AEAD) cipher. It provides both confidentiality and integrity in a single operation — making it impossible to tamper with ciphertext without detection.

- Key size: 256 bits (maximum security level)
- Nonce: 96 bits, randomly generated per operation
- Tag: 128 bits (authentication tag, appended to ciphertext)
- Standard: NIST FIPS 197 + SP 800-38D

**Output format:**
```
[12 bytes nonce][ciphertext + 16 bytes tag]
```

The nonce is prepended to the ciphertext so it travels with the encrypted data. A new nonce is generated for every encryption operation — reusing nonces with the same key would be catastrophic.

**Why not AES-CBC or AES-CTR?**

CBC and CTR modes do not provide authentication — an attacker can modify the ciphertext without detection. GCM solves this by including an integrity tag.

---

### ChaCha20-Poly1305 (`algorithms/chacha.py`)

**Why ChaCha20-Poly1305?**

ChaCha20-Poly1305 is the modern alternative to AES-GCM, used by Google, Signal, WireGuard, and TLS 1.3. It offers equivalent security with better performance on devices that lack AES hardware acceleration (mobile, IoT, older CPUs).

- Key size: 256 bits (only valid size)
- Nonce: 96 bits, randomly generated per operation
- Tag: 128 bits (Poly1305 MAC)
- Standard: RFC 8439

**Output format:**
```
[12 bytes nonce][ciphertext + 16 bytes tag]
```

Identical structure to AES-GCM — this was intentional to simplify the `CryptoEngine` interface.

**When to prefer ChaCha20 over AES:**
- Mobile devices or ARM processors without AES-NI
- Environments where timing side-channel attacks are a concern
- Any case where AES hardware acceleration is unavailable

---

### X25519 + HKDF-SHA256 + AES-256-GCM Hybrid (`algorithms/hybrid_x25519.py`)

**Why add X25519 if RSA-OAEP is already available?**

RSA-OAEP is sound, but X25519 is faster, uses 32-byte keys instead of 512-byte
ones, and has a much smaller configuration surface. Because each message uses a
fresh ephemeral key pair, the classic hybrid mode also gains **forward secrecy**
for the encrypted data: compromising the recipient's long-term private key later
does not reveal past ciphertexts.

**Flow:**
```
Encrypt:
  1. Generate an ephemeral X25519 key pair for this message
  2. ECDH: ephemeral_private × recipient_public -> shared secret
  3. Derive a 32-byte AES key with HKDF-SHA256(salt = random 16B, info = domain)
  4. Encrypt with AES-256-GCM (random 12B nonce)
  5. Output: "OCXH" || version || eph_public(32B) || salt(16B) || nonce(12B) || ciphertext+tag

Decrypt:
  1. Read the ephemeral public key, salt and nonce from the header
  2. ECDH: recipient_private × ephemeral_public -> shared secret
  3. Re-derive the AES key with the same HKDF parameters
  4. Decrypt and authenticate with AES-256-GCM
```

**Security properties:**
- The raw ECDH output is never used directly as a key; HKDF-SHA256 provides
  domain separation and uniformly random key material.
- The full header (`OCXH` magic, version, ephemeral key, salt) is authenticated
  as AES-GCM associated data, so any modification fails tag verification.
- Low-order / all-zero ephemeral public keys are rejected by the underlying
  `cryptography` X25519 implementation.
- Scheme selection is automatic: encrypt inspects the public key type, decrypt
  inspects the blob magic (`OCXH`). Existing RSA blobs remain readable.

---

### RSA-OAEP + AES-256-GCM Hybrid (`algorithms/hybrid.py`)

**Why hybrid encryption?**

RSA can only encrypt small amounts of data (limited by key size). For large files, we use RSA to encrypt a randomly generated AES session key, then use AES to encrypt the actual data.

**Flow:**
```
Encrypt:
  1. Generate random 32-byte session key
  2. Encrypt session key with RSA-OAEP (recipient's public key)
  3. Encrypt data with AES-256-GCM using session key
  4. Output: [2B key_len][encrypted_session_key][12B nonce][ciphertext+tag]

Decrypt:
  1. Read encrypted session key length (2 bytes, big-endian)
  2. Decrypt session key with RSA private key
  3. Decrypt data with AES-256-GCM using recovered session key
```

**Why RSA-OAEP and not RSA-PKCS1v15?**

PKCS#1 v1.5 padding is vulnerable to Bleichenbacher's attack (1998). OAEP (Optimal Asymmetric Encryption Padding) is the modern, secure alternative. OctaCrypt uses OAEP with SHA-256 as the hash function.

**Minimum key size: 2048 bits. Recommended: 4096 bits.**

---

### Ed25519 Signatures (`algorithms/signer.py`)

**Why Ed25519?**

Ed25519 is a modern elliptic curve signature scheme offering:
- 128-bit security level with 32-byte keys (much smaller than RSA)
- Fast signing and verification
- Resistance to timing side-channel attacks (constant-time implementation)
- No random number generator needed during signing (deterministic)
- Standard: RFC 8032

**Why not RSA signatures or ECDSA?**

- RSA signatures require large keys (2048+ bits) for equivalent security
- ECDSA requires a random nonce per signature — if the RNG is weak, private keys can be recovered (this broke PlayStation 3's security)
- Ed25519 avoids both problems

**Auto-derivation of public key:**
When a private key is loaded, `Ed25519Signer` automatically derives the public key from it. This means you can sign and verify with only the private key loaded.

---

### ML-KEM + AES-256-GCM Hybrid (`algorithms/mlkem.py`)

**Why hybrid encryption with ML-KEM?**

ML-KEM is a Key Encapsulation Mechanism: it does not encrypt data directly. We use it exactly like the RSA hybrid — the sender *encapsulates* a fresh 32-byte shared secret using the recipient's public key, encrypts the data with AES-256-GCM using that secret, and sends the KEM ciphertext alongside.

**Flow:**
```
Encrypt:
  1. Encapsulate a fresh 32-byte shared secret with the recipient's public ML-KEM key
  2. Encrypt data with AES-256-GCM using the shared secret
  3. Output: [2B ct_len][KEM ciphertext][12B nonce][ciphertext+tag]

Decrypt:
  1. Decapsulate the shared secret with the private ML-KEM key
  2. Decrypt data with AES-256-GCM using the recovered secret
```

**Security properties:**
- The KEM shared secret is uniformly random and used directly as the AES-256 key
- Decapsulation with the wrong key yields a *different* shared secret → the AES-GCM tag fails → tampering/wrong-key is always detected
- NIST FIPS 203, quantum-resistant (Module-Lattice problem)
- Variants: `mlkem768` (default, recommended) and `mlkem1024`

**Why not use ML-KEM directly for data?** The KEM establishes a shared secret between two parties; AEAD (AES-GCM) is required to actually encrypt arbitrary-sized data with confidentiality and integrity.

---

### ML-DSA Signatures (`algorithms/mldsa.py`)

**Why ML-DSA?**

ML-DSA is the NIST FIPS 204 post-quantum signature standard (based on CRYSTALS-Dilithium). It provides lattice-based signatures resistant to Shor's algorithm and its generalizations.

- Ed25519, like all discrete-log/elliptic-curve systems, is broken by Shor's algorithm
- ML-DSA-65 (~192-bit) is the recommended general-purpose parameter set
- Signatures are **probabilistic** — two signatures of the same message differ; verification, not string comparison, is the correct check

**Design mirrors `Ed25519Signer`**: the `MLDSASigner` class exposes `generate_keypair`, `sign`, and `verify` with the same semantics, and auto-derives the public key from a loaded private key.

---

## Core Layer

### CryptoEngine (`core/crypto_engine.py`)

The central engine abstracts algorithm selection. It accepts an algorithm name and key, validates both, and delegates to the appropriate algorithm class.

```python
_SYMMETRIC = {
    "aes": AESAlgorithm,
    "chacha20": ChaChaAlgorithm,
}
```

**Design decision:** algorithm names are lowercased on input, making the engine case-insensitive. Adding a new algorithm requires only adding an entry to `_SYMMETRIC`.

---

### Key Derivation (`utils/kdf.py`)

**Why Argon2id?**

User passwords are weak. OctaCrypt derives file and message keys with **Argon2id**, the memory-hard function recommended by OWASP and RFC 9106. Unlike PBKDF2, Argon2id forces attackers to spend both CPU time *and* large amounts of RAM per guess, which drastically reduces the advantage of GPUs and ASICs.

- Memory cost: 65,536 KiB (64 MiB)
- Time cost: 3 passes
- Parallelism: 1 lane
- Salt: 16 bytes (128 bits), randomly generated per file/message
- Output key: 32 bytes (256 bits)
- Standard: RFC 9106

Parameters are **stored in the v2 container header**, so defaults can be raised in future releases without breaking existing files. On decryption, stored parameters are range-checked (`validate_argon2_params`) before use to prevent a malicious file from triggering a memory/CPU denial of service.

**Legacy PBKDF2**

Files and messages created before v0.5 use PBKDF2-HMAC-SHA256 with 200,000 iterations and remain readable. OctaCrypt never writes PBKDF2 unless explicitly requested with `kdf="pbkdf2"` (used mainly by tests).

**The salt is always stored with the ciphertext** — without the salt, key derivation cannot be reproduced and the file cannot be decrypted.

---

### File Format (`core/container.py`)

New files use the authenticated **v2 container**:

```
[4 bytes: magic "OCF2"]
[1 byte : version = 2]
[1 byte : algorithm id (1=AES-256-GCM, 2=ChaCha20-Poly1305)]
[1 byte : KDF id (1=PBKDF2, 2=Argon2id)]
[1 byte : flags (reserved, must be 0)]
[KDF params: 4 bytes (PBKDF2 iterations) or 12 bytes (Argon2id memory/time/parallelism)]
[1 byte : salt length]
[1 byte : nonce length]
[N bytes: salt]
[12 bytes: nonce]
[M bytes: ciphertext || 16-byte tag]
```

The **entire header is authenticated as AEAD associated data (AAD)**. Any modification to the algorithm, KDF, parameters, salt or nonce makes the tag verification fail instead of producing an ambiguous error.

The legacy v1 format is still readable and keeps its original layout:

```
[10 bytes: algorithm name, null-padded]
[16 bytes: PBKDF2 salt]
[12 bytes: nonce]
[N bytes: ciphertext]
[16 bytes: authentication tag]
```

---

### Directory Encryption (`core/dir_crypto.py`)

Directory encryption processes files individually and creates a `.octadir` manifest:

```json
{
  "version": "1",
  "algorithm": "aes",
  "original_dir": "documents",
  "created_at": "2026-07-21T17:00:00+00:00",
  "files": [
    {"original": "file.txt", "encrypted": "file.txt.enc", "size": 1024}
  ],
  "total_files": 1,
  "total_bytes": 1024
}
```

**Why encrypt files individually instead of creating a single archive?**

- Allows partial recovery if some files are corrupted
- No size limit (a single encrypted blob would require loading everything into memory)
- Structure is transparent and auditable

**Trade-off:** metadata (file names, directory structure, file sizes) is visible in the manifest. For high-security use cases, consider encrypting the manifest separately.

---

### Message Encryption (`core/messenger.py`)

Symmetric messages use a 10-byte algorithm prefix before the salt, allowing the
decryption function to automatically select the correct algorithm (AES-256-GCM
or ChaCha20-Poly1305):

```
[10 bytes: algorithm prefix]
[16 bytes: salt]
[12 bytes: nonce]
[N bytes: ciphertext + tag]
[optional: ||SIG|| separator + 64 bytes Ed25519 signature]
```

> Note: messages produced by earlier versions (without the algorithm prefix)
> are still supported and are decrypted with AES-256-GCM.

The `||SIG||` separator is used when a message is signed. The signature covers the encrypted payload — meaning the signature proves authenticity of the ciphertext, not the plaintext.

**Note:** if a signed message is decrypted without providing a verifier key,
OctaCrypt raises an error instead of silently discarding the signature.

---

## Optional Native Core (`native/`, `octacrypt/native.py`)

OctaCrypt ships an **optional** Rust extension (`octacrypt_native`, built with
PyO3/maturin) that provides native AEAD, ML-KEM, ML-DSA and Ed25519 primitives
plus a real secure-zeroization helper backed by the `zeroize` crate.

- **Optional by design:** the Python package does not require the extension.
  When `octacrypt_native` is importable, `octacrypt/native.py` exposes it; when
  it is not, `utils/memory.py` falls back to a best-effort Python wipe.
- **Why `zeroize` matters:** a naive `buf[:] = b"\x00" * len(buf)` can be
  optimized away by the compiler. `zeroize` emits volatile writes and keeps the
  secret buffer untouched by the optimizer.
- **Secret handling:** `secure_zeroize(bytearray)` wipes Python mutable buffers
  in place. Native functions that return key material copy it into an owned
  `Vec<u8>` wrapped in `Zeroizing`, so the Rust-side copy is wiped when the call
  returns.
- **Build:** `maturin build --release --manifest-path native/Cargo.toml` or
  `pip install .` inside `native/`. The Python wheel does not include the Rust
  crate, so unsupported platforms keep working without it.

---

## Private Key Storage

Private keys are stored in PKCS#8 PEM format. When a password is provided, `BestAvailableEncryption` from the `cryptography` library is used, which applies AES-256-CBC with PBKDF2.

**Never store private keys in the repository.** The `.gitignore` excludes `*_private.pem` patterns.

---

## Threat Model

OctaCrypt is designed to protect against:

- **Passive adversaries** reading encrypted files or messages
- **Active adversaries** tampering with ciphertext (detected via authentication tags)
- **Weak passwords** (mitigated by Argon2id, memory-hard)
- **Key compromise** (mitigated by password-protected private keys)

OctaCrypt does NOT currently protect against:

- **Compromised endpoints** — if your machine is infected, all bets are off
- **Metadata analysis** — file names and sizes are visible in directory manifests
- **Forward secrecy** — if a key is compromised, past messages can be decrypted

OctaCrypt DOES protect against:

- **Quantum adversaries** — ML-KEM (encryption) and ML-DSA (signatures) are used to future-proof operations against attacks from cryptographically relevant quantum computers

---

## Dependencies

| Library | Purpose | Why this library |
|---|---|---|
| `cryptography` (>=47) | All cryptographic primitives, incl. ML-KEM / ML-DSA | Industry standard, maintained by PyCA |
| `click` | CLI framework | Clean API, good help text generation |
| `rich` | Terminal UI rendering | Best Python terminal formatting library |
| `questionary` | Interactive TUI prompts | Clean API, keyboard navigation |
| `bcrypt` | Password hashing | Reference implementation |

All cryptographic operations use the `cryptography` library. No custom cryptographic implementations exist in OctaCrypt — this is intentional. Implementing your own cryptography is a well-known path to vulnerabilities.

---

## Testing Strategy

Every cryptographic module is tested with:

1. **Happy path** — encrypt then decrypt, verify roundtrip
2. **Tampered ciphertext** — modified bytes must raise an exception
3. **Wrong key/password** — must raise an exception
4. **Empty data** — must work without errors
5. **Large data** — 5-10 MB to verify no memory issues
6. **Invalid inputs** — wrong types, empty keys, unsupported algorithms

Tests run on Windows, Linux and macOS with Python 3.10, 3.11 and 3.12 via GitHub Actions.

