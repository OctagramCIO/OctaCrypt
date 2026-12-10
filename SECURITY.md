# 🔐 Security Policy — OctaCrypt

## Supported Versions

The following versions currently receive security updates:

| Version | Supported |
|---------|-----------|
| 0.4.x   | ✅ Active |
| 0.3.x   | ❌ No longer supported |
| 0.2.x   | ❌ No longer supported |
| 0.1.x   | ❌ No longer supported |

---

## ⚠️ Important Notice

OctaCrypt is currently in **active development** and has **not been independently audited**.

- ❌ Do NOT use in production environments
- ❌ Do NOT use to protect sensitive data in real-world scenarios
- ✅ Safe for testing, learning, and development purposes

---

## 🔍 Scope

The following are considered **in scope** for security reports:

- Cryptographic implementation flaws (AES-GCM, ChaCha20-Poly1305, RSA-OAEP, Ed25519, ML-KEM, ML-DSA)
- Key derivation weaknesses (Argon2id configuration)
- Private key exposure or mishandling
- Authentication bypass in any module
- Data integrity failures (tampered ciphertext not detected)
- Insecure defaults in CLI or TUI
- Directory encryption manifest tampering
- Dependency vulnerabilities with direct impact on OctaCrypt

The following are **out of scope**:

- Vulnerabilities in dependencies without direct exploitability in OctaCrypt
- Social engineering attacks
- Physical access attacks
- Issues in unsupported versions (< 0.4.0)

---

## 📢 Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

Public disclosure before a fix is available puts all users at risk.

### How to report

1. **Email:** Send a detailed report to the Octagram security team.
   Contact via the official Octagram community channels.

2. **Include in your report:**
   - Description of the vulnerability
   - Steps to reproduce
   - Affected version(s)
   - Potential impact assessment
   - Suggested fix (optional but appreciated)

3. **Expected response time:**
   - Acknowledgement within **48 hours**
   - Status update within **7 days**
   - Fix timeline communicated within **14 days**

---

## 🤝 Responsible Disclosure

OctaCrypt follows responsible disclosure principles:

- We will acknowledge your report promptly
- We will keep you informed of our progress
- We will credit you in the fix (unless you prefer anonymity)
- We ask that you give us reasonable time to fix the issue before public disclosure
- We will never take legal action against researchers acting in good faith

---

## 🔑 Cryptographic Standards

OctaCrypt uses the following algorithms and configurations:

| Component | Algorithm | Notes |
|---|---|---|
| Symmetric encryption | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit tag |
| Symmetric encryption | ChaCha20-Poly1305 | 256-bit key, 96-bit nonce, 128-bit tag |
| Asymmetric encryption | RSA-OAEP + SHA-256 | Minimum 2048-bit keys, recommended 4096 |
| **Post-quantum encryption** | **ML-KEM-768 / ML-KEM-1024** | FIPS 203 — hybrid with AES-256-GCM |
| Digital signatures | Ed25519 | 256-bit security level |
| **Post-quantum signatures** | **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** | FIPS 204 |
| Key derivation | **Argon2id** (64 MiB, t=3, p=1) | RFC 9106; PBKDF2-HMAC-SHA256 200k accepted for legacy v1 read |
| Password hashing | bcrypt / scrypt | Adaptive cost factors |
| Private key storage | AES-256-CBC | PKCS#8 with BestAvailableEncryption |

Any report suggesting these configurations are insufficient or misconfigured is welcome.

---

## 🚫 Known Limitations

The following are known limitations, not bugs:

- OctaCrypt has not been independently audited
- Key management is the user's responsibility — lost keys mean lost data
- The TUI does not currently support hardware security keys (YubiKey, etc.)
- No forward secrecy in file encryption (planned for v1.0)
- Directory encryption does not support streaming for very large files
- Post-quantum keys and ciphertexts are larger than their classical counterparts (ML-KEM-768 public keys are 1,184 bytes; ML-DSA-65 signatures ~3.3 KB)
- Python cannot guarantee secure wiping of secrets held in immutable `str`/`bytes`; OctaCrypt applies best-effort zeroization on mutable buffers and relies on the upcoming native Rust core (`zeroize`) for stronger memory hygiene
- The classic hybrid mode uses RSA-OAEP (secure, but slower and larger than X25519/ECDH); a faster X25519 classic-hybrid mode is planned. Post-quantum hybrid mode (ML-KEM) is already available
- Post-quantum support requires `cryptography>=48`, the first release whose wheels ship ML-KEM/ML-DSA

---

## 📜 Attribution

Security researchers who responsibly disclose vulnerabilities will be credited in:
- The release notes of the fixing version
- A dedicated `HALL_OF_FAME.md` (coming soon)

---

## 🔺 About Octagram

Octagram is an international community focused on cybersecurity, privacy, and ethical technology.

*security through transparency*