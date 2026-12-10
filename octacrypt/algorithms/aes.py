import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESAlgorithm:
    NONCE_SIZE = 12  # 96-bit nonce (estándar GCM)

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 128, 192, or 256 bits")

        self.aesgcm = AESGCM(key)

    # --- Formato "clásico": nonce || ciphertext (sin AAD) ----------------
    def encrypt(self, data: bytes) -> bytes:
        nonce = os.urandom(self.NONCE_SIZE)
        ciphertext = self.aesgcm.encrypt(nonce, data, None)
        return nonce + ciphertext  # se guarda todo junto

    def decrypt(self, data: bytes) -> bytes:
        if len(data) < self.NONCE_SIZE + 16:  # nonce + tag mínimo
            raise ValueError("Datos demasiado cortos para AES-256-GCM.")
        nonce = data[:self.NONCE_SIZE]
        ciphertext = data[self.NONCE_SIZE:]
        return self.aesgcm.decrypt(nonce, ciphertext, None)

    # --- Primitiva cruda con nonce y AAD explícitos (formato v2) ---------
    def encrypt_raw(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        return self.aesgcm.encrypt(nonce, data, aad)

    def decrypt_raw(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        return self.aesgcm.decrypt(nonce, data, aad)
