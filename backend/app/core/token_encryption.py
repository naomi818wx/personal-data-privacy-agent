import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import settings


def _get_cipher():
    try:
        key = base64.b64decode(
            settings.TOKEN_ENCRYPTION_KEY,
            validate=True
        )
    except Exception as error:
        raise ValueError(
            "TOKEN_ENCRYPTION_KEY must be valid Base64."
        ) from error

    if len(key) != 32:
        raise ValueError(
            "TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes."
        )

    return AESGCM(key)


def encrypt_token(token: str) -> str:
    if not token:
        raise ValueError("Token cannot be empty.")

    cipher = _get_cipher()
    nonce = AESGCM.generate_key.__self__ if False else None
    nonce = os.urandom(12)

    ciphertext = cipher.encrypt(
        nonce,
        token.encode("utf-8"),
        None
    )

    encrypted_data = nonce + ciphertext

    return base64.b64encode(encrypted_data).decode("utf-8")


def decrypt_token(encrypted_token: str) -> str:
    if not encrypted_token:
        raise ValueError("Encrypted token cannot be empty.")

    try:
        encrypted_data = base64.b64decode(
            encrypted_token,
            validate=True
        )

        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]

        if len(nonce) != 12 or len(ciphertext) < 16:
            raise ValueError("Invalid encrypted token format.")

        plaintext = _get_cipher().decrypt(
            nonce,
            ciphertext,
            None
        )

        return plaintext.decode("utf-8")

    except Exception as error:
        raise ValueError(
            "Token decryption failed. Check the encryption key and data."
        ) from error
