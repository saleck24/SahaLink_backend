import base64
import binascii
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings


def _get_aes_key() -> bytes:
    """Charge la clé AES-256-GCM (32 octets) depuis les variables d'environnement."""
    raw_key = getattr(settings, "FIELD_ENCRYPTION_KEY", "")
    if not raw_key:
        raise ValueError("FIELD_ENCRYPTION_KEY manquante dans la configuration.")
    try:
        key = base64.b64decode(raw_key, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("FIELD_ENCRYPTION_KEY doit être encodée en base64 valide.")
    if len(key) != 32:
        raise ValueError("FIELD_ENCRYPTION_KEY doit faire exactement 32 octets (256 bits) après décodage base64.")
    return key


def encrypt_field(plaintext: str) -> str:
    """Chiffre une chaîne en AES-256-GCM avec un nonce aléatoire de 96 bits."""
    if plaintext is None or plaintext == "":
        return ""
    aesgcm = AESGCM(_get_aes_key())
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_field(token: str) -> str:
    """Déchiffre une chaîne chiffrée par encrypt_field."""
    if not token:
        return ""
    raw = base64.b64decode(token.encode("ascii"))
    nonce, ciphertext = raw[:12], raw[12:]
    aesgcm = AESGCM(_get_aes_key())
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def encrypt_bytes(plaintext: bytes) -> bytes:
    if plaintext is None:
        return b""
    aesgcm = AESGCM(_get_aes_key())
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ciphertext)


def decrypt_bytes(token: bytes) -> bytes:
    if not token:
        return b""
    raw = base64.b64decode(token, validate=True)
    if len(raw) < 28:
        raise ValueError("Fichier chiffré invalide.")
    nonce, ciphertext = raw[:12], raw[12:]
    aesgcm = AESGCM(_get_aes_key())
    return aesgcm.decrypt(nonce, ciphertext, None)
