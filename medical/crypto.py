import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings


def _get_aes_key() -> bytes:
    """Charge la clé AES-256-GCM (32 octets) depuis les variables d'environnement."""
    raw_key = getattr(settings, "FIELD_ENCRYPTION_KEY", "") or os.environ.get("FIELD_ENCRYPTION_KEY", "")
    if not raw_key:
        raise ValueError("FIELD_ENCRYPTION_KEY manquante dans la configuration.")
    key = base64.b64decode(raw_key)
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
