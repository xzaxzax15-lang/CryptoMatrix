"""ChaCha20-Poly1305 — بديل AEAD حديث عبر مكتبة موثوقة (تنفيذ يدوي ممنوع)."""
from services.container_format import ALGO_CHACHA20_POLY1305
from ciphers.modern._aead import (aead_decrypt, aead_encrypt, chacha_factory,
                                  decrypt_text_generic, encrypt_text_generic)

ALGO_ID = ALGO_CHACHA20_POLY1305


def encrypt_bytes(data, password):
    return aead_encrypt(data, password, ALGO_ID, chacha_factory)


def decrypt_bytes(container, password):
    return aead_decrypt(container, password, ALGO_ID, chacha_factory)


def encrypt_text(text, password):
    return encrypt_text_generic(text, password, ALGO_ID, chacha_factory)


def decrypt_text(token_b64, password):
    return decrypt_text_generic(token_b64, password, ALGO_ID, chacha_factory)