"""RSA المباشر (OAEP-SHA256) — درس مقابل الهجينة:

يُظهر حدود RSA الخام: الحد الأقصى للرسالة = حجم المفتاح − 2×32 − 2 بايتًا
(190 بايتًا لـ 2048-بت). يشارك نفس واجهة توليد مفاتيح rsa_hybrid."""
import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa as _rsa

from ciphers.modern.rsa_hybrid import generate_key_pair, load_private_key, load_public_key
from utils.errors import EmptyInputError, InputTooLargeError, NotUtf8Error
from utils.validation import validate_base64_strict

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


def _max_len(pub):
    return pub.key_size // 8 - 2 * (256 // 8) - 2


def encrypt_bytes(data, public_pem):
    pub = load_public_key(public_pem)
    limit = _max_len(pub)
    if len(data) > limit:
        raise InputTooLargeError(limit=limit)
    return pub.encrypt(data, _OAEP)


def decrypt_bytes(container, private_pem):
    priv = load_private_key(private_pem)
    try:
        return priv.decrypt(container, _OAEP)
    except ValueError:
        from utils.errors import AuthenticationFailedError
        raise AuthenticationFailedError() from None


def encrypt_text(text, public_pem):
    if not text:
        raise EmptyInputError()
    raw = text.encode("utf-8")
    pub = load_public_key(public_pem)
    limit = _max_len(pub)
    if len(raw) > limit:
        raise InputTooLargeError(limit=limit)
    return base64.b64encode(pub.encrypt(raw, _OAEP)).decode("ascii")


def decrypt_text(token_b64, private_pem):
    priv = load_private_key(private_pem)
    try:
        raw = priv.decrypt(validate_base64_strict(token_b64), _OAEP)
    except ValueError:
        from utils.errors import AuthenticationFailedError
        raise AuthenticationFailedError() from None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise NotUtf8Error() from None
