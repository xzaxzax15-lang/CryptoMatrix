"""حاوية AEAD موثقة ذات إصدار:
[MAGIC 4][VERSION 1][ALGO 1][KDF 1][RESERVED 1][N 4][r 2][p 2]
[SALT_LEN 1][SALT][NONCE_LEN 1][NONCE] ثم CIPHERTEXT ثم TAG(16)
كل بايتات الرأس تُستخدم كـ AAD — أي تعديل عليها يفشل المصادقة فورًا."""
import struct

from utils.errors import ContainerFormatError

MAGIC = b"CGW1"
VERSION = 1
TAG_SIZE = 16

ALGO_AES_GCM = 1
ALGO_CHACHA20_POLY1305 = 2
KDF_SCRYPT = 1

SCRYPT_N_DEFAULT, SCRYPT_R_DEFAULT, SCRYPT_P_DEFAULT = 2 ** 14, 8, 1
_N_MIN, _N_MAX = 2 ** 12, 2 ** 16          # سقف ذاكرة آمن ضد حاويات عدوانية
_HEADER_FIXED = 16


def _is_pow2(x):
    return x > 0 and (x & (x - 1)) == 0


def pack_header(algo_id, kdf_id, kdf_params, salt, nonce):
    n, r, p = kdf_params
    if not (1 <= len(salt) <= 255) or not (1 <= len(nonce) <= 255):
        raise ContainerFormatError()
    return (MAGIC + bytes([VERSION, algo_id, kdf_id, 0])
            + struct.pack(">IHH", n, r, p)
            + bytes([len(salt)]) + salt
            + bytes([len(nonce)]) + nonce)


def parse_header(container):
    if len(container) < _HEADER_FIXED + 2 + TAG_SIZE or container[:4] != MAGIC:
        raise ContainerFormatError()
    version = container[4]
    if version != VERSION:
        raise ContainerFormatError(version=version)
    algo_id, kdf_id = container[5], container[6]
    n, r, p = struct.unpack(">IHH", container[8:16])
    if not (_is_pow2(n) and _N_MIN <= n <= _N_MAX and 1 <= r <= 64 and 1 <= p <= 8):
        raise ContainerFormatError()
    off = 16
    salt_len = container[off]; off += 1
    if len(container) < off + salt_len + 1 + TAG_SIZE:
        raise ContainerFormatError()
    salt = container[off:off + salt_len]; off += salt_len
    nonce_len = container[off]; off += 1
    if not (1 <= nonce_len <= 255) or len(container) < off + nonce_len + TAG_SIZE:
        raise ContainerFormatError()
    nonce = container[off:off + nonce_len]; off += nonce_len
    meta = dict(version=version, algo_id=algo_id, kdf_id=kdf_id,
                N=n, r=r, p=p, salt=salt, nonce=nonce)
    return container[:off], meta, off