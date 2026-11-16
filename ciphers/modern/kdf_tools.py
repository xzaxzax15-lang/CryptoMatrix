"""أدوات اشتقاق المفاتيح (KDF): PBKDF2-HMAC-SHA256 / scrypt / Argon2id.

مقارنة تعليمية منضبطة: كلها تحول كلمة مرور + ملح إلى مفتاح 32 بايتًا،
والفارق هو نوع الكلفة (زمن وحدة المعالجة vs ذاكرة)."""
import hashlib
import os
import time

from utils.errors import InvalidKeyError

SALT_SIZE = 16
ALGOS = ["PBKDF2-HMAC-SHA256", "scrypt", "Argon2id"]

try:
    from argon2.low_level import Type, hash_secret_raw
    _HAS_ARGON2 = True
except ImportError:                                    # pragma: no cover
    _HAS_ARGON2 = False

DEFAULTS = {
    "PBKDF2-HMAC-SHA256": {"iterations": 200_000},
    "scrypt": {"N": 2 ** 14, "r": 8, "p": 1},
    "Argon2id": {"time_cost": 3, "memory_cost": 65_536, "parallelism": 4},
}


def _parse_salt(salt_hex):
    from utils.validation import validate_hex
    cleaned = validate_hex(salt_hex)
    if len(cleaned) // 2 > 64:
        raise InvalidKeyError("error.kdf_salt")
    return bytes.fromhex(cleaned)


def derive(password, algo, salt_hex=None, **params):
    """يعيد (key_hex, salt_hex, elapsed_ms). ملح عشوائي إذا لم يُمرر."""
    if algo not in ALGOS:
        raise InvalidKeyError("error.hash_unknown", algo=algo)
    if not password:
        from utils.errors import EmptyPasswordError
        raise EmptyPasswordError()
    salt = _parse_salt(salt_hex) if (salt_hex or "").strip() \
        else os.urandom(SALT_SIZE)
    start = time.perf_counter()
    if algo == "PBKDF2-HMAC-SHA256":
        iters = int(params.get("iterations") or DEFAULTS[algo]["iterations"])
        key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                  salt, max(1_000, min(iters, 5_000_000)),
                                  dklen=32)
    elif algo == "scrypt":
        n = int(params.get("N") or DEFAULTS[algo]["N"])
        r = int(params.get("r") or DEFAULTS[algo]["r"])
        key = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                             n=n, r=r, p=1, dklen=32,
                             maxmem=256 * 1024 * 1024)
    else:
        if not _HAS_ARGON2:
            raise InvalidKeyError("error.argon_missing")
        tc = int(params.get("time_cost") or DEFAULTS[algo]["time_cost"])
        mc = int(params.get("memory_cost") or DEFAULTS[algo]["memory_cost"])
        par = int(params.get("parallelism") or DEFAULTS[algo]["parallelism"])
        key = hash_secret_raw(secret=password.encode("utf-8"), salt=salt,
                              time_cost=max(1, min(tc, 10)),
                              memory_cost=max(8, min(mc, 1_048_576)),
                              parallelism=max(1, min(par, 8)),
                              hash_len=32, type=Type.ID)
    elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
    return key.hex(), salt.hex(), elapsed_ms
