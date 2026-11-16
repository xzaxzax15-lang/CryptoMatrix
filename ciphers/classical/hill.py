"""شفرة Hill — جبر خطي mod 26: C = K·P. مفتاح 2×2 أو 3×3 (أرقام 0-25)
بشرط أن يكون محدد المصفوفة أوليًا نسبيًا مع 26 ليقبل المعكوس.
الحروف A-Z فقط للمصفوفة (إنجليزية)؛ غير الحروف يمر مكانه، ورأس n| يحفظ
عدد الحروف لاقتطاع حشو X بعد الفك."""
from math import gcd

from utils.errors import InvalidKeyError, UnsupportedAlphabetError
from utils.validation import require_text

N = 26
_PAD = "X"
_SEP = "|"


def _parse_matrix(key_text, size):
    parts = [p for p in (key_text or "").replace(" ", "").split(",")]
    if len(parts) != size * size or not all(p.isdigit() for p in parts):
        raise InvalidKeyError("error.hill_key", n=size)
    values = [int(p) for p in parts]
    if any(v < 0 or v > 25 for v in values):
        raise InvalidKeyError("error.hill_key", n=size)
    return [values[i * size:(i + 1) * size] for i in range(size)]


def _det(matrix, size):
    if size == 2:
        return (matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]) % N
    (a, b, c), (d, e, f), (g, h, i) = matrix
    return (a * (e * i - f * h) - b * (d * i - f * g)
            + c * (d * h - e * g)) % N


def _minor(matrix, row, col):
    return [[matrix[r][c] for c in range(len(matrix)) if c != col]
            for r in range(len(matrix)) if r != row]


def _adjugate(matrix, size):
    if size == 2:
        return [[matrix[1][1], -matrix[0][1]], [-matrix[1][0], matrix[0][0]]]
    cof = [[((-1) ** (r + c)) * _det(_minor(matrix, r, c), size - 1)
            for c in range(size)] for r in range(size)]
    return [[cof[c][r] % N for c in range(size)] for r in range(size)]   # منقول


def _inverse_matrix(matrix, size):
    det = _det(matrix, size)
    if gcd(det, N) != 1:
        raise InvalidKeyError("error.hill_not_invertible")
    det_inv = pow(det, -1, N)
    adj = _adjugate(matrix, size)
    return [[(det_inv * adj[r][c]) % N for c in range(size)] for r in range(size)]


def _mat_vec(matrix, vector):
    return [sum(matrix[r][c] * vector[c] for c in range(len(vector))) % N
            for r in range(len(matrix))]


def _check_letters(text):
    bad = sorted({ch for ch in text
                  if ch.isalpha() and not ("a" <= ch.lower() <= "z")})
    if bad:
        raise UnsupportedAlphabetError(lang="English (A-Z)",
                                       chars="".join(bad[:8]))


def _transform(letters, matrix, size):
    padded = letters + _PAD * (-len(letters) % size)
    out = []
    for i in range(0, len(padded), size):
        block = [ord(ch.upper()) - 65 for ch in padded[i:i + size]]
        out += _mat_vec(matrix, block)
    return "".join(chr(65 + v) for v in out)


def hill_encrypt(text, key_text):
    require_text(text)
    _check_letters(text)
    letters = "".join(ch for ch in text.upper() if ch.isalpha())
    if not letters:
        from utils.errors import EmptyInputError
        raise EmptyInputError()
    size = 3 if len([p for p in (key_text or "").replace(" ", "").split(",")]) == 9 else 2
    matrix = _parse_matrix(key_text, size)
    _inverse_matrix(matrix, size)                    # تحقق قابلية العكس مبكرًا
    body = _transform(letters, matrix, size)
    return f"{len(letters)}{_SEP}{body}"


def hill_decrypt(cipher, key_text):
    require_text(cipher)
    head, sep, body = cipher.partition(_SEP)
    if not sep or not head.isdigit():
        from utils.errors import ColumnarFormatError
        raise ColumnarFormatError()
    n = int(head)
    size = 3 if len([p for p in (key_text or "").replace(" ", "").split(",")]) == 9 else 2
    matrix = _parse_matrix(key_text, size)
    inv = _inverse_matrix(matrix, size)
    letters = "".join(ch for ch in body.upper() if ch.isalpha())
    if len(letters) < n or (len(letters) - n) >= size:
        from utils.errors import ColumnarFormatError
        raise ColumnarFormatError()
    plain = _transform(letters, inv, size)[:n]
    return plain
