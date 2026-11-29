"""هرمية أخطاء موحدة — كل خطأ يحمل مفتاح رسالة مترجمة وسياقًا آمنًا للعرض.
لا تُمرَّر تفاصيل الاستثناء الداخلية إلى الواجهة أبدًا."""


class CiphersGatewayError(Exception):
    default_key = "error.generic"

    def __init__(self, key=None, **ctx):
        self.message_key = key or self.default_key
        self.ctx = ctx
        super().__init__(self.message_key)


# --- التحقق من المدخلات ---
class EmptyInputError(CiphersGatewayError):
    default_key = "error.empty_input"


class EmptyPasswordError(CiphersGatewayError):
    default_key = "error.empty_password"


class WeakPasswordError(CiphersGatewayError):
    default_key = "error.weak_password"


class EmptyKeyError(CiphersGatewayError):
    default_key = "error.empty_key"


class InvalidKeyError(CiphersGatewayError):
    default_key = "error.invalid_key"


class KeySizeError(CiphersGatewayError):
    default_key = "error.key_size"


class UnsupportedAlphabetError(CiphersGatewayError):
    default_key = "error.unsupported_alphabet"


# --- الصيغ والحاويات ---
class FormatError(CiphersGatewayError):
    default_key = "error.container_malformed"


class InvalidBase64Error(FormatError):
    default_key = "error.invalid_base64"


class InvalidHexError(FormatError):
    default_key = "error.invalid_hex"


class InvalidBinaryError(FormatError):
    default_key = "error.invalid_binary"


class ContainerFormatError(FormatError):
    default_key = "error.container_malformed"


class ColumnarFormatError(FormatError):
    default_key = "error.columnar_invalid"


class InvalidPemError(FormatError):
    default_key = "error.invalid_pem"


class NotUtf8Error(FormatError):
    default_key = "error.not_utf8"


# --- التشفير والملفات ---
class AuthenticationFailedError(CiphersGatewayError):
    default_key = "error.auth_failed"


class FileTooLargeError(CiphersGatewayError):
    default_key = "error.file_too_large"


class InputTooLargeError(CiphersGatewayError):
    default_key = "error.input_too_large"


class InvalidJwtError(FormatError):
    default_key = "error.jwt_invalid"


class InvalidPadError(FormatError):
    default_key = "error.pad_invalid"


class SignatureFailedError(CiphersGatewayError):
    default_key = "error.sig_invalid"