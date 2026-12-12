import hashlib
import hmac
import re
import secrets
import time

# ID без похожих символов (нет I, O, 0, 1): 12 символов из 32 дают 60 бит случайности
USER_ID_PATTERN = re.compile(r"^[A-HJ-NP-Z2-9]{12}$")
PUBLIC_KEY_PATTERN = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
MAX_NICKNAME_LENGTH = 32
MAX_TITLE_LENGTH = 64
MAX_PUBLIC_KEY_LENGTH = 512

_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
_DUMMY_SALT = "00" * 16
_DUMMY_HASH = "00" * 32


def normalize_user_id(value: str | None) -> str:
    """Приводит введенный ID к виду ABCDEFGHJKLM (убирает пробелы и дефисы)."""
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\s\-]", "", value).upper()


def is_valid_user_id(value: str) -> bool:
    return bool(USER_ID_PATTERN.fullmatch(value))


def clean_text(value: str | None, max_length: int) -> str:
    """Убирает управляющие символы и лишние пробелы. Пустая строка означает ошибку."""
    if not isinstance(value, str):
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", value)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned if len(cleaned) <= max_length else ""


def is_valid_public_key(value: str | None) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_PUBLIC_KEY_LENGTH
        and bool(PUBLIC_KEY_PATTERN.fullmatch(value))
    )


def is_valid_password(value: str | None) -> bool:
    return isinstance(value, str) and MIN_PASSWORD_LENGTH <= len(value) <= MAX_PASSWORD_LENGTH


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    """Возвращает (salt_hex, hash_hex). Пароль хранится только в виде scrypt-хэша."""
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    _, candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, hash_hex)


def burn_password_check(password: str) -> None:
    """Выполняет такую же работу, как проверка пароля, чтобы по времени ответа нельзя
    было отличить несуществующий ID от неверного пароля."""
    verify_password(password, _DUMMY_SALT, _DUMMY_HASH)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    """В базе хранится только хэш токена: утечка таблицы не раскрывает сессии."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_user_id() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(12))


class LoginThrottle:
    """Временная блокировка входа после серии неудачных попыток (в памяти процесса)."""

    def __init__(self, max_failures: int = 5, lock_seconds: float = 60.0) -> None:
        self.max_failures = max_failures
        self.lock_seconds = lock_seconds
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

    def is_locked(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        return self._locked_until.get(key, 0.0) > now

    def register_failure(self, key: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        failures = self._failures.get(key, 0) + 1
        if failures >= self.max_failures:
            self._locked_until[key] = now + self.lock_seconds
            failures = 0
        self._failures[key] = failures

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)
        self._locked_until.pop(key, None)
