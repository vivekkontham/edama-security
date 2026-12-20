import base64
import hashlib
import json
import os
import secrets
from threading import Lock
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_LOCK = Lock()
_CACHED_KEY: bytes | None = None
_CACHED_KEY_ENV: str | None = None
_CACHED_DATA_DIR: str | None = None

ENC_PREFIX = "enc:v1:"


def _get_data_dir() -> str:
    default_dir = os.getenv("REPORTS_DIR", "/app/reports")
    data_dir = os.getenv("DATA_DIR", "").strip()
    if data_dir:
        return data_dir
    if os.path.exists("/.dockerenv") or os.path.isdir("/app"):
        return "/app/data"
    return os.path.join(os.path.dirname(os.path.abspath(default_dir)), "data")


def _derive_key_from_string(raw: str) -> bytes:
    """Derives a 256-bit AES key from hex, base64, or passphrase material."""
    cleaned = raw.strip()
    try:
        raw_bytes = base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))
        if len(raw_bytes) == 32:
            return raw_bytes
    except Exception:
        pass
    try:
        raw_bytes = bytes.fromhex(cleaned)
        if len(raw_bytes) == 32:
            return raw_bytes
    except Exception:
        pass
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def get_encryption_key() -> bytes:
    """Returns the active 256-bit AES-GCM key from env or persistent keyfile."""
    global _CACHED_KEY, _CACHED_KEY_ENV, _CACHED_DATA_DIR
    env_key = os.getenv("DB_ENCRYPTION_KEY", "").strip()
    data_dir = _get_data_dir()

    with _KEY_LOCK:
        if _CACHED_KEY is not None and _CACHED_KEY_ENV == env_key and _CACHED_DATA_DIR == data_dir:
            return _CACHED_KEY

        if env_key:
            key = _derive_key_from_string(env_key)
        else:
            os.makedirs(data_dir, exist_ok=True)
            key_path = os.path.join(data_dir, ".db_encryption.key")
            if os.path.exists(key_path):
                with open(key_path, "r", encoding="utf-8") as f:
                    key = _derive_key_from_string(f.read().strip())
            else:
                key = secrets.token_bytes(32)
                encoded = base64.urlsafe_b64encode(key).decode("ascii")
                fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, encoded.encode("ascii"))
                finally:
                    os.close(fd)

        _CACHED_KEY = key
        _CACHED_KEY_ENV = env_key
        _CACHED_DATA_DIR = data_dir
        return key


def reset_encryption_cache() -> None:
    """Resets cached key material (primarily for tests)."""
    global _CACHED_KEY, _CACHED_KEY_ENV, _CACHED_DATA_DIR
    with _KEY_LOCK:
        _CACHED_KEY = None
        _CACHED_KEY_ENV = None
        _CACHED_DATA_DIR = None


def encrypt_str(plaintext: str | None) -> str:
    """Encrypts a UTF-8 string using AES-256-GCM with a random 96-bit nonce."""
    if plaintext is None:
        plaintext = ""
    key = get_encryption_key()
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    token = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return f"{ENC_PREFIX}{token}"


def decrypt_str(ciphertext: str | None) -> str:
    """Decrypts an AES-256-GCM encrypted payload (or returns plain string if unencrypted)."""
    if not ciphertext:
        return ""
    if not ciphertext.startswith(ENC_PREFIX):
        return ciphertext
    payload = ciphertext[len(ENC_PREFIX):]
    raw = base64.urlsafe_b64decode(payload.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    key = get_encryption_key()
    aesgcm = AESGCM(key)
    pt = aesgcm.decrypt(nonce, ct, None)
    return pt.decode("utf-8")


def encrypt_json(data: Any) -> str:
    """Serializes data to JSON and encrypts it with AES-256-GCM."""
    serialized = json.dumps(data, ensure_ascii=False)
    return encrypt_str(serialized)


def decrypt_json(ciphertext: str | None, default: Any = None) -> Any:
    """Decrypts an AES-256-GCM encrypted JSON payload."""
    if not ciphertext:
        return default
    try:
        pt = decrypt_str(ciphertext)
        if not pt:
            return default
        return json.loads(pt)
    except Exception:
        return default


def is_encrypted(value: str | None) -> bool:
    return bool(value and str(value).startswith(ENC_PREFIX))


def get_encryption_status() -> dict:
    """Returns non-sensitive metadata about encryption-at-rest configuration."""
    env_key_set = bool(os.getenv("DB_ENCRYPTION_KEY", "").strip())
    get_encryption_key()
    return {
        "enabled": True,
        "algorithm": "AES-256-GCM",
        "key_source": "env:DB_ENCRYPTION_KEY" if env_key_set else "managed-keyfile",
    }
