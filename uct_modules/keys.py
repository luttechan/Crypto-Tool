from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .config import (
    AES256_KEY_FILE,
    DEFAULT_DEV_UTILITY_KEY,
    FERNET_KEY_FILE,
    LEGACY_KEY_FILE,
)
from .ui import ask_yes_no


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(text: str | bytes) -> bytes:
    if isinstance(text, bytes):
        raw = text
    else:
        raw = str(text).encode("ascii")

    raw += b"=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw)


def normalize_fernet_key(raw_key: str) -> bytes:
    key = str(raw_key or "").strip()

    if not key:
        raise ValueError("Key is empty.")

    key_bytes = key.encode("utf-8")

    try:
        Fernet(key_bytes)
        return key_bytes
    except Exception:
        pass

    if key.startswith("pass:"):
        password = key[5:].encode("utf-8")
        derived = base64.urlsafe_b64encode(hashlib.sha256(password).digest())
        Fernet(derived)
        return derived

    raise ValueError("Invalid Fernet key. Use a Fernet key or pass:your-password.")


def read_text_file(path: Path) -> str | None:
    if not path.exists():
        return None

    raw = path.read_text(encoding="utf-8", errors="replace").strip()
    return raw or None


def get_fernet_key() -> bytes:
    for path in (FERNET_KEY_FILE, LEGACY_KEY_FILE):
        raw = read_text_file(path)
        if raw:
            print()
            print(f"Fernet key loaded from: {path}")
            return normalize_fernet_key(raw)

    print()
    print("Fernet key input")
    print("----------------")
    print("No Fernet key file was found.")
    print("Paste a Fernet key, enter pass:your-password,")
    print("or press Enter to use the built-in AnkiVoice Dev Utility key.")
    print()

    raw = input("Fernet key > ").strip()

    if not raw:
        raw = DEFAULT_DEV_UTILITY_KEY
        print("Using built-in AnkiVoice Dev Utility key.")

    return normalize_fernet_key(raw)


def generate_fernet_key() -> bytes:
    return Fernet.generate_key()


def save_fernet_key(key: bytes) -> None:
    FERNET_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)

    if FERNET_KEY_FILE.exists():
        if not ask_yes_no(f"{FERNET_KEY_FILE.name} already exists. Overwrite?", default=False):
            print("Key was not saved.")
            return

    FERNET_KEY_FILE.write_text(key.decode("utf-8") + "\n", encoding="utf-8")
    print(f"Saved: {FERNET_KEY_FILE}")


def parse_raw_aes_key(raw: str) -> bytes:
    text = str(raw or "").strip()

    if not text:
        raise ValueError("AES key is empty.")

    if text.startswith("pass:"):
        raise ValueError("Password mode must be handled through the KDF path.")

    try:
        if len(text) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in text):
            key = bytes.fromhex(text)
            if len(key) == 32:
                return key
    except Exception:
        pass

    try:
        key = b64d(text)
        if len(key) == 32:
            return key
    except Exception:
        pass

    raise ValueError("Invalid AES-256 key. Use 32 raw bytes encoded as base64url or 64 hex characters.")


def derive_aes_key_from_password(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password is empty.")

    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2 ** 14,
        r=8,
        p=1,
    )
    return kdf.derive(password.encode("utf-8"))


def get_aes_key_for_encrypt() -> tuple[bytes, dict[str, str | int | None]]:
    raw = read_text_file(AES256_KEY_FILE)

    if raw:
        print()
        print(f"AES key loaded from: {AES256_KEY_FILE}")

        if raw.startswith("pass:"):
            salt = os.urandom(16)
            key = derive_aes_key_from_password(raw[5:], salt)
            return key, {
                "kdf": "scrypt",
                "salt": b64e(salt),
                "scrypt_n": 2 ** 14,
                "scrypt_r": 8,
                "scrypt_p": 1,
            }

        key = parse_raw_aes_key(raw)
        return key, {
            "kdf": "none",
            "salt": None,
            "scrypt_n": None,
            "scrypt_r": None,
            "scrypt_p": None,
        }

    print()
    print("AES-256 key input")
    print("-----------------")
    print("Paste a 32-byte AES key as base64url or 64 hex characters.")
    print("You may also enter pass:your-password.")
    print("Press Enter to generate a new AES-256 key.")
    print()

    raw = input("AES-256 key > ").strip()

    if not raw:
        key = os.urandom(32)
        print()
        print("Generated AES-256 key:")
        print(b64e(key))
        print()
        if ask_yes_no("Save this AES-256 key to asset/keys/aes256.key?", default=True):
            AES256_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
            AES256_KEY_FILE.write_text(b64e(key) + "\n", encoding="utf-8")
            print(f"Saved: {AES256_KEY_FILE}")
        return key, {
            "kdf": "none",
            "salt": None,
            "scrypt_n": None,
            "scrypt_r": None,
            "scrypt_p": None,
        }

    if raw.startswith("pass:"):
        salt = os.urandom(16)
        key = derive_aes_key_from_password(raw[5:], salt)
        return key, {
            "kdf": "scrypt",
            "salt": b64e(salt),
            "scrypt_n": 2 ** 14,
            "scrypt_r": 8,
            "scrypt_p": 1,
        }

    key = parse_raw_aes_key(raw)
    return key, {
        "kdf": "none",
        "salt": None,
        "scrypt_n": None,
        "scrypt_r": None,
        "scrypt_p": None,
    }


def get_aes_key_for_decrypt(header: dict) -> bytes:
    kdf = header.get("kdf", "none")

    raw = read_text_file(AES256_KEY_FILE)

    if kdf == "scrypt":
        salt_text = header.get("salt")
        if not salt_text:
            raise ValueError("Encrypted file header has no salt.")

        salt = b64d(str(salt_text))

        if raw and raw.startswith("pass:"):
            print()
            print(f"AES password loaded from: {AES256_KEY_FILE}")
            return derive_aes_key_from_password(raw[5:], salt)

        print()
        print("AES password input")
        print("------------------")
        print("This file uses password-derived AES-256 key mode.")
        password = input("Password > ").strip()
        return derive_aes_key_from_password(password, salt)

    if kdf == "none":
        if raw:
            if raw.startswith("pass:"):
                raise ValueError("This file requires a raw AES-256 key, but aes256.key contains password mode.")
            print()
            print(f"AES key loaded from: {AES256_KEY_FILE}")
            return parse_raw_aes_key(raw)

        print()
        print("AES-256 key input")
        print("-----------------")
        raw = input("AES-256 key > ").strip()
        return parse_raw_aes_key(raw)

    raise ValueError(f"Unsupported KDF: {kdf}")


def generate_aes256_key() -> bytes:
    return os.urandom(32)


def save_aes256_key(key: bytes) -> None:
    AES256_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)

    if AES256_KEY_FILE.exists():
        if not ask_yes_no(f"{AES256_KEY_FILE.name} already exists. Overwrite?", default=False):
            print("Key was not saved.")
            return

    AES256_KEY_FILE.write_text(b64e(key) + "\n", encoding="utf-8")
    print(f"Saved: {AES256_KEY_FILE}")
