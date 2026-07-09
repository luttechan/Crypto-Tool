from __future__ import annotations

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

ASSET_DIR = BASE_DIR / "asset"
ASSET_PLAIN_DIR = ASSET_DIR / "plain"
ASSET_ENCRYPTED_DIR = ASSET_DIR / "encrypted"
ASSET_DECRYPTED_DIR = ASSET_DIR / "decrypted"
ASSET_OUTPUT_DIR = ASSET_DIR / "output"
ASSET_KEYS_DIR = ASSET_DIR / "keys"

LEGACY_KEY_FILE = BASE_DIR / "key.txt"
FERNET_KEY_FILE = ASSET_KEYS_DIR / "fernet.key"
AES256_KEY_FILE = ASSET_KEYS_DIR / "aes256.key"

DEFAULT_DEV_UTILITY_KEY = "A4ePoFGO7zaBd_HZAdQjipj1uF-xaWQ8GddnUrknVdo="

LEGACY_FERNET_SUFFIXES = (
    ".dpack",
    ".lpack",
    ".fpack",
    ".epack",
    ".pack",
    ".enc",
    ".fernet",
)

AES_PACK_SUFFIXES = (
    ".gpack",
    ".cbpack",
    ".ctpack",
    ".aespack",
    ".apack",
)

ENCRYPTED_SUFFIXES = LEGACY_FERNET_SUFFIXES + AES_PACK_SUFFIXES

ALGORITHM_FERNET = "fernet"
ALGORITHM_AES_GCM = "aes-256-gcm"
ALGORITHM_AES_CBC_HMAC = "aes-256-cbc-hmac-sha256"
ALGORITHM_AES_CTR_HMAC = "aes-256-ctr-hmac-sha256"

ALGORITHMS = (
    ALGORITHM_FERNET,
    ALGORITHM_AES_GCM,
    ALGORITHM_AES_CBC_HMAC,
    ALGORITHM_AES_CTR_HMAC,
)

UCT_MAGIC = b"UCT1\n"


def ensure_directories() -> None:
    for path in (
        ASSET_DIR,
        ASSET_PLAIN_DIR,
        ASSET_ENCRYPTED_DIR,
        ASSET_DECRYPTED_DIR,
        ASSET_OUTPUT_DIR,
        ASSET_KEYS_DIR,
    ):
        path.mkdir(parents=True, exist_ok=True)


def is_hidden_tool_file(path: Path) -> bool:
    name = path.name.lower()

    if name in {
        "key.txt",
        "fernet.key",
        "aes256.key",
        "universal_crypto_tool.py",
    }:
        return True

    if "uct_modules" in {part.lower() for part in path.parts}:
        return True

    return False
