from __future__ import annotations

from pathlib import Path

from .config import (
    ALGORITHM_AES_CBC_HMAC,
    ALGORITHM_AES_CTR_HMAC,
    ALGORITHM_AES_GCM,
    ALGORITHM_FERNET,
    ASSET_DECRYPTED_DIR,
    ASSET_ENCRYPTED_DIR,
    ASSET_KEYS_DIR,
    ASSET_PLAIN_DIR,
    DEFAULT_DEV_UTILITY_KEY,
    ENCRYPTED_SUFFIXES,
)
from .crypto_modes import decrypt_bytes, encrypt_bytes, identify_algorithm
from .keys import b64e, generate_aes256_key, generate_fernet_key, save_aes256_key, save_fernet_key
from .ui import ask_output_path, ask_yes_no, choose_algorithm, choose_file, clear_screen, list_files


def default_decrypt_name(input_path: Path, header: dict | None = None) -> str:
    if header and header.get("original_name"):
        return str(header["original_name"])

    lower_name = input_path.name.lower()

    if lower_name == "dev_utility.dpack":
        return "dev_utility.py"

    if lower_name == "lami.lpack":
        return "lami.zip"

    if input_path.suffix.lower() in ENCRYPTED_SUFFIXES:
        stripped = input_path.with_suffix("").name

        if Path(stripped).suffix:
            return stripped

        return stripped + ".decrypted"

    return input_path.name + ".decrypted"


def default_encrypt_name(input_path: Path, algorithm_name: str) -> str:
    lower_name = input_path.name.lower()

    if algorithm_name == ALGORITHM_FERNET:
        if lower_name == "dev_utility.py":
            return "dev_utility.dpack"

        if lower_name == "lami.zip":
            return "lami.lpack"

        if input_path.suffix.lower() in ENCRYPTED_SUFFIXES:
            return input_path.name + ".repacked"

        return input_path.name + ".dpack"

    suffix_map = {
        ALGORITHM_AES_GCM: ".gpack",
        ALGORITHM_AES_CBC_HMAC: ".cbpack",
        ALGORITHM_AES_CTR_HMAC: ".ctpack",
    }

    return input_path.name + suffix_map.get(algorithm_name, ".apack")


def decrypt_file() -> None:
    input_path = choose_file(
        "Decrypt encrypted file",
        ASSET_ENCRYPTED_DIR,
        ENCRYPTED_SUFFIXES,
        default_name="dev_utility.dpack",
        show_all_when_empty=True,
        recursive=True,
    )

    encrypted = input_path.read_bytes()
    algorithm_name = identify_algorithm(encrypted)

    print()
    print(f"Detected mode: {algorithm_name}")

    decrypted, header = decrypt_bytes(encrypted)
    output_path = ask_output_path(ASSET_DECRYPTED_DIR, default_decrypt_name(input_path, header))

    output_path.write_bytes(decrypted)

    print()
    print("Decryption complete.")
    print(f"Input : {input_path}")
    print(f"Output: {output_path}")
    print(f"Mode  : {algorithm_name}")
    print(f"Size  : {len(decrypted):,} bytes")


def encrypt_file() -> None:
    input_path = choose_file(
        "Encrypt file",
        ASSET_PLAIN_DIR,
        None,
        default_name="dev_utility.py",
        show_all_when_empty=True,
        recursive=True,
    )

    algorithm_name = choose_algorithm(default="1")
    output_path = ask_output_path(ASSET_ENCRYPTED_DIR, default_encrypt_name(input_path, algorithm_name))

    encrypted = encrypt_bytes(input_path.read_bytes(), algorithm_name, input_path.name)
    output_path.write_bytes(encrypted)

    print()
    print("Encryption complete.")
    print(f"Input : {input_path}")
    print(f"Output: {output_path}")
    print(f"Mode  : {algorithm_name}")
    print(f"Size  : {len(encrypted):,} bytes")


def verify_file() -> None:
    input_path = choose_file(
        "Verify encrypted file",
        ASSET_ENCRYPTED_DIR,
        ENCRYPTED_SUFFIXES,
        default_name="dev_utility.dpack",
        show_all_when_empty=True,
        recursive=True,
    )

    encrypted = input_path.read_bytes()
    algorithm_name = identify_algorithm(encrypted)
    decrypted, _header = decrypt_bytes(encrypted)

    print()
    print("Verification complete.")
    print(f"Input          : {input_path}")
    print(f"Mode           : {algorithm_name}")
    print(f"Decrypted size : {len(decrypted):,} bytes")
    print("Status         : OK")


def batch_encrypt_assets() -> None:
    clear_screen()
    print("Batch encrypt asset/plain")
    print("=========================")
    print()
    print(f"Input folder : {ASSET_PLAIN_DIR}")
    print(f"Output folder: {ASSET_ENCRYPTED_DIR}")
    print()

    files = list_files(ASSET_PLAIN_DIR, None, recursive=True)

    if not files:
        print("No files found.")
        return

    algorithm_name = choose_algorithm(default="2")

    print()
    print(f"Files: {len(files)}")
    if not ask_yes_no("Start batch encryption?", default=False):
        print("Cancelled.")
        return

    success = 0
    failed = 0

    for input_path in files:
        try:
            relative = input_path.relative_to(ASSET_PLAIN_DIR)
            output_name = default_encrypt_name(relative, algorithm_name)
            output_path = ASSET_ENCRYPTED_DIR / relative.parent / output_name
            output_path.parent.mkdir(parents=True, exist_ok=True)

            encrypted = encrypt_bytes(input_path.read_bytes(), algorithm_name, input_path.name)
            output_path.write_bytes(encrypted)

            success += 1
            print(f"[OK] {relative} -> {output_path.relative_to(ASSET_ENCRYPTED_DIR)}")
        except Exception as e:
            failed += 1
            print(f"[FAIL] {input_path}: {e}")

    print()
    print("Batch encryption complete.")
    print(f"Success: {success}")
    print(f"Failed : {failed}")


def batch_decrypt_assets() -> None:
    clear_screen()
    print("Batch decrypt asset/encrypted")
    print("=============================")
    print()
    print(f"Input folder : {ASSET_ENCRYPTED_DIR}")
    print(f"Output folder: {ASSET_DECRYPTED_DIR}")
    print()

    files = list_files(ASSET_ENCRYPTED_DIR, ENCRYPTED_SUFFIXES, recursive=True)

    if not files:
        print("No encrypted files found.")
        return

    print(f"Files: {len(files)}")
    if not ask_yes_no("Start batch decryption?", default=False):
        print("Cancelled.")
        return

    success = 0
    failed = 0

    for input_path in files:
        try:
            encrypted = input_path.read_bytes()
            decrypted, header = decrypt_bytes(encrypted)

            relative = input_path.relative_to(ASSET_ENCRYPTED_DIR)
            output_name = default_decrypt_name(input_path, header)
            output_path = ASSET_DECRYPTED_DIR / relative.parent / output_name
            output_path.parent.mkdir(parents=True, exist_ok=True)

            if output_path.exists():
                output_path = output_path.with_name(output_path.name + ".decrypted")

            output_path.write_bytes(decrypted)

            success += 1
            print(f"[OK] {relative} -> {output_path.relative_to(ASSET_DECRYPTED_DIR)}")
        except Exception as e:
            failed += 1
            print(f"[FAIL] {input_path}: {e}")

    print()
    print("Batch decryption complete.")
    print(f"Success: {success}")
    print(f"Failed : {failed}")


def generate_fernet_key_file() -> None:
    clear_screen()
    print("Generate Fernet key")
    print("===================")
    print()

    key = generate_fernet_key()
    print(key.decode("utf-8"))
    print()
    print("This key is required to decrypt files encrypted with it.")
    print()

    if ask_yes_no("Save this key to asset/keys/fernet.key?", default=True):
        save_fernet_key(key)


def generate_aes256_key_file() -> None:
    clear_screen()
    print("Generate AES-256 key")
    print("====================")
    print()

    key = generate_aes256_key()
    print(b64e(key))
    print()
    print("This key is required to decrypt files encrypted with it.")
    print()

    if ask_yes_no("Save this key to asset/keys/aes256.key?", default=True):
        save_aes256_key(key)


def show_folder_help() -> None:
    clear_screen()
    print("Folder layout")
    print("=============")
    print()
    print("asset/plain")
    print("  Put source files here before batch encryption.")
    print()
    print("asset/encrypted")
    print("  Encrypted output files are saved here.")
    print("  Batch decryption reads encrypted files from here.")
    print()
    print("asset/decrypted")
    print("  Decrypted output files are saved here.")
    print()
    print("asset/output")
    print("  Reserved for later utility output.")
    print()
    print("asset/keys")
    print("  fernet.key and aes256.key may be stored here.")
    print()
    print("Legacy key.txt is still supported for old Fernet packs.")


def show_key_help() -> None:
    clear_screen()
    print("Key help")
    print("========")
    print()
    print("Fernet:")
    print("  asset/keys/fernet.key")
    print("  key.txt is still supported for legacy compatibility.")
    print("  You may also enter pass:your-password.")
    print("  If no key is entered, the built-in AnkiVoice Dev Utility key is used.")
    print()
    print("Default legacy Fernet key:")
    print(DEFAULT_DEV_UTILITY_KEY)
    print()
    print("AES-256:")
    print("  asset/keys/aes256.key")
    print("  Accepted formats:")
    print("    - base64url 32-byte key")
    print("    - 64-character hex key")
    print("    - pass:your-password")
    print()
    print("Password mode uses Scrypt and stores salt in the encrypted file header.")
    print("Raw AES keys are not stored in encrypted files.")


def show_naming_help() -> None:
    clear_screen()
    print("File naming rules")
    print("=================")
    print()
    print("Legacy Fernet:")
    print("  dev_utility.py  -> dev_utility.dpack")
    print("  lami.zip        -> lami.lpack")
    print("  image.png       -> image.png.dpack")
    print("  data.json       -> data.json.dpack")
    print()
    print("AES-256-GCM:")
    print("  image.png       -> image.png.gpack")
    print()
    print("AES-256-CBC-HMAC-SHA256:")
    print("  image.png       -> image.png.cbpack")
    print()
    print("AES-256-CTR-HMAC-SHA256:")
    print("  image.png       -> image.png.ctpack")
    print()
    print("Decryption:")
    print("  UCT1 encrypted files restore the original filename when possible.")
    print("  Legacy Fernet files use the old AnkiVoice naming rules.")
