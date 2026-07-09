from __future__ import annotations

import os
from pathlib import Path

from .config import BASE_DIR, ENCRYPTED_SUFFIXES, is_hidden_tool_file


def pause(message: str = "Press Enter to continue...") -> None:
    try:
        input(f"\n{message}")
    except EOFError:
        pass


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def ask_yes_no(message: str, default: bool = False) -> bool:
    suffix = "Y/n" if default else "y/N"
    raw = input(f"{message} [{suffix}] > ").strip().lower()

    if not raw:
        return default

    return raw in {"y", "yes", "1", "true"}


def list_files(
    folder: Path,
    suffixes: tuple[str, ...] | None = None,
    recursive: bool = False,
) -> list[Path]:
    folder = Path(folder)
    iterator = folder.rglob("*") if recursive else folder.iterdir()
    results: list[Path] = []

    for path in iterator:
        if not path.is_file():
            continue
        if is_hidden_tool_file(path):
            continue
        if suffixes is not None and path.suffix.lower() not in suffixes:
            continue
        results.append(path)

    return sorted(results, key=lambda item: str(item).lower())


def choose_file(
    title: str,
    folder: Path,
    suffixes: tuple[str, ...] | None = None,
    default_name: str = "",
    show_all_when_empty: bool = True,
    recursive: bool = False,
) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)

    while True:
        clear_screen()
        print(title)
        print("=" * len(title))
        print()
        print(f"Folder: {folder}")
        print()

        files = list_files(folder, suffixes, recursive=recursive)

        if not files and show_all_when_empty and suffixes is not None:
            files = list_files(folder, None, recursive=recursive)

        if files:
            shown = files[:120]
            for index, path in enumerate(shown, start=1):
                try:
                    label = str(path.relative_to(folder))
                except ValueError:
                    label = path.name
                print(f"{index}) {label}")

            if len(files) > len(shown):
                print(f"... {len(files) - len(shown)} more file(s) not shown.")

            print()
        else:
            print("No files found in this folder.")
            print()

        if default_name:
            print(f"Enter file number, file name, absolute path, or press Enter for: {default_name}")
        else:
            print("Enter file number, file name, or absolute path.")

        print("B) Back")
        print()

        raw = input("Input > ").strip()

        if raw.lower() == "b":
            raise RuntimeError("Cancelled.")

        if not raw and default_name:
            selected = folder / default_name
        elif raw.isdigit() and files:
            number = int(raw)
            if 1 <= number <= len(files):
                selected = files[number - 1]
            else:
                print("Invalid file number.")
                pause()
                continue
        else:
            selected = Path(raw)
            if not selected.is_absolute():
                selected = folder / selected

        selected = selected.resolve()

        if not selected.exists():
            print(f"File not found: {selected}")
            pause()
            continue

        if not selected.is_file():
            print(f"Not a file: {selected}")
            pause()
            continue

        return selected


def ask_output_path(default_folder: Path, default_name: str) -> Path:
    default_folder = Path(default_folder)
    default_folder.mkdir(parents=True, exist_ok=True)

    raw = input(f"Output file [{default_name}] > ").strip()
    raw = raw or default_name

    output_path = Path(raw)

    if not output_path.is_absolute():
        output_path = default_folder / output_path

    output_path = output_path.resolve()

    if output_path.exists():
        if not ask_yes_no(f"{output_path.name} already exists. Overwrite?", default=False):
            raise RuntimeError("Cancelled: output file already exists.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    return output_path


def choose_algorithm(default: str = "1") -> str:
    while True:
        print()
        print("Encryption mode")
        print("---------------")
        print("1) Legacy Fernet")
        print("2) AES-256-GCM")
        print("3) AES-256-CBC-HMAC-SHA256")
        print("4) AES-256-CTR-HMAC-SHA256")
        print()

        raw = input(f"Mode [{default}] > ").strip() or default

        if raw == "1":
            return "fernet"
        if raw == "2":
            return "aes-256-gcm"
        if raw == "3":
            return "aes-256-cbc-hmac-sha256"
        if raw == "4":
            return "aes-256-ctr-hmac-sha256"

        normalized = raw.strip().lower()
        if normalized in {
            "fernet",
            "aes-256-gcm",
            "aes-256-cbc-hmac-sha256",
            "aes-256-ctr-hmac-sha256",
        }:
            return normalized

        print("Select 1, 2, 3, or 4.")
