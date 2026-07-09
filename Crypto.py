#!/usr/bin/env python3
from __future__ import annotations

import ctypes
import os
import shutil

from uct_modules.config import ensure_directories
from uct_modules.ui import clear_screen, pause
from uct_modules.operations import (
    decrypt_file,
    encrypt_file,
    verify_file,
    batch_decrypt_assets,
    batch_encrypt_assets,
    generate_fernet_key_file,
    generate_aes256_key_file,
    show_folder_help,
    show_key_help,
    show_naming_help,
)


APP_TITLE = "Crypto Tool"
APP_SUBTITLE = "Universal local encryption utility"
APP_CREDIT = "Developed by 7th OBS"


def _terminal_width() -> int:
    try:
        return max(72, min(104, shutil.get_terminal_size((88, 24)).columns))
    except Exception:
        return 88


def _rule(char: str = "=") -> str:
    return char * _terminal_width()


def _center(text: str) -> str:
    return str(text).center(_terminal_width())


def _enable_ansi_support() -> None:
    if os.name != "nt":
        return

    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _set_blue_screen() -> None:
    if os.name == "nt":
        try:
            os.system("color 1F")
        except Exception:
            pass

        try:
            handle = ctypes.windll.kernel32.GetStdHandle(-11)
            ctypes.windll.kernel32.SetConsoleTextAttribute(handle, 0x1F)
        except Exception:
            pass


def _set_console_window_size(width: int = 1000, height: int = 1000) -> None:
    if os.name != "nt":
        return

    try:
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.MoveWindow(hwnd, 80, 40, width, height, True)
    except Exception:
        pass

    try:
        os.system("mode con: cols=104 lines=45")
    except Exception:
        pass


def _set_console_title() -> None:
    if os.name == "nt":
        try:
            os.system(f"title {APP_TITLE}")
        except Exception:
            pass


def _apply_console_identity() -> None:
    _enable_ansi_support()
    _set_console_title()
    _set_console_window_size(1000, 1000)
    _set_blue_screen()


def _print_header() -> None:
    print(_rule("="))
    print(_center(APP_TITLE))
    print(_center(APP_SUBTITLE))
    print(_rule("="))
    print()


def _print_mode_badges() -> None:
    modes = [
        "Legacy Fernet",
        "AES-256-GCM",
        "AES-256-CBC-HMAC-SHA256",
        "AES-256-CTR-HMAC-SHA256",
    ]

    print("Supported modes")
    print("-" * 15)

    line = ""
    for mode in modes:
        badge = f"[ {mode} ]"
        if len(line) + len(badge) + 1 > _terminal_width():
            print(line.rstrip())
            line = ""
        line += badge + " "

    if line.strip():
        print(line.rstrip())

    print()


def _print_section(title: str) -> None:
    print(title)
    print("-" * len(title))


def _print_menu_item(number: str, title: str, description: str = "") -> None:
    left = f"{number})"
    if description:
        print(f"  {left:<4} {title:<34} {description}")
    else:
        print(f"  {left:<4} {title}")


def _print_footer() -> None:
    print()
    print(_rule("-"))
    print(_center(APP_CREDIT))
    print()


def _prompt() -> str:
    return input("Select > ").strip().lower()


def _print_invalid_choice() -> None:
    print()
    print("Invalid selection.")
    print("Select 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, or 0.")


def _draw_main_menu() -> None:
    _apply_console_identity()
    clear_screen()
    _set_blue_screen()

    _print_header()
    _print_mode_badges()

    _print_section("File operations")
    _print_menu_item("1", "Decrypt file", "Decrypt one encrypted file")
    _print_menu_item("2", "Encrypt file", "Encrypt one local file")
    _print_menu_item("3", "Verify encrypted file", "Check key and integrity")
    print()

    _print_section("Asset folder batch")
    _print_menu_item("4", "Batch decrypt asset/encrypted", "Output to asset/decrypted")
    _print_menu_item("5", "Batch encrypt asset/plain", "Output to asset/encrypted")
    print()

    _print_section("Keys and information")
    _print_menu_item("6", "Generate Fernet key")
    _print_menu_item("7", "Generate AES-256 key")
    _print_menu_item("8", "Folder help")
    _print_menu_item("9", "Key help")
    _print_menu_item("10", "File naming rules")
    print()

    _print_section("Exit")
    _print_menu_item("0", "Exit")

    _print_footer()


def main() -> None:
    _apply_console_identity()
    ensure_directories()

    while True:
        _draw_main_menu()
        choice = _prompt()

        try:
            if choice == "1":
                decrypt_file()
                pause()
                continue

            if choice == "2":
                encrypt_file()
                pause()
                continue

            if choice == "3":
                verify_file()
                pause()
                continue

            if choice == "4":
                batch_decrypt_assets()
                pause()
                continue

            if choice == "5":
                batch_encrypt_assets()
                pause()
                continue

            if choice == "6":
                generate_fernet_key_file()
                pause()
                continue

            if choice == "7":
                generate_aes256_key_file()
                pause()
                continue

            if choice == "8":
                show_folder_help()
                pause()
                continue

            if choice == "9":
                show_key_help()
                pause()
                continue

            if choice == "10":
                show_naming_help()
                pause()
                continue

            if choice in {"0", "q", "quit", "exit"}:
                return

            _print_invalid_choice()
            pause()

        except KeyboardInterrupt:
            print()
            print("Cancelled.")
            pause()

        except Exception as e:
            print()
            print("ERROR")
            print(str(e))
            pause()


if __name__ == "__main__":
    main()
