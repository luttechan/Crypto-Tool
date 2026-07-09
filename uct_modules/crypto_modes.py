from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import (
    ALGORITHM_AES_CBC_HMAC,
    ALGORITHM_AES_CTR_HMAC,
    ALGORITHM_AES_GCM,
    ALGORITHM_FERNET,
    UCT_MAGIC,
)
from .keys import b64d, b64e, get_aes_key_for_decrypt, get_aes_key_for_encrypt, get_fernet_key


def canonical_header_bytes(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def make_container(header: dict, payload: bytes) -> bytes:
    header_line = b64e(canonical_header_bytes(header)).encode("ascii")
    return UCT_MAGIC + header_line + b"\n" + payload


def parse_container(data: bytes) -> tuple[dict, bytes] | None:
    if not data.startswith(UCT_MAGIC):
        return None

    rest = data[len(UCT_MAGIC):]

    try:
        header_line, payload = rest.split(b"\n", 1)
    except ValueError:
        raise ValueError("Invalid UCT1 container: missing header line.")

    try:
        header = json.loads(b64d(header_line).decode("utf-8"))
    except Exception as e:
        raise ValueError(f"Invalid UCT1 header: {e}")

    if header.get("format") != "UCT1":
        raise ValueError("Invalid UCT1 header: format mismatch.")

    return header, payload


def derive_enc_mac_keys(master_key: bytes, algorithm_name: str) -> tuple[bytes, bytes]:
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=None,
        info=("UniversalCryptoTool:" + algorithm_name).encode("utf-8"),
    ).derive(master_key)

    return material[:32], material[32:]


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def verify_hmac_sha256(key: bytes, data: bytes, expected: bytes) -> None:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    h.verify(expected)


def encrypt_fernet(data: bytes) -> bytes:
    key = get_fernet_key()
    return Fernet(key).encrypt(data)


def decrypt_fernet(data: bytes) -> bytes:
    key = get_fernet_key()

    try:
        return Fernet(key).decrypt(data)
    except InvalidToken:
        raise RuntimeError("Fernet decryption failed. The key is wrong or the file is damaged.")


def encrypt_aes_gcm(data: bytes, original_name: str) -> bytes:
    key, kdf_info = get_aes_key_for_encrypt()
    nonce = os.urandom(12)

    header = {
        "format": "UCT1",
        "algorithm": ALGORITHM_AES_GCM,
        "kdf": kdf_info["kdf"],
        "salt": kdf_info["salt"],
        "scrypt_n": kdf_info["scrypt_n"],
        "scrypt_r": kdf_info["scrypt_r"],
        "scrypt_p": kdf_info["scrypt_p"],
        "nonce": b64e(nonce),
        "original_name": original_name,
    }

    aad = canonical_header_bytes(header)
    payload = AESGCM(key).encrypt(nonce, data, aad)
    return make_container(header, payload)


def decrypt_aes_gcm(header: dict, payload: bytes) -> bytes:
    key = get_aes_key_for_decrypt(header)
    nonce = b64d(str(header.get("nonce", "")))
    aad = canonical_header_bytes(header)

    try:
        return AESGCM(key).decrypt(nonce, payload, aad)
    except Exception:
        raise RuntimeError("AES-256-GCM decryption failed. The key is wrong, the password is wrong, or the file was modified.")


def encrypt_aes_cbc_hmac(data: bytes, original_name: str) -> bytes:
    master_key, kdf_info = get_aes_key_for_encrypt()
    enc_key, mac_key = derive_enc_mac_keys(master_key, ALGORITHM_AES_CBC_HMAC)
    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()

    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    header = {
        "format": "UCT1",
        "algorithm": ALGORITHM_AES_CBC_HMAC,
        "kdf": kdf_info["kdf"],
        "salt": kdf_info["salt"],
        "scrypt_n": kdf_info["scrypt_n"],
        "scrypt_r": kdf_info["scrypt_r"],
        "scrypt_p": kdf_info["scrypt_p"],
        "iv": b64e(iv),
        "original_name": original_name,
    }

    mac = hmac_sha256(mac_key, canonical_header_bytes(header) + ciphertext)
    return make_container(header, ciphertext + mac)


def decrypt_aes_cbc_hmac(header: dict, payload: bytes) -> bytes:
    if len(payload) < 32:
        raise RuntimeError("Invalid AES-CBC-HMAC payload.")

    master_key = get_aes_key_for_decrypt(header)
    enc_key, mac_key = derive_enc_mac_keys(master_key, ALGORITHM_AES_CBC_HMAC)

    ciphertext = payload[:-32]
    mac = payload[-32:]

    try:
        verify_hmac_sha256(mac_key, canonical_header_bytes(header) + ciphertext, mac)
    except InvalidSignature:
        raise RuntimeError("AES-CBC-HMAC verification failed. The key is wrong or the file was modified.")

    iv = b64d(str(header.get("iv", "")))
    cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    try:
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        raise RuntimeError("AES-CBC-HMAC padding failed. The file is damaged.")


def encrypt_aes_ctr_hmac(data: bytes, original_name: str) -> bytes:
    master_key, kdf_info = get_aes_key_for_encrypt()
    enc_key, mac_key = derive_enc_mac_keys(master_key, ALGORITHM_AES_CTR_HMAC)
    nonce = os.urandom(16)

    cipher = Cipher(algorithms.AES(enc_key), modes.CTR(nonce))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(data) + encryptor.finalize()

    header = {
        "format": "UCT1",
        "algorithm": ALGORITHM_AES_CTR_HMAC,
        "kdf": kdf_info["kdf"],
        "salt": kdf_info["salt"],
        "scrypt_n": kdf_info["scrypt_n"],
        "scrypt_r": kdf_info["scrypt_r"],
        "scrypt_p": kdf_info["scrypt_p"],
        "nonce": b64e(nonce),
        "original_name": original_name,
    }

    mac = hmac_sha256(mac_key, canonical_header_bytes(header) + ciphertext)
    return make_container(header, ciphertext + mac)


def decrypt_aes_ctr_hmac(header: dict, payload: bytes) -> bytes:
    if len(payload) < 32:
        raise RuntimeError("Invalid AES-CTR-HMAC payload.")

    master_key = get_aes_key_for_decrypt(header)
    enc_key, mac_key = derive_enc_mac_keys(master_key, ALGORITHM_AES_CTR_HMAC)

    ciphertext = payload[:-32]
    mac = payload[-32:]

    try:
        verify_hmac_sha256(mac_key, canonical_header_bytes(header) + ciphertext, mac)
    except InvalidSignature:
        raise RuntimeError("AES-CTR-HMAC verification failed. The key is wrong or the file was modified.")

    nonce = b64d(str(header.get("nonce", "")))
    cipher = Cipher(algorithms.AES(enc_key), modes.CTR(nonce))
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def encrypt_bytes(data: bytes, algorithm_name: str, original_name: str) -> bytes:
    if algorithm_name == ALGORITHM_FERNET:
        return encrypt_fernet(data)

    if algorithm_name == ALGORITHM_AES_GCM:
        return encrypt_aes_gcm(data, original_name)

    if algorithm_name == ALGORITHM_AES_CBC_HMAC:
        return encrypt_aes_cbc_hmac(data, original_name)

    if algorithm_name == ALGORITHM_AES_CTR_HMAC:
        return encrypt_aes_ctr_hmac(data, original_name)

    raise ValueError(f"Unsupported algorithm: {algorithm_name}")


def decrypt_bytes(data: bytes) -> tuple[bytes, dict | None]:
    parsed = parse_container(data)

    if parsed is None:
        return decrypt_fernet(data), None

    header, payload = parsed
    algorithm_name = header.get("algorithm")

    if algorithm_name == ALGORITHM_AES_GCM:
        return decrypt_aes_gcm(header, payload), header

    if algorithm_name == ALGORITHM_AES_CBC_HMAC:
        return decrypt_aes_cbc_hmac(header, payload), header

    if algorithm_name == ALGORITHM_AES_CTR_HMAC:
        return decrypt_aes_ctr_hmac(header, payload), header

    raise ValueError(f"Unsupported encrypted algorithm: {algorithm_name}")


def identify_algorithm(data: bytes) -> str:
    parsed = parse_container(data)

    if parsed is None:
        return ALGORITHM_FERNET

    header, _payload = parsed
    return str(header.get("algorithm", "unknown"))
