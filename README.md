# Crypto Tool

A small local encryption/decryption utility for AnkiVoice asset packs and general local files.

## Supported Modes

- Legacy Fernet
- AES-256-GCM
- AES-256-CBC-HMAC-SHA256
- AES-256-CTR-HMAC-SHA256

## Folder Layout

```txt
asset/
  plain/
  encrypted/
  decrypted/
  output/
  keys/
```

Put source files in `asset/plain` for batch encryption.

Encrypted files are saved into `asset/encrypted`.

Decrypted files are saved into `asset/decrypted`.

Key files may be stored in `asset/keys`.

## Key Files

```txt
asset/keys/fernet.key
asset/keys/aes256.key
```

Legacy `key.txt` is still supported for old Fernet packs.

AES-256 keys may be written as:

- base64url 32-byte key
- 64-character hex key
- `pass:your-password`

Password mode uses Scrypt and stores a random salt in the encrypted file header.

## File Format

Legacy Fernet output remains compatible with old `.dpack` / `.lpack` style packs.

AES modes use the `UCT1` self-describing container format.

## Important

This tool does not crack encryption.

It only decrypts files when the correct key or password is available.

## Responsible Use

This utility was created for learning and practicing modern cryptography, file encryption, and local file management.

It is simply an encryption/decryption utility. It does not search your computer, recursively encrypt your drives, communicate with remote servers, or perform any behavior commonly associated with ransomware.

Please do **not** modify or misuse this project for ransomware, malicious encryption, unauthorized access, or any other illegal activity.

Yes, you could probably modify the source code to do things it was never designed to do—but don't. 
If you turn this project into malware, that's entirely your own responsibility, and you'll likely end up dealing with the legal consequences rather than learning cryptography.

Use this software responsibly and only on files that you own or have explicit permission to manage.
