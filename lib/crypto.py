# -*- coding: utf-8 -*-
"""Crypto: HMAC-SHA256 for config signing, secret key, password hashing.

- Secret key (secret.key): generated randomly at install time. Guard uses it
  to verify config signatures — if config is tampered, the signature won't match.
- Admin password: only the SHA-256 hash is stored (with salt), never plaintext.
"""
import hashlib
import hmac
import json
import os
import secrets

import lib.common as common


def generate_secret() -> bytes:
    return secrets.token_bytes(32)


def load_secret(path=None) -> bytes:
    """Read the secret key. If it doesn't exist, generate and write a new one."""
    path = path or common.SECRET_PATH
    try:
        with open(path, "rb") as f:
            key = f.read()
        if len(key) == 32:
            return key
    except FileNotFoundError:
        pass
    key = generate_secret()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(key)
    # Never leave the signing key readable by Everyone/Users: the moment the
    # key is readable the HMAC layer is defeated (C3). Restrict to SYSTEM +
    # Administrators-read immediately after creation.
    common.harden_file(path, admin_write=False)
    return key


def sign(data: dict, key: bytes) -> str:
    """Sign a config dict with HMAC-SHA256 (excluding 'signature' field)."""
    payload = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify(data: dict, key: bytes) -> bool:
    """Verify the HMAC signature of a config dict. False if missing/wrong."""
    sig = data.get("signature", "")
    if not isinstance(sig, str) or not sig:
        return False
    expected = sign({k: v for k, v in data.items() if k != "signature"}, key)
    return hmac.compare_digest(expected, sig)


def hash_password(password: str) -> str:
    """Hash admin password: 16-byte salt + SHA-256, hex format."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return "{}${}".format(salt.hex(), digest.hex())


def verify_password(password: str, stored: str) -> bool:
    """Compare plaintext password against stored hash."""
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


def _selftest():
    """Self-test: sign/verify + tamper detection + password hash."""
    key = generate_secret()
    data = {"remaining_seconds": 3600, "deadline_epoch": 0}
    signed = dict(data, signature=sign(data, key))
    assert verify(signed, key), "verify should pass"
    tampered = dict(signed, remaining_seconds=9999)
    assert not verify(tampered, key), "tampered config must fail"
    h = hash_password("password123")
    assert verify_password("password123", h)
    assert not verify_password("wrong", h)
    print("crypto self-test: OK")


if __name__ == "__main__":
    _selftest()
