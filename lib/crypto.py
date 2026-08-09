# -*- coding: utf-8 -*-
"""Mã hóa: HMAC-SHA256 cho config, khóa bí mật, hash password.

- Khóa bí mật (secret.key): sinh ngẫu nhiên lúc cài đặt. Guard dùng nó để xác
  thực chữ ký config — nếu config bị chỉnh sửa trái phép, chữ ký không khớp.
- Password admin: chỉ lưu hash SHA-256 (kèm muối), không lưu bản rõ.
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
    """Đọc khóa bí mật. Nếu chưa tồn tại, sinh mới và ghi ra."""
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
    return key


def sign(data: dict, key: bytes) -> str:
    """Ký dict config bằng HMAC-SHA256 (không gồm trường 'signature')."""
    payload = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def verify(data: dict, key: bytes) -> bool:
    """Kiểm tra chữ ký của dict config. False nếu thiếu/sai chữ ký."""
    sig = data.get("signature", "")
    if not isinstance(sig, str) or not sig:
        return False
    expected = sign({k: v for k, v in data.items() if k != "signature"}, key)
    return hmac.compare_digest(expected, sig)


def hash_password(password: str) -> str:
    """Băm password admin: salt 16 byte + SHA-256, định dạng hex."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return "{}${}".format(salt.hex(), digest.hex())


def verify_password(password: str, stored: str) -> bool:
    """So sánh password bản rõ với hash lưu trữ."""
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


def _selftest():
    """Chạy thử: sign/verify + phát hiện chỉnh sửa + password hash."""
    key = generate_secret()
    data = {"remaining_seconds": 3600, "deadline_epoch": 0}
    signed = dict(data, signature=sign(data, key))
    assert verify(signed, key), "verify should pass"
    tampered = dict(signed, remaining_seconds=9999)
    assert not verify(tampered, key), "tampered config must fail"
    h = hash_password("matkhau")
    assert verify_password("matkhau", h)
    assert not verify_password("sai", h)
    print("crypto self-test: OK")


if __name__ == "__main__":
    _selftest()
