"""敏感字段加密（雨课堂 sessionid 落盘前必须加密）。

密钥来源优先级：
  1) 环境变量 YKT_SECRET（base64 urlsafe 的 32 字节 Fernet key）
  2) 文件 /data/.secret（首次启动自动生成，权限 600）
密文格式：enc1:<fernet token>，旧明文数据读的时候自动兼容。
"""
from __future__ import annotations

import logging
import os

from cryptography.fernet import Fernet, InvalidToken

log = logging.getLogger("ykt.crypto")

SECRET_FILE = os.environ.get("YKT_SECRET_FILE", "/data/.secret")
PREFIX = "enc1:"


def _load_key() -> bytes:
    env = (os.environ.get("YKT_SECRET") or "").strip()
    if env:
        try:
            Fernet(env.encode())
            return env.encode()
        except Exception as e:
            log.error("YKT_SECRET 不是合法的 Fernet key：%s", e)

    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "rb") as f:
            key = f.read().strip()
        try:
            Fernet(key)
            return key
        except Exception as e:
            log.error("密钥文件损坏（%s），将重新生成 —— 注意：旧密文将无法解密", e)

    key = Fernet.generate_key()
    d = os.path.dirname(SECRET_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    log.info("已生成新的加密密钥：%s（请备份，丢了所有会话都解不开）", SECRET_FILE)
    return key


_fernet: Fernet | None = None


def _f() -> Fernet:
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_load_key())
    return _fernet


def enc(plain: str | None) -> str:
    if not plain:
        return ""
    if plain.startswith(PREFIX):
        return plain
    return PREFIX + _f().encrypt(plain.encode()).decode()


def dec(cipher: str | None) -> str:
    if not cipher:
        return ""
    if not cipher.startswith(PREFIX):
        return cipher  # 兼容历史明文
    try:
        return _f().decrypt(cipher[len(PREFIX):].encode()).decode()
    except InvalidToken:
        log.warning("密文解密失败（密钥可能变过）")
        return ""
