"""
Shield Guard — Security & Concurrency Engine (`security.py`)
1. Standard AES-256-GCM (PBKDF2-HMAC-SHA256 key derivation, 100k iterations) via `cryptography`
   for sessions, 2FA passwords, Gmail app passwords, and proxy credentials at rest
   (with backward-compatible ENCv1 decryption).
2. Per-Session `asyncio.Lock` Registry (`get_session_lock`) to prevent `AuthKeyDuplicatedError`.
"""
import asyncio
import base64
import hashlib
import hmac
import os
from typing import Dict, Optional

from config import ENCRYPTION_KEY

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    AESGCM = None

ENC_PREFIX_V1 = "ENCv1:"
ENC_PREFIX_V2 = "ENCv2:"


class AES256Cipher:
    def __init__(self, secret: Optional[str] = None) -> None:
        raw = (secret or ENCRYPTION_KEY or "shield-guard-secret").encode("utf-8")
        # V2 standard AES-256-GCM key (100,000 PBKDF2-HMAC-SHA256 iterations)
        self._v2_key = hashlib.pbkdf2_hmac(
            "sha256", raw, b"shield-guard-aes256-gcm-v2", 100_000, dklen=32
        )
        self._aesgcm = AESGCM(self._v2_key) if AESGCM is not None else None

        # V1 legacy keys (kept strictly for backward-compatible decryption)
        derived_v1 = hashlib.pbkdf2_hmac(
            "sha256", raw, b"shield-guard-aes256-salt", 10_000, dklen=64
        )
        self._v1_enc_key = derived_v1[:32]
        self._v1_mac_key = derived_v1[32:]

    def _v1_stream(self, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        ctr = 0
        while len(out) < length:
            out.extend(
                hashlib.sha256(self._v1_enc_key + nonce + ctr.to_bytes(4, "big")).digest()
            )
            ctr += 1
        return bytes(out[:length])

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        if plaintext.startswith((ENC_PREFIX_V2, ENC_PREFIX_V1)):
            return plaintext
        raw = plaintext.encode("utf-8")
        if self._aesgcm is not None:
            nonce = os.urandom(12)
            ct = self._aesgcm.encrypt(nonce, raw, None)
            return ENC_PREFIX_V2 + base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        # Fallback if cryptography is unavailable in an offline environment
        nonce = os.urandom(16)
        ks = self._v1_stream(nonce, len(raw))
        ct = bytes(a ^ b for a, b in zip(raw, ks))
        mac = hmac.new(self._v1_mac_key, nonce + ct, hashlib.sha256).digest()[:16]
        return ENC_PREFIX_V1 + base64.urlsafe_b64encode(nonce + mac + ct).decode("ascii")

    def decrypt(self, token: str) -> str:
        if not token:
            return ""
        if token.startswith(ENC_PREFIX_V2):
            if self._aesgcm is None:
                raise RuntimeError("cryptography package is required to decrypt ENCv2 data")
            b64 = token[len(ENC_PREFIX_V2):]
            pad = "=" * (-len(b64) % 4)
            blob = base64.urlsafe_b64decode(b64 + pad)
            if len(blob) < 28:
                raise ValueError("Corrupted ENCv2 encrypted data")
            nonce, ct = blob[:12], blob[12:]
            return self._aesgcm.decrypt(nonce, ct, None).decode("utf-8")

        if token.startswith(ENC_PREFIX_V1):
            b64 = token[len(ENC_PREFIX_V1):]
            pad = "=" * (-len(b64) % 4)
            blob = base64.urlsafe_b64decode(b64 + pad)
            if len(blob) < 32:
                raise ValueError("Corrupted ENCv1 encrypted data")
            nonce, mac, ct = blob[:16], blob[16:32], blob[32:]
            exp_mac = hmac.new(self._v1_mac_key, nonce + ct, hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(mac, exp_mac):
                raise ValueError("Encryption HMAC mismatch")
            ks = self._v1_stream(nonce, len(ct))
            return bytes(a ^ b for a, b in zip(ct, ks)).decode("utf-8")

        return token


CIPHER = AES256Cipher()
_SESSION_LOCKS: Dict[str, asyncio.Lock] = {}


def get_session_lock(session_string: str) -> asyncio.Lock:
    """Guarantees two tasks never connect to the same Telegram session simultaneously."""
    key = hashlib.sha256((session_string or "empty").encode("utf-8")).hexdigest()[:24]
    if key not in _SESSION_LOCKS:
        _SESSION_LOCKS[key] = asyncio.Lock()
    return _SESSION_LOCKS[key]


def prune_session_lock(session_string: str) -> None:
    """Removes a session lock entry when an account is deleted to prevent memory growth."""
    key = hashlib.sha256((session_string or "empty").encode("utf-8")).hexdigest()[:24]
    lock = _SESSION_LOCKS.get(key)
    if lock and not lock.locked():
        _SESSION_LOCKS.pop(key, None)
