import struct
import hashlib
"""
Shield Guard — MTProto Account & Session Engine (`mtproto_engine.py`)
- Per-session `asyncio.Lock` (`get_session_lock`) to prevent `AuthKeyDuplicatedError`
- Multi-country Phone + OTP + 2FA Login (+91, +1, +7, +44, +62, +880, +98, etc.) with Resend OTP
- Zero-Touch Offline Bulk .zip (.session + .json pairing), Single .session (Telethon & Pyrogram SQLite),
  and StringSession / 512-char Hex Key import
- Export back as StringSession, 512-char Hex Key, and downloadable .zip (.session + .json)
- 1-Device Clean Splitter (separating Clean 1-Device vs 24h-Locked accounts)
- Instant OTP Fetcher from 777000 + Linked Email
- Active Device Session Manager (View All Details, Logout/Kick 1, Whitelist 1, Logout All Others)
- Complete 2FA Control (1-Tap Predefined, Set New, Change, Remove, Auto-Reset Forgotten via Email)
- 1-Tap Temp-Mail (GrabMail + 1secmail) & Multi-Gmail Auto-Bind + Auto-Verify
"""
import asyncio
import datetime
import io
import json
import os
import re
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

from telethon import TelegramClient, functions, types, errors
from telethon.sessions import StringSession, SQLiteSession
from telethon.crypto import AuthKey

from config import API_ID, API_HASH, SESSIONS_TEMP_DIR, DEFAULT_PREDEFINED_2FA, get_brand_name
from security import get_session_lock
from device_profiles import (
    DC_ADDRESS_MAP,
    OFFICIAL_CLIENT_PROFILES,
    normalize_phone_number,
    detect_account_creation_year,
    build_preserved_fingerprint,
    pack_telethon_string,
    unpack_any_session_string,
    to_hex_auth_key,
    parse_json_descriptor,
    is_authorization_whitelisted,
)
from email_engine import TempMailEngine, GmailImapEngine
from proxy_manager import build_telethon_proxy_arg

OTP_REGEX = re.compile(
    r"(?:login\s*code|कोड|код\s*для\s*входа|code\s*is|code)[\s:：\-*`]*([0-9]{5,6})\b",
    re.IGNORECASE,
)
FALLBACK_5DIGIT_REGEX = re.compile(r"\b([0-9]{5})\b")


def extract_otp_from_text(text: str) -> Optional[str]:
    if not text:
        return None
    m = OTP_REGEX.search(text) or FALLBACK_5DIGIT_REGEX.search(text)
    return m.group(1) if m else None


def explain_session_terminate_error(exc: Exception) -> Tuple[str, str]:
    """
    Translates a Telegram MTProto ResetAuthorization exception into:
      (short_code, detailed_user_friendly_reason)
    so the owner always knows the exact reason if Telegram blocks kicking a device.
    """
    raw = f"{type(exc).__name__}: {str(exc)}".strip()
    up = raw.upper()
    if "FRESH_RESET_AUTHORISATION_FORBIDDEN" in up or "FRESH_RESET_AUTHORIZATION_FORBIDDEN" in up or "FRESHRESET" in up:
        return (
            "24H_NEW_SESSION_LOCK (FRESH_RESET_AUTHORISATION_FORBIDDEN)",
            "⏳ Telegram 24-Hour Security Rule: Current bot session is less than 24 hours old, "
            "so Telegram blocks kicking older devices until 24 hours complete. "
            f"{get_brand_name()} has automatically scheduled this device for auto-kick & 2FA lockdown after 24 hours!",
        )
    if "HASH_INVALID" in up:
        return (
            "HASH_INVALID (Already Logged Out)",
            "ℹ️ This device has already been logged out or its session hash changed.",
        )
    if any(k in up for k in ("AUTH_KEY_UNREGISTERED", "SESSION_REVOKED", "USER_DEACTIVATED")):
        return (
            "SESSION_REVOKED",
            "❌ This account's bot session was revoked or deactivated.",
        )
    if "FLOOD" in up:
        wait_s = getattr(exc, "seconds", None) or "a few"
        return (
            f"FLOOD_WAIT ({wait_s}s)",
            f"⏳ Telegram rate-limit wait ({wait_s}s). Please retry shortly.",
        )
    return (type(exc).__name__, f"⚠️ Telegram rejected termination ({raw[:80]}).")


def build_telethon_client_from_record(
    acc_record: Dict[str, Any],
    receive_updates: bool = False,
    proxy_dict: Optional[Dict[str, Any]] = None,
) -> TelegramClient:
    """Constructs a Telethon client preserving the account's exact stored device fingerprint."""
    fp = acc_record.get("fingerprint") or build_preserved_fingerprint(
        acc_record.get("phone", "+10000000000"),
        json_meta=acc_record.get("raw_json_meta"),
    )
    session_str = acc_record["session_string"]
    proxy_arg = build_telethon_proxy_arg(proxy_dict or acc_record.get("assigned_proxy"))
    return TelegramClient(
        StringSession(session_str),
        int(fp.get("api_id") or API_ID),
        str(fp.get("api_hash") or API_HASH),
        device_model=str(fp.get("device_model", "Samsung SM-S928B")),
        system_version=str(fp.get("system_version", "SDK 34")),
        app_version=str(fp.get("app_version", "11.4.2 (5391)")),
        lang_code=str(fp.get("lang_code", "en")),
        system_lang_code=str(fp.get("system_lang_code", "en-US")),
        receive_updates=receive_updates,
        connection_retries=2,
        retry_delay=1,
        timeout=15,
        proxy=proxy_arg,
    )


# ─── Session String / Hex / SQLite Conversion Helpers ────────────────────────
def convert_hex_or_string_to_telethon_session(raw_input: str, dc_id: int = 2) -> Optional[str]:
    """
    Accepts:
    1) `Hex:DC` or `Hex|DC` (512-char hex + :1..5) and `DC:Hex`
    2) Raw 512-char Hex AuthKey (defaults to DC2)
    3) Standard Telethon StringSession (starts with '1')
    4) Pyrogram / Hydrogram StringSession (271-byte v2 or 267-byte v1 urlsafe base64)
    Returns a valid Telethon StringSession string or None.
    """
    text = (raw_input or "").strip().strip("'\"\n\r\t ")
    if not text:
        return None

    # Explicit Hex:DC / Hex|DC support (e.g. `<512-hex>:5`)
    if ":" in text or "|" in text:
        sep = ":" if ":" in text else "|"
        left, right = text.rsplit(sep, 1)
        l_hex = re.sub(r"[^0-9a-fA-F]", "", left)
        r_dc = right.strip()
        if len(l_hex) == 512 and r_dc.isdigit() and 1 <= int(r_dc) <= 5:
            return pack_telethon_string(int(r_dc), bytes.fromhex(l_hex))
        r_hex = re.sub(r"[^0-9a-fA-F]", "", right)
        l_dc = left.strip()
        if len(r_hex) == 512 and l_dc.isdigit() and 1 <= int(l_dc) <= 5:
            return pack_telethon_string(int(l_dc), bytes.fromhex(r_hex))

    try:
        u_dc, ip_s, port, ak = unpack_any_session_string(text)
        return pack_telethon_string(u_dc, ak, ip_s, port)
    except Exception:
        pass

    # Fallback: try direct Telethon StringSession
    if text.startswith("1") and len(text) > 200:
        try:
            s = StringSession(text)
            if s.auth_key and len(s.auth_key.key) == 256:
                return text
        except Exception:
            pass
    return None


def extract_session_info_from_sqlite_bytes(raw_bytes: bytes) -> Dict[str, Any]:
    """
    Zero-Touch Offline SQLite / Text Session Parser:
    Reads a `.session` SQLite binary (supports both Telethon SQLite and Pyrogram/Hydrogram SQLite)
    or text session string and returns `{"session_string": ..., "user_id": ..., "dc_id": ...}`
    without opening any network connection!
    """
    if not raw_bytes:
        return {}
    if not raw_bytes.startswith(b"SQLite format 3"):
        txt = raw_bytes.decode("utf-8", errors="ignore").strip()
        sess = convert_hex_or_string_to_telethon_session(txt)
        return {"session_string": sess, "user_id": None} if sess else {}

    with tempfile.NamedTemporaryFile(dir=SESSIONS_TEMP_DIR, suffix=".session", delete=False) as tf:
        tf.write(raw_bytes)
        tmp_path = tf.name

    try:
        conn = sqlite3.connect(tmp_path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0] for r in cur.fetchall()}
        if "sessions" not in tables:
            conn.close()
            return {}

        cur.execute("SELECT * FROM sessions")
        rows = cur.fetchall()
        cols = [d[0].lower() for d in (cur.description or [])]
        conn.close()

        for r in rows:
            row_dict = dict(zip(cols, r))
            ak = row_dict.get("auth_key")
            if isinstance(ak, memoryview):
                ak = ak.tobytes()
            elif isinstance(ak, str):
                ak = ak.encode("latin1")
            if ak and len(ak) == 256:
                dc_id = int(row_dict.get("dc_id") or 2)
                if dc_id not in DC_ADDRESS_MAP:
                    dc_id = 2
                def_ip, def_port = DC_ADDRESS_MAP[dc_id]
                srv = str(row_dict.get("server_address") or def_ip)
                port = int(row_dict.get("port") or def_port)
                uid_val = row_dict.get("user_id")
                uid = int(uid_val) if uid_val and str(uid_val).isdigit() and int(uid_val) > 0 else None
                sess_str = pack_telethon_string(dc_id, bytes(ak), srv, port)
                return {"session_string": sess_str, "user_id": uid, "dc_id": dc_id}
    except Exception:
        pass
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
    return {}


def extract_session_string_from_sqlite_file(file_path: str) -> Optional[str]:
    try:
        raw = Path(file_path).read_bytes()
        info = extract_session_info_from_sqlite_bytes(raw)
        return info.get("session_string")
    except Exception:
        return None


# ─── Multi-Country Phone + OTP + 2FA Interactive Login Manager ───────────────
class PhoneLoginManager:
    """
    Manages interactive Phone + OTP + 2FA login flows across all countries (+91, +1, +7, +44,
    +62, +880, +98, etc.).
    Uses Official Desktop Profile (2040) first so Telegram delivers instant in-app OTP (777000)
    without mobile Firebase/APNs push blocks, and rotates across Official Android/iOS profiles
    on Resend OTP!
    """

    FLOW_TTL_SECONDS = 600  # Auto-disconnect abandoned login flows after 10 minutes

    def __init__(self) -> None:
        self._active_flows: Dict[int, Dict[str, Any]] = {}

    async def _cleanup_stale_flows(self) -> None:
        now = int(time.time())
        stale_uids = [
            uid for uid, fl in list(self._active_flows.items())
            if (now - int(fl.get("created_at", 0))) > self.FLOW_TTL_SECONDS
        ]
        for uid in stale_uids:
            await self.cancel_flow(uid)

    async def cancel_flow(self, user_id: int) -> None:
        flow = self._active_flows.pop(user_id, None)
        if flow and flow.get("client"):
            try:
                await flow["client"].disconnect()
            except Exception:
                pass

    async def start_phone_login(self, user_id: int, raw_phone: str) -> Tuple[bool, str, Dict[str, Any]]:
        await self._cleanup_stale_flows()
        await self.cancel_flow(user_id)
        phone, country_meta = normalize_phone_number(raw_phone)
        if not phone:
            return (
                False,
                "❌ Invalid phone number format. Please include country code (e.g. +919876543210, +12345678900).",
                {},
            )

        last_err = ""
        for route_idx in range(len(OFFICIAL_CLIENT_PROFILES)):
            fp = build_preserved_fingerprint(
                phone,
                route_index=route_idx,
                custom_api_id=API_ID if route_idx == 0 else None,
                custom_api_hash=API_HASH if route_idx == 0 else None,
            )
            client = TelegramClient(
                StringSession(),
                fp["api_id"],
                fp["api_hash"],
                device_model=fp["device_model"],
                system_version=fp["system_version"],
                app_version=fp["app_version"],
                lang_code=fp["lang_code"],
                system_lang_code=fp["system_lang_code"],
                receive_updates=False,
            )
            try:
                await asyncio.wait_for(client.connect(), timeout=15)
                sent = await client.send_code_request(phone)
                delivery_type = type(getattr(sent, "type", None)).__name__.replace("SentCodeType", "")
                self._active_flows[user_id] = {
                    "phone": phone,
                    "country_meta": country_meta,
                    "fingerprint": fp,
                    "client": client,
                    "phone_code_hash": sent.phone_code_hash,
                    "route_index": route_idx,
                    "delivery_type": delivery_type or "Telegram App / SMS",
                    "created_at": int(time.time()),
                }
                return (
                    True,
                    f"📲 OTP sent to {country_meta.get('flag', '🌍')} <code>{phone}</code> ({country_meta.get('country', 'International')}) via <b>{delivery_type or 'Telegram App / SMS'}</b>.",
                    self._active_flows[user_id],
                )
            except errors.PhoneNumberInvalidError:
                await client.disconnect()
                return False, "❌ This phone number is invalid on Telegram. Please check the digits.", {}
            except errors.PhoneNumberBannedError:
                await client.disconnect()
                return False, "🚫 This phone number is currently banned by Telegram.", {}
            except errors.FloodWaitError as e:
                await client.disconnect()
                return False, f"⏳ Telegram rate limit on this number. Please wait {e.seconds}s and try again.", {}
            except Exception as e:
                last_err = str(e)
                try:
                    await client.disconnect()
                except Exception:
                    pass
                continue

        return False, f"⚠️ Could not send OTP right now ({last_err[:60]}). Please try again.", {}

    async def resend_otp(self, user_id: int) -> Tuple[bool, str]:
        flow = self._active_flows.get(user_id)
        if not flow or not flow.get("client"):
            return False, "⚠️ Your login session expired. Please tap Phone Login again."

        client: TelegramClient = flow["client"]
        phone: str = flow["phone"]
        phone_code_hash: str = flow["phone_code_hash"]

        try:
            resent = await client(
                functions.auth.ResendCodeRequest(
                    phone_number=phone,
                    phone_code_hash=phone_code_hash,
                )
            )
            flow["phone_code_hash"] = resent.phone_code_hash
            delivery_type = type(getattr(resent, "type", None)).__name__.replace("SentCodeType", "")
            flow["delivery_type"] = delivery_type or "SMS / Call"
            return True, f"🔄 OTP resent to <code>{phone}</code> via <b>{flow['delivery_type']}</b>!"
        except Exception:
            next_idx = (flow.get("route_index", 0) + 1) % len(OFFICIAL_CLIENT_PROFILES)
            try:
                await client(functions.auth.CancelCodeRequest(phone_number=phone, phone_code_hash=phone_code_hash))
            except Exception:
                pass
            try:
                await client.disconnect()
            except Exception:
                pass
            fp = build_preserved_fingerprint(phone, route_index=next_idx)
            new_client = TelegramClient(
                StringSession(),
                fp["api_id"],
                fp["api_hash"],
                device_model=fp["device_model"],
                system_version=fp["system_version"],
                app_version=fp["app_version"],
                lang_code=fp["lang_code"],
                system_lang_code=fp["system_lang_code"],
                receive_updates=False,
            )
            try:
                await asyncio.wait_for(new_client.connect(), timeout=15)
                sent = await new_client.send_code_request(phone)
                flow["client"] = new_client
                flow["fingerprint"] = fp
                flow["phone_code_hash"] = sent.phone_code_hash
                flow["route_index"] = next_idx
                delivery_type = type(getattr(sent, "type", None)).__name__.replace("SentCodeType", "")
                return True, f"🔄 Fresh OTP sent via alternate route (<b>{delivery_type or 'App/SMS'}</b>)!"
            except Exception as e2:
                return False, f"⚠️ Could not resend OTP right now ({str(e2)[:50]})."

    async def submit_otp(self, user_id: int, raw_otp: str) -> Tuple[str, str, Optional[Dict[str, Any]]]:
        flow = self._active_flows.get(user_id)
        if not flow or not flow.get("client"):
            return "EXPIRED", "⚠️ Login session expired. Please start Phone Login again.", None

        otp_digits = re.sub(r"\D", "", raw_otp or "")
        if not (4 <= len(otp_digits) <= 6):
            return "RETRY", "❌ Please send the 5-digit OTP code (you can add spaces like <code>1 2 3 4 5</code>).", None

        client: TelegramClient = flow["client"]
        phone: str = flow["phone"]
        try:
            user = await client.sign_in(
                phone=phone,
                code=otp_digits,
                phone_code_hash=flow["phone_code_hash"],
            )
            record = await self._finalize_account_record(user_id, client, user, flow["fingerprint"], "")
            await self.cancel_flow(user_id)
            return "SUCCESS", "✅ Account logged in and protected!", record
        except errors.SessionPasswordNeededError:
            return "NEED_2FA", "🔐 2FA Cloud Password is enabled on this account. Please send your 2FA password:", None
        except errors.PhoneCodeInvalidError:
            return "RETRY", "❌ Invalid OTP code. Please check the digits and try again.", None
        except errors.PhoneCodeExpiredError:
            return "RETRY", "⏳ OTP code expired. Tap '🔄 Resend OTP' below to get a new code.", None
        except Exception as e:
            return "RETRY", f"⚠️ Verification failed: {str(e)[:60]}", None

    async def submit_2fa_password(
        self, user_id: int, password: str
    ) -> Tuple[str, str, Optional[Dict[str, Any]]]:
        flow = self._active_flows.get(user_id)
        if not flow or not flow.get("client"):
            return "EXPIRED", "⚠️ Login session expired. Please start Phone Login again.", None

        client: TelegramClient = flow["client"]
        try:
            user = await client.sign_in(password=password.strip())
            record = await self._finalize_account_record(
                user_id, client, user, flow["fingerprint"], password.strip()
            )
            await self.cancel_flow(user_id)
            return "SUCCESS", "✅ 2FA verified! Account logged in and protected.", record
        except errors.PasswordHashInvalidError:
            return "RETRY", "❌ Incorrect 2FA password. Please try again.", None
        except Exception as e:
            return "RETRY", f"⚠️ Could not verify 2FA password: {str(e)[:60]}", None

    async def _finalize_account_record(
        self,
        owner_id: int,
        client: TelegramClient,
        me: Any,
        fingerprint: Dict[str, Any],
        known_2fa: str,
    ) -> Dict[str, Any]:
        session_str = client.session.save()
        raw_ph = getattr(me, "phone", None) or ""
        phone_e164, country_meta = normalize_phone_number(f"+{raw_ph}" if raw_ph else "")
        uid = int(getattr(me, "id", 0))
        creation_year = detect_account_creation_year(uid)
        now = int(time.time())
        return {
            "account_id": str(uid or phone_e164 or int(time.time() * 1000)),
            "owner_id": int(owner_id),
            "user_id": uid,
            "phone": phone_e164 or (f"+{raw_ph}" if raw_ph else f"ID:{uid}"),
            "country_flag": country_meta.get("flag", "🌍"),
            "country_name": country_meta.get("country", "International"),
            "first_name": getattr(me, "first_name", "") or "Telegram User",
            "last_name": getattr(me, "last_name", "") or "",
            "username": getattr(me, "username", "") or "",
            "creation_year": creation_year,
            "session_string": session_str,
            "fingerprint": fingerprint,
            "two_fa_password": known_2fa,
            "guard_enabled": True,
            "scheduled_24h_at": now + 24 * 3600 + 60,
            "scheduled_24h_reason": "New Session 24h Auto-Kick & Predefined 2FA Lockdown",
        }


phone_login_manager = PhoneLoginManager()


# ─── Zero-Touch Offline + Live Session / Bulk ZIP Import & Export Engine ─────
async def validate_and_build_account_record(
    owner_id: int,
    session_str: str,
    json_meta: Optional[Dict[str, Any]] = None,
    offline_first: bool = False,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Builds a complete account record from a session string + optional companion `.json`.
    - When `offline_first=True` and `json_meta` already supplies `phone` + `user_id` (Zero-Touch
      mode from `account_protector.py` & `anti_freeze.py`), constructs the record offline
      immediately without burst-connecting to Telegram!
    - Otherwise connects briefly under `get_session_lock(session_str)` to verify authorization,
      fetch `get_me()`, and detect creation year.
    """
    meta = json_meta if isinstance(json_meta, dict) else {}
    hint_phone = str(meta.get("phone") or "")
    hint_uid = int(meta.get("user_id") or 0)
    fp = build_preserved_fingerprint(hint_phone or "+10000000000", json_meta=meta)

    if offline_first and hint_phone and hint_uid > 0:
        phone_e164, country_meta = normalize_phone_number(hint_phone)
        creation_year = detect_account_creation_year(hint_uid)
        known_2fa = str(meta.get("two_fa_password") or "")
        record = {
            "account_id": str(hint_uid),
            "owner_id": int(owner_id),
            "user_id": hint_uid,
            "phone": phone_e164 or hint_phone,
            "country_flag": country_meta.get("flag", "🌍"),
            "country_name": country_meta.get("country", "International"),
            "first_name": meta.get("first_name") or "Telegram User",
            "last_name": meta.get("last_name") or "",
            "username": meta.get("username") or "",
            "creation_year": creation_year,
            "session_string": session_str,
            "fingerprint": fp,
            "raw_json_meta": meta,
            "two_fa_password": known_2fa,
            "guard_enabled": True,
        }
        return True, "Authorized (Zero-Touch Offline)", record

    async with get_session_lock(session_str):
        client = TelegramClient(
            StringSession(session_str),
            fp["api_id"],
            fp["api_hash"],
            device_model=fp["device_model"],
            system_version=fp["system_version"],
            app_version=fp["app_version"],
            lang_code=fp["lang_code"],
            system_lang_code=fp["system_lang_code"],
            receive_updates=False,
        )
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            if not await client.is_user_authorized():
                await client.disconnect()
                return False, "Session is unauthorized or revoked.", None

            me = await client.get_me()
            await client.disconnect()

            raw_phone = getattr(me, "phone", None) or hint_phone
            phone_e164, country_meta = normalize_phone_number(
                f"+{raw_phone}" if raw_phone and not str(raw_phone).startswith("+") else str(raw_phone or "")
            )
            uid = int(getattr(me, "id", 0) or hint_uid or 0)
            creation_year = detect_account_creation_year(uid)
            known_2fa = str(meta.get("two_fa_password") or "")

            if not fp.get("preserved_from_json") and phone_e164:
                fp["lang_code"] = country_meta.get("lang_code", "en")
                fp["system_lang_code"] = country_meta.get("system_lang_code", "en-US")

            record = {
                "account_id": str(uid or phone_e164),
                "owner_id": int(owner_id),
                "user_id": uid,
                "phone": phone_e164 or f"ID:{uid}",
                "country_flag": country_meta.get("flag", "🌍"),
                "country_name": country_meta.get("country", "International"),
                "first_name": getattr(me, "first_name", "") or meta.get("first_name") or "Telegram User",
                "last_name": getattr(me, "last_name", "") or meta.get("last_name") or "",
                "username": getattr(me, "username", "") or meta.get("username") or "",
                "creation_year": creation_year,
                "session_string": session_str,
                "fingerprint": fp,
                "raw_json_meta": meta,
                "two_fa_password": known_2fa,
                "guard_enabled": True,
            }
            return True, "Authorized", record
        except Exception as e:
            try:
                await client.disconnect()
            except Exception:
                pass
            return False, str(e)[:80], None



# ─── Native Pure-Python 64-Bit Telegram Desktop `tdata` Decoder ──────────────
def _tdf_prepare_aes(auth_key: bytes, msg_key: bytes) -> Tuple[bytes, bytes]:
    sha1_a = hashlib.sha1(msg_key + auth_key[8:40]).digest()
    sha1_b = hashlib.sha1(auth_key[40:56] + msg_key + auth_key[56:72]).digest()
    sha1_c = hashlib.sha1(auth_key[72:104] + msg_key).digest()
    sha1_d = hashlib.sha1(msg_key + auth_key[104:136]).digest()
    aes_key = sha1_a[0:8] + sha1_b[8:20] + sha1_c[4:16]
    aes_iv = sha1_a[8:20] + sha1_b[0:8] + sha1_c[16:20] + sha1_d[0:8]
    return aes_key, aes_iv


def _tdf_decrypt_local(encrypted: bytes, key: bytes) -> Optional[bytes]:
    if len(encrypted) < 32 or (len(encrypted) - 16) % 16 != 0:
        return None
    from telethon.crypto.aes import AES
    msg_key = encrypted[:16]
    ak, aiv = _tdf_prepare_aes(key, msg_key)
    decrypted = AES.decrypt_ige(encrypted[16:], ak, aiv)
    if len(decrypted) < 4:
        return None
    dlen = struct.unpack("<I", decrypted[:4])[0]
    if dlen < 4 or dlen > len(decrypted):
        return None
    if hashlib.sha1(decrypted).digest()[:16] != msg_key and hashlib.sha1(decrypted[:dlen]).digest()[:16] != msg_key:
        return None
    return decrypted[4:dlen]


def _tdf_read_qba(buf: bytes, off: int) -> Tuple[bytes, int]:
    if off + 4 > len(buf):
        raise ValueError("EOF")
    ln = struct.unpack(">I", buf[off : off + 4])[0]
    off += 4
    if ln == 0xFFFFFFFF:
        return b"", off
    if off + ln > len(buf):
        raise ValueError("Truncated")
    return buf[off : off + ln], off + ln


def extract_tdata_sessions_from_map(files_map: Dict[str, bytes]) -> List[Tuple[str, int, int]]:
    """
    Decodes a Telegram Desktop `tdata` directory map (`{basename: bytes}`).
    Returns list of `(telethon_session_string, dc_id, user_id)`.
    """
    kd = files_map.get("key_datas") or files_map.get("key_data")
    if not kd or len(kd) < 24 or kd[:4] != b"TDF$":
        return []
    try:
        body = kd[8:-16]
        salt, off = _tdf_read_qba(body, 0)
        key_enc, _ = _tdf_read_qba(body, off)
        pass_hash = hashlib.sha512(salt + b"" + salt).digest()
        passcode_key = hashlib.pbkdf2_hmac("sha512", pass_hash, salt, 1, dklen=256)
        local_key = _tdf_decrypt_local(key_enc, passcode_key)
        if not local_key or len(local_key) < 256:
            return []
        local_key = local_key[:256]
    except Exception:
        return []

    out: List[Tuple[str, int, int]] = []
    for k, raw_f in files_map.items():
        if not (re.fullmatch(r"[0-9a-fA-F]{16}s", k) or k.lower() == "d877f783d5d3ef8cs"):
            continue
        if len(raw_f) < 24 or raw_f[:4] != b"TDF$":
            continue
        try:
            enc_blk, _ = _tdf_read_qba(raw_f[8:-16], 0)
            dec = _tdf_decrypt_local(enc_blk, local_key)
            if not dec or len(dec) < 12:
                continue
            block_id = struct.unpack(">I", dec[:4])[0]
            if block_id != 75:
                continue
            mtp_blob, _ = _tdf_read_qba(dec, 4)
            mpos = 0
            legacy_uid = struct.unpack(">I", mtp_blob[mpos : mpos + 4])[0]
            mpos += 4
            legacy_dc = struct.unpack(">I", mtp_blob[mpos : mpos + 4])[0]
            mpos += 4
            if legacy_uid == 0xFFFFFFFF and legacy_dc == 0xFFFFFFFF:
                uid_val = struct.unpack(">Q", mtp_blob[mpos : mpos + 8])[0]
                mpos += 8
                main_dc = struct.unpack(">I", mtp_blob[mpos : mpos + 4])[0]
                mpos += 4
            else:
                uid_val = legacy_uid
                main_dc = legacy_dc
            keys_cnt = struct.unpack(">I", mtp_blob[mpos : mpos + 4])[0]
            mpos += 4
            dc_keys: Dict[int, bytes] = {}
            for _ in range(min(keys_cnt, 10)):
                if mpos + 260 > len(mtp_blob):
                    break
                k_dc = struct.unpack(">I", mtp_blob[mpos : mpos + 4])[0]
                mpos += 4
                dc_keys[k_dc] = mtp_blob[mpos : mpos + 256]
                mpos += 256
            chosen_dc = main_dc if main_dc in dc_keys else next(iter(dc_keys.keys()), 2)
            ak = dc_keys.get(chosen_dc)
            if ak and len(ak) == 256:
                out.append((pack_telethon_string(chosen_dc, ak), chosen_dc, int(uid_val)))
        except Exception:
            continue
    return out


async def import_bulk_zip_archive(
    owner_id: int, zip_bytes: bytes
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Zero-Touch Offline + Verified Bulk `.zip` Importer:
    Automatically pairs `<stem>.session` and `<stem>.json` files inside nested folders or root,
    supports standalone `.session`, `.json` with `session_string`, and `.txt` StringSession packs,
    preserves exact `.json` device fingerprints, and deduplicates accounts.
    """
    imported: List[Dict[str, Any]] = []
    failed: List[str] = []
    seen_keys = set()

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except Exception as e:
        return [], [f"Invalid .zip file: {str(e)[:60]}"]

    sessions_map: Dict[str, Tuple[str, bytes]] = {}
    json_map: Dict[str, Dict[str, Any]] = {}
    txt_map: Dict[str, Tuple[str, bytes]] = {}
    tdata_dirs: Dict[str, Dict[str, bytes]] = {}

    MAX_ZIP_ENTRIES = 500
    MAX_SINGLE_FILE_BYTES = 15 * 1024 * 1024
    MAX_TOTAL_UNCOMPRESSED_BYTES = 60 * 1024 * 1024
    total_read_bytes = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            return [], [f"ZIP archive has too many files ({len(infos)} > {MAX_ZIP_ENTRIES} limit)."]
        for info in infos:
            if info.is_dir():
                continue
            if info.file_size > MAX_SINGLE_FILE_BYTES:
                failed.append(f"{os.path.basename(info.filename)}: File exceeds 15MB safety limit")
                continue
            if (total_read_bytes + info.file_size) > MAX_TOTAL_UNCOMPRESSED_BYTES:
                failed.append("ZIP archive exceeds 60MB total uncompressed safety limit")
                break
            fname = info.filename.replace("\\", "/")
            base = os.path.basename(fname)
            if not base or base.startswith(".") or "__MACOSX" in fname:
                continue
            stem, ext = os.path.splitext(base)
            norm_stem = re.sub(r"\W+", "", stem).lower()
            raw = zf.read(info.filename)
            total_read_bytes += len(raw)
            if ext.lower() == ".session":
                sessions_map[norm_stem] = (base, raw)
            elif ext.lower() == ".json":
                json_map[norm_stem] = parse_json_descriptor(raw)
            elif ext.lower() == ".txt" and norm_stem not in ("readme", "summary", "info", "requirements"):
                txt_map[norm_stem] = (base, raw)
            elif base.lower() in ("key_datas", "key_data") or re.fullmatch(r"[0-9a-fA-F]{16}s", base):
                parent_dir = os.path.dirname(fname)
                tdata_dirs.setdefault(parent_dir, {})[base] = raw

    # 1. Process paired .session (+ optional .json)
    for norm_stem, (base_name, raw_b) in sessions_map.items():
        meta = dict(json_map.get(norm_stem) or {})
        info = extract_session_info_from_sqlite_bytes(raw_b)
        sess_str = info.get("session_string")
        if not sess_str and meta.get("session_string"):
            sess_str = convert_hex_or_string_to_telethon_session(meta["session_string"])
        if not sess_str:
            failed.append(f"{base_name}: Unreadable SQLite session")
            continue

        if not meta.get("user_id") and info.get("user_id"):
            meta["user_id"] = info["user_id"]
        if not meta.get("phone"):
            stem_digits = re.sub(r"\D", "", os.path.splitext(base_name)[0])
            if 7 <= len(stem_digits) <= 15:
                meta["phone"] = f"+{stem_digits}"

        dedup_k = meta.get("phone") or sess_str[:48]
        if dedup_k in seen_keys:
            continue

        ok, msg, record = await validate_and_build_account_record(
            owner_id, sess_str, json_meta=meta, offline_first=bool(meta.get("phone") and meta.get("user_id"))
        )
        if ok and record:
            seen_keys.add(dedup_k)
            imported.append(record)
        else:
            failed.append(f"{base_name}: {msg}")

    # 2. Process .json files with embedded `session_string`
    for norm_stem, meta in json_map.items():
        if norm_stem in sessions_map or not meta.get("session_string"):
            continue
        sess_str = convert_hex_or_string_to_telethon_session(meta["session_string"])
        if not sess_str:
            continue
        dedup_k = meta.get("phone") or sess_str[:48]
        if dedup_k in seen_keys:
            continue
        ok, msg, record = await validate_and_build_account_record(
            owner_id, sess_str, json_meta=meta, offline_first=bool(meta.get("phone") and meta.get("user_id"))
        )
        if ok and record:
            seen_keys.add(dedup_k)
            imported.append(record)
        else:
            failed.append(f"{norm_stem}.json: {msg}")

    # 3. Process .txt StringSession / Hex Key lists
    for norm_stem, (base_name, raw_b) in txt_map.items():
        if norm_stem in sessions_map:
            continue
        for ln in raw_b.decode("utf-8", errors="ignore").splitlines():
            ln = ln.strip()
            if len(ln) < 60:
                continue
            sess_str = convert_hex_or_string_to_telethon_session(ln)
            if not sess_str or sess_str[:48] in seen_keys:
                continue
            ok, msg, record = await validate_and_build_account_record(owner_id, sess_str)
            if ok and record:
                seen_keys.add(sess_str[:48])
                imported.append(record)

    # 4. Process Telegram Desktop `tdata` folders inside ZIP
    for pdir, fmap in tdata_dirs.items():
        if "key_datas" not in fmap and "key_data" not in fmap:
            continue
        for sess_str, _td_dc, td_uid in extract_tdata_sessions_from_map(fmap):
            if sess_str[:48] in seen_keys:
                continue
            ok, msg, record = await validate_and_build_account_record(
                owner_id, sess_str, json_meta={"user_id": td_uid} if td_uid else None
            )
            if ok and record:
                seen_keys.add(sess_str[:48])
                imported.append(record)
            else:
                failed.append(f"tdata ({pdir or 'root'}): {msg}")

    return imported, failed


def export_accounts_to_zip_bytes(accounts: List[Dict[str, Any]]) -> bytes:
    """
    Packages 1 or multiple accounts into a clean `.zip` archive where every account
    has both `<phone>.session` (valid Telethon SQLite file) and `<phone>.json`
    (complete device fingerprint, creation year, 2FA, Hex key, and session metadata).
    """
    mem_zip = io.BytesIO()
    with tempfile.TemporaryDirectory(dir=SESSIONS_TEMP_DIR) as tmpdir:
        with zipfile.ZipFile(mem_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for acc in accounts:
                clean_stem = re.sub(r"[^0-9a-zA-Z_+]", "", str(acc.get("phone") or acc["account_id"]))
                if not clean_stem:
                    clean_stem = str(acc["account_id"])

                sqlite_path = os.path.join(tmpdir, f"{clean_stem}.session")
                try:
                    str_sess = StringSession(acc["session_string"])
                    sql_sess = SQLiteSession(sqlite_path)
                    sql_sess.set_dc(str_sess.dc_id, str_sess.server_address, str_sess.port)
                    sql_sess.auth_key = str_sess.auth_key
                    sql_sess.save()
                    sql_sess.close()
                    zf.write(sqlite_path, arcname=f"{clean_stem}.session")
                except Exception:
                    pass

                fp = acc.get("fingerprint") or {}
                json_payload = {
                    "phone": acc.get("phone", ""),
                    "id": acc.get("user_id", 0),
                    "user_id": acc.get("user_id", 0),
                    "first_name": acc.get("first_name", ""),
                    "last_name": acc.get("last_name", ""),
                    "username": acc.get("username", ""),
                    "creation_year": acc.get("creation_year", "Unknown"),
                    "app_id": fp.get("api_id", API_ID),
                    "app_hash": fp.get("api_hash", API_HASH),
                    "device": fp.get("device_model", "Samsung SM-S928B"),
                    "sdk": fp.get("system_version", "SDK 34"),
                    "app_version": fp.get("app_version", "11.4.2 (5391)"),
                    "lang_pack": fp.get("lang_code", "en"),
                    "system_lang_pack": fp.get("system_lang_code", "en-US"),
                    "twoFA": acc.get("two_fa_password", ""),
                    "linked_email": acc.get("linked_email", ""),
                    "session_string": acc.get("session_string", ""),
                    "hex_auth_key": to_hex_auth_key(acc.get("session_string", "")),
                    "exported_by": get_brand_name(),
                    "exported_at": int(time.time()),
                }
                zf.writestr(
                    f"{clean_stem}.json",
                    json.dumps(json_payload, indent=2, ensure_ascii=False),
                )

    mem_zip.seek(0)
    return mem_zip.read()


# ─── Instant OTP Fetcher (777000 + Linked Email) ─────────────────────────────
async def fetch_latest_otp_for_account(
    acc_record: Dict[str, Any], gmail_slots: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """
    Reads the latest login code from Telegram service notifications (777000) AND checks
    linked Temp-Mail / Gmail if configured.
    """
    result = {
        "phone": acc_record.get("phone", ""),
        "telegram_otp": None,
        "telegram_msg_date": None,
        "raw_preview": "",
        "email_otp": None,
        "two_fa_password": acc_record.get("two_fa_password") or "",
        "error": None,
    }
    sess_str = acc_record.get("session_string", "")
    async with get_session_lock(sess_str):
        client = build_telethon_client_from_record(acc_record, receive_updates=False)
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            if await client.is_user_authorized():
                msgs = await client.get_messages(777000, limit=6)
                for m in msgs or []:
                    txt = getattr(m, "message", "") or ""
                    code = extract_otp_from_text(txt)
                    if code:
                        result["telegram_otp"] = code
                        result["raw_preview"] = txt[:220]
                        if getattr(m, "date", None):
                            result["telegram_msg_date"] = m.date.strftime("%H:%M:%S UTC")
                        break
            await client.disconnect()
        except Exception as e:
            result["error"] = str(e)[:70]
            try:
                await client.disconnect()
            except Exception:
                pass

    temp_mail = acc_record.get("temp_mail_account")
    if temp_mail and isinstance(temp_mail, dict):
        e_code = await TempMailEngine.fetch_latest_code(temp_mail, wait_seconds=5)
        if e_code:
            result["email_otp"] = e_code

    linked_email = (acc_record.get("linked_email") or "").lower()
    if not result["email_otp"] and linked_email and gmail_slots:
        base_local = linked_email.split("+")[0].split("@")[0].replace(".", "")
        for slot in gmail_slots:
            slot_local = (slot.get("email") or "").lower().split("@")[0].replace(".", "")
            if base_local and base_local == slot_local:
                e_code = await GmailImapEngine.poll_gmail_for_otp(
                    slot["email"], slot["app_password"], target_alias=linked_email, wait_seconds=5
                )
                if e_code:
                    result["email_otp"] = e_code
                    break

    return result


# ─── Active Device Sessions Manager (View All, Logout/Kick 1, Kick All Others) ─
async def list_active_authorizations(
    acc_record: Dict[str, Any], global_whitelist: List[str]
) -> Tuple[bool, List[Dict[str, Any]], str]:
    sess_str = acc_record.get("session_string", "")
    async with get_session_lock(sess_str):
        client = build_telethon_client_from_record(acc_record, receive_updates=False)
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            if not await client.is_user_authorized():
                await client.disconnect()
                return False, [], "Session is unauthorized or revoked."
            auths = await client(functions.account.GetAuthorizationsRequest())
            await client.disconnect()

            devices: List[Dict[str, Any]] = []
            for a in auths.authorizations:
                whitelisted = is_authorization_whitelisted(
                    a,
                    global_whitelist=global_whitelist,
                    account_whitelist=acc_record.get("account_whitelist", []),
                    temp_whitelisted_hashes=acc_record.get("temp_whitelisted_hashes", []),
                )
                dt_active = getattr(a, "date_active", None)
                active_str = (
                    dt_active.strftime("%Y-%m-%d %H:%M UTC")
                    if isinstance(dt_active, datetime.datetime)
                    else ""
                )
                devices.append({
                    "hash": int(a.hash),
                    "current": bool(a.current),
                    "device_model": a.device_model or "Unknown Device",
                    "platform": a.platform or "",
                    "system_version": a.system_version or "",
                    "app_name": a.app_name or "Telegram",
                    "app_version": a.app_version or "",
                    "ip": a.ip or "",
                    "country": a.country or "",
                    "date_active": active_str,
                    "whitelisted": whitelisted,
                })
            return True, devices, ""
        except Exception as e:
            try:
                await client.disconnect()
            except Exception:
                pass
            return False, [], str(e)[:80]


async def kick_authorization_by_hash(
    acc_record: Dict[str, Any], auth_hash: int
) -> Tuple[str, str]:
    """
    Logs out / kicks a specific session hash (`ResetAuthorizationRequest`).
    Returns (status, message) where status in {"KICKED", "SCHEDULED_24H", "ERROR"}.
    """
    sess_str = acc_record.get("session_string", "")
    async with get_session_lock(sess_str):
        client = build_telethon_client_from_record(acc_record, receive_updates=False)
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            await client(functions.account.ResetAuthorizationRequest(hash=int(auth_hash)))
            await client.disconnect()
            return "KICKED", "✅ Device logged out immediately!"
        except Exception as e:
            try:
                await client.disconnect()
            except Exception:
                pass
            short_code, detailed = explain_session_terminate_error(e)
            if "24H_NEW_SESSION_LOCK" in short_code or "FRESH_RESET" in short_code.upper():
                return "SCHEDULED_24H", detailed
            return "ERROR", detailed


async def kick_all_other_authorizations(
    acc_record: Dict[str, Any],
    global_whitelist: List[str],
    respect_whitelist: bool = True,
    proxy_dict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Logs out all other non-whitelisted sessions on an account.
    Returns a detailed dict with `kicked_count`, `kicked_devices`, `skipped_whitelisted`,
    `failed_kicks`, `hit_24h_restriction`, and `remaining_others`.
    """
    sess_str = acc_record.get("session_string", "")
    kicked_devices: List[str] = []
    skipped_devices: List[str] = []
    failed_kicks: List[Dict[str, Any]] = []
    hit_24h = False

    async with get_session_lock(sess_str):
        client = build_telethon_client_from_record(acc_record, receive_updates=False, proxy_dict=proxy_dict)
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            auths = await client(functions.account.GetAuthorizationsRequest())
            for a in auths.authorizations:
                if a.current:
                    continue
                dev_label = f"{a.device_model or 'Device'} ({a.app_name or 'TG'} • {a.ip or ''} {a.country or ''})".strip()
                if respect_whitelist and is_authorization_whitelisted(
                    a,
                    global_whitelist=global_whitelist,
                    account_whitelist=acc_record.get("account_whitelist", []),
                    temp_whitelisted_hashes=acc_record.get("temp_whitelisted_hashes", []),
                ):
                    skipped_devices.append(dev_label)
                    continue
                try:
                    await client(functions.account.ResetAuthorizationRequest(hash=a.hash))
                    kicked_devices.append(dev_label)
                except Exception as inner_e:
                    short_code, detailed = explain_session_terminate_error(inner_e)
                    if "24H_NEW_SESSION_LOCK" in short_code or "FRESH_RESET" in short_code.upper():
                        hit_24h = True
                    failed_kicks.append({
                        "device": dev_label,
                        "device_model": a.device_model or "Device",
                        "ip": a.ip or "",
                        "country": a.country or "",
                        "hash": int(a.hash),
                        "short_code": short_code,
                        "reason": detailed,
                    })
            await client.disconnect()
        except Exception as e:
            try:
                await client.disconnect()
            except Exception:
                pass
            short_code, detailed = explain_session_terminate_error(e)
            failed_kicks.append({
                "device": "Other Sessions",
                "device_model": "Unknown",
                "hash": 0,
                "short_code": short_code,
                "reason": detailed,
            })

    return {
        "kicked_count": len(kicked_devices),
        "kicked_devices": kicked_devices,
        "skipped_count": len(skipped_devices),
        "skipped_devices": skipped_devices,
        "failed_kicks": failed_kicks,
        "hit_24h": hit_24h,
        "remaining_others": len(failed_kicks),
    }


# ─── Complete 2FA Password Control (Set, Change, Remove, Reset Forgotten) ────
async def configure_account_2fa(
    acc_record: Dict[str, Any],
    new_password: Optional[str],
    current_password: Optional[str] = None,
    hint: str = "",
    email_for_2fa: Optional[str] = None,
    proxy_dict: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str]:
    hint = (hint or get_brand_name()).strip()
    sess_str = acc_record.get("session_string", "")
    old_pw = current_password if current_password is not None else (acc_record.get("two_fa_password") or None)
    if old_pw == "":
        old_pw = None

    async with get_session_lock(sess_str):
        client = build_telethon_client_from_record(acc_record, receive_updates=False, proxy_dict=proxy_dict)
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            await client.edit_2fa(
                current_password=old_pw,
                new_password=new_password if new_password else None,
                hint=hint if new_password else "",
                email=email_for_2fa,
            )
            await client.disconnect()
            if new_password:
                return "OK", f"✅ 2FA password updated to <code>{new_password}</code>."
            return "OK", "✅ 2FA password turned off (removed)."
        except errors.EmailUnconfirmedError:
            await client.disconnect()
            return "NEED_EMAIL_CONFIRM", "📧 Verification code sent to email to confirm 2FA."
        except errors.PasswordHashInvalidError:
            await client.disconnect()
            return "ERROR", "❌ Current 2FA password didn't match. Use 'Change 2FA' or 'Reset Forgotten 2FA'."
        except Exception as e:
            try:
                await client.disconnect()
            except Exception:
                pass
            err_str = str(e)
            if "FRESH" in err_str.upper() or "SESSION_TOO_FRESH" in err_str.upper():
                return (
                    "SCHEDULED_24H",
                    "⏳ Session is under 24 hours old. Predefined 2FA lockdown has been queued automatically for 24h completion!",
                )
            return "ERROR", f"⚠️ 2FA update failed: {err_str[:70]}"


async def reset_forgotten_2fa_password(
    acc_record: Dict[str, Any],
    new_password: str,
    gmail_slots: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[bool, str]:
    sess_str = acc_record.get("session_string", "")
    async with get_session_lock(sess_str):
        client = build_telethon_client_from_record(acc_record, receive_updates=False)
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            pwd_info = await client(functions.account.GetPasswordRequest())

            if getattr(pwd_info, "has_recovery", False):
                await client(functions.auth.RequestPasswordRecoveryRequest())
                recovery_code: Optional[str] = None

                temp_mail = acc_record.get("temp_mail_account")
                if temp_mail and isinstance(temp_mail, dict):
                    recovery_code = await TempMailEngine.fetch_latest_code(temp_mail, wait_seconds=35)

                if not recovery_code and gmail_slots:
                    for slot in gmail_slots:
                        recovery_code = await GmailImapEngine.poll_gmail_for_otp(
                            slot["email"],
                            slot["app_password"],
                            target_alias=acc_record.get("linked_email"),
                            wait_seconds=20,
                        )
                        if recovery_code:
                            break

                if recovery_code:
                    await client(functions.auth.RecoverPasswordRequest(code=recovery_code))
                    if new_password:
                        await client.edit_2fa(new_password=new_password, hint=get_brand_name())
                    await client.disconnect()
                    return True, f"✅ Forgotten 2FA recovered automatically via email code (<code>{recovery_code}</code>) and updated!"

                await client.disconnect()
                return (
                    False,
                    "📧 Recovery code sent to the account's recovery email, but it wasn't received in Temp-Mail/Gmail within 35s.",
                )

            res = await client(functions.account.ResetPasswordRequest())
            await client.disconnect()
            res_name = type(res).__name__
            if "Ok" in res_name:
                return True, "✅ Forgotten 2FA password was reset immediately by Telegram!"
            wait_until = getattr(res, "until_date", 0) or getattr(res, "wait_until", 0)
            return (
                True,
                f"⏳ No recovery email on account. Telegram initiated an official 7-day 2FA reset (completes timestamp: {wait_until}).",
            )
        except Exception as e:
            try:
                await client.disconnect()
            except Exception:
                pass
            return False, f"⚠️ Could not reset forgotten 2FA: {str(e)[:70]}"


# ─── 1-Tap Temp-Mail & Gmail Auto-Bind + Auto-Verify ─────────────────────────
async def bind_and_verify_email_on_account(
    acc_record: Dict[str, Any],
    email_address: str,
    code_fetcher_coro,
    two_fa_password: Optional[str] = None,
) -> Tuple[bool, str]:
    sess_str = acc_record.get("session_string", "")
    pw = two_fa_password or acc_record.get("two_fa_password") or None

    async with get_session_lock(sess_str):
        client = build_telethon_client_from_record(acc_record, receive_updates=False)
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            try:
                await client(
                    functions.account.SendVerifyEmailCodeRequest(
                        purpose=types.EmailVerifyPurposeLoginChange(),
                        email=email_address,
                    )
                )
                code = await code_fetcher_coro()
                if not code:
                    await client.disconnect()
                    return False, f"⏳ Sent verification code to <code>{email_address}</code>, but no 6-digit code arrived in time."

                await client(
                    functions.account.VerifyEmailRequest(
                        purpose=types.EmailVerifyPurposeLoginChange(),
                        verification=types.EmailVerificationCode(code=str(code)),
                    )
                )
                await client.disconnect()
                return True, f"✅ Linked &amp; auto-verified login email <code>{email_address}</code> (Code: <code>{code}</code>)!"
            except Exception:
                target_pw = pw or DEFAULT_PREDEFINED_2FA
                try:
                    await client.edit_2fa(
                        current_password=pw,
                        new_password=target_pw,
                        hint=get_brand_name(),
                        email=email_address,
                    )
                except errors.EmailUnconfirmedError:
                    pass

                code = await code_fetcher_coro()
                if not code:
                    await client.disconnect()
                    return False, f"⏳ Verification email sent to <code>{email_address}</code>, but code timed out."

                await client(functions.account.ConfirmPasswordEmailRequest(code=str(code)))
                await client.disconnect()
                return True, f"✅ Linked &amp; auto-verified recovery email <code>{email_address}</code> (Code: <code>{code}</code>)!"
        except Exception as e:
            try:
                await client.disconnect()
            except Exception:
                pass
            return False, f"⚠️ Email bind failed: {str(e)[:70]}"
