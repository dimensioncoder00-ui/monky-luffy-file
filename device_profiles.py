"""
Shield Guard — Anti-Freeze Device Fingerprint Cloner, Multi-Country Phone Normalizer,
Zero-Touch Offline ZIP/.session/.json/String/Hex Converter, and Device Whitelist Matcher.
"""
import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import sqlite3
import struct
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Dict, Any, Optional, Tuple, List

DC_ADDRESS_MAP: Dict[int, Tuple[str, int]] = {
    1: ("149.154.175.53", 443),
    2: ("149.154.167.51", 443),
    3: ("149.154.175.100", 443),
    4: ("149.154.167.91", 443),
    5: ("91.108.56.130", 443),
}

# ─── Official Telegram Client API Profiles (For Multi-Country Delivery & Anti-Freeze) ──
OFFICIAL_CLIENT_PROFILES: List[Dict[str, Any]] = [
    {
        "name": "Telegram Desktop Official",
        "api_id": 2040,
        "api_hash": "b18441a1ff607e10a989891a5462e627",
        "device_model": "PC 64bit",
        "system_version": "Windows 11 x64",
        "app_version": "5.6.3 x64",
    },
    {
        "name": "Telegram Android Official",
        "api_id": 6,
        "api_hash": "eb06d4abfb49dc3eeb1aeb98ae0f581e",
        "device_model": "Samsung SM-S928B",
        "system_version": "SDK 34",
        "app_version": "11.4.2 (5391)",
    },
    {
        "name": "Telegram Android X",
        "api_id": 21724,
        "api_hash": "3e0cb5efcd52300aec5994fdfc5bdc16",
        "device_model": "Google Pixel 8 Pro",
        "system_version": "Android 14 (34)",
        "app_version": "0.26.11.1742-arm64-v8a",
    },
    {
        "name": "Telegram iOS Official",
        "api_id": 10840,
        "api_hash": "33c45224029d59cb3ad0c16134215aeb",
        "device_model": "iPhone 15 Pro Max",
        "system_version": "iOS 17.6.1",
        "app_version": "11.4 (29541)",
    },
]

REALISTIC_ANDROID_MODELS = [
    ("Samsung SM-S928B", "SDK 34", "11.4.2 (5391)"),
    ("Samsung SM-S918B", "SDK 34", "11.3.1 (5340)"),
    ("Google Pixel 8 Pro", "SDK 34", "11.4.2 (5391)"),
    ("OnePlus CPH2581", "SDK 34", "11.4.0 (5380)"),
    ("Xiaomi 23127PN0CG", "SDK 34", "11.3.2 (5352)"),
    ("Samsung SM-A556E", "SDK 34", "11.4.2 (5391)"),
    ("Vivo V2307", "SDK 34", "11.2.0 (5290)"),
    ("Realme RMX3850", "SDK 34", "11.4.1 (5385)"),
]

# ─── 75+ Country Prefixes & Native Language Codes ────────────────────────────
COUNTRY_PREFIX_TABLE: List[Tuple[str, str, str, str]] = [
    ("880", "🇧🇩", "Bangladesh", "en"),
    ("971", "🇦🇪", "UAE", "ar"),
    ("966", "🇸🇦", "Saudi Arabia", "ar"),
    ("974", "🇶🇦", "Qatar", "ar"),
    ("965", "🇰🇼", "Kuwait", "ar"),
    ("968", "🇴🇲", "Oman", "ar"),
    ("973", "🇧🇭", "Bahrain", "ar"),
    ("972", "🇮🇱", "Israel", "en"),
    ("998", "🇺🇿", "Uzbekistan", "uz"),
    ("996", "🇰🇬", "Kyrgyzstan", "ru"),
    ("992", "🇹🇯", "Tajikistan", "ru"),
    ("994", "🇦🇿", "Azerbaijan", "az"),
    ("995", "🇬🇪", "Georgia", "en"),
    ("380", "🇺🇦", "Ukraine", "uk"),
    ("375", "🇧🇾", "Belarus", "ru"),
    ("373", "🇲🇩", "Moldova", "ro"),
    ("374", "🇦🇲", "Armenia", "en"),
    ("234", "🇳🇬", "Nigeria", "en"),
    ("254", "🇰🇪", "Kenya", "en"),
    ("251", "🇪🇹", "Ethiopia", "en"),
    ("255", "🇹🇿", "Tanzania", "en"),
    ("256", "🇺🇬", "Uganda", "en"),
    ("233", "🇬🇭", "Ghana", "en"),
    ("212", "🇲🇦", "Morocco", "ar"),
    ("213", "🇩🇿", "Algeria", "ar"),
    ("216", "🇹🇳", "Tunisia", "ar"),
    ("855", "🇰🇭", "Cambodia", "en"),
    ("856", "🇱🇦", "Laos", "en"),
    ("852", "🇭🇰", "Hong Kong", "zh"),
    ("886", "🇹🇼", "Taiwan", "zh"),
    ("977", "🇳🇵", "Nepal", "en"),
    ("91", "🇮🇳", "India", "en"),
    ("92", "🇵🇰", "Pakistan", "en"),
    ("98", "🇮🇷", "Iran", "fa"),
    ("90", "🇹🇷", "Turkey", "tr"),
    ("94", "🇱🇰", "Sri Lanka", "en"),
    ("95", "🇲🇲", "Myanmar", "en"),
    ("93", "🇦🇫", "Afghanistan", "fa"),
    ("62", "🇮🇩", "Indonesia", "id"),
    ("60", "🇲🇾", "Malaysia", "ms"),
    ("63", "🇵🇭", "Philippines", "en"),
    ("65", "🇸🇬", "Singapore", "en"),
    ("66", "🇹🇭", "Thailand", "th"),
    ("84", "🇻🇳", "Vietnam", "vi"),
    ("86", "🇨🇳", "China", "zh"),
    ("81", "🇯🇵", "Japan", "ja"),
    ("82", "🇰🇷", "South Korea", "ko"),
    ("61", "🇦🇺", "Australia", "en"),
    ("64", "🇳🇿", "New Zealand", "en"),
    ("44", "🇬🇧", "United Kingdom", "en"),
    ("49", "🇩🇪", "Germany", "de"),
    ("33", "🇫🇷", "France", "fr"),
    ("39", "🇮🇹", "Italy", "it"),
    ("34", "🇪🇸", "Spain", "es"),
    ("31", "🇳🇱", "Netherlands", "nl"),
    ("48", "🇵🇱", "Poland", "pl"),
    ("40", "🇷🇴", "Romania", "ro"),
    ("46", "🇸🇪", "Sweden", "sv"),
    ("41", "🇨🇭", "Switzerland", "de"),
    ("43", "🇦🇹", "Austria", "de"),
    ("32", "🇧🇪", "Belgium", "fr"),
    ("351", "🇵🇹", "Portugal", "pt"),
    ("30", "🇬🇷", "Greece", "en"),
    ("55", "🇧🇷", "Brazil", "pt"),
    ("52", "🇲🇽", "Mexico", "es"),
    ("54", "🇦🇷", "Argentina", "es"),
    ("57", "🇨🇴", "Colombia", "es"),
    ("56", "🇨🇱", "Chile", "es"),
    ("51", "🇵🇪", "Peru", "es"),
    ("58", "🇻🇪", "Venezuela", "es"),
    ("20", "🇪🇬", "Egypt", "ar"),
    ("27", "🇿🇦", "South Africa", "en"),
    ("7", "🇷🇺", "Russia / KZ", "ru"),
    ("1", "🇺🇸", "USA / Canada", "en"),
]
COUNTRY_PREFIX_TABLE.sort(key=lambda x: len(x[0]), reverse=True)


def normalize_phone_number(raw_phone: str) -> Tuple[Optional[str], Dict[str, str]]:
    if not raw_phone:
        return None, {}
    cleaned = str(raw_phone).strip()
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    digits = re.sub(r"\D", "", cleaned)
    if not (7 <= len(digits) <= 15):
        return None, {}

    e164 = f"+{digits}"
    for prefix, flag, country_name, lang in COUNTRY_PREFIX_TABLE:
        if digits.startswith(prefix):
            return e164, {
                "prefix": f"+{prefix}",
                "flag": flag,
                "country": country_name,
                "lang_code": lang,
                "system_lang_code": f"{lang}-{prefix[:2].upper()}" if lang != "en" else "en-US",
            }

    return e164, {
        "prefix": f"+{digits[:2]}",
        "flag": "🌍",
        "country": "International",
        "lang_code": "en",
        "system_lang_code": "en-US",
    }


def detect_account_creation_year(user_id: Optional[int], now_year: int = 2026) -> str:
    """
    Strictly calculates Telegram Account Creation Year from numeric User ID (zero network calls).
    Never uses .json dump timestamp.
    """
    if not user_id or int(user_id) <= 0:
        return "Unknown"
    uid = int(user_id)
    thresholds = [
        (20_000_000, "2013–2014"),
        (100_000_000, "2014"),
        (150_000_000, "2015"),
        (300_000_000, "2016"),
        (500_000_000, "2017"),
        (800_000_000, "2018"),
        (1_000_000_000, "2019"),
        (1_400_000_000, "2020"),
        (2_200_000_000, "2021"),
        (5_100_000_000, "2022"),
        (6_200_000_000, "2023"),
        (7_300_000_000, "2024"),
        (8_100_000_000, "2025"),
        (9_999_999_999_999, "2026"),
    ]
    for limit, year_label in thresholds:
        if uid < limit:
            return year_label
    return str(now_year)


def build_preserved_fingerprint(
    phone_or_key: str,
    json_meta: Optional[Dict[str, Any]] = None,
    route_index: int = 0,
    custom_api_id: Optional[int] = None,
    custom_api_hash: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Clones the exact original `device`, `sdk`, `app_version`, `app_id`, and `app_hash`
    from companion `.json` metadata, or assigns a sticky official client fingerprint.
    Ensures Desktop api_id (2040) never pairs with a mobile device label unless specified in .json.
    """
    _, country_info = normalize_phone_number(phone_or_key or "+10000000000")
    lang_code = country_info.get("lang_code", "en")
    sys_lang = country_info.get("system_lang_code", "en-US")

    meta = json_meta if isinstance(json_meta, dict) else {}
    raw = meta.get("raw") if isinstance(meta.get("raw"), dict) else meta

    if raw and any(raw.get(k) for k in ("device", "device_model", "app_id", "api_id", "sdk", "app_version")):
        app_id = (
            raw.get("app_id")
            or raw.get("api_id")
            or meta.get("app_id")
            or custom_api_id
            or 6
        )
        try:
            app_id = int(app_id)
        except (ValueError, TypeError):
            app_id = 6

        app_hash = str(
            raw.get("app_hash")
            or raw.get("api_hash")
            or meta.get("app_hash")
            or custom_api_hash
            or "eb06d4abfb49dc3eeb1aeb98ae0f581e"
        ).strip()
        if len(app_hash) < 10:
            app_hash = "eb06d4abfb49dc3eeb1aeb98ae0f581e"

        device_model = str(raw.get("device") or raw.get("device_model") or meta.get("device_model") or "Samsung SM-S928B")
        system_version = str(raw.get("sdk") or raw.get("system_version") or meta.get("system_version") or "SDK 34")
        app_version = str(raw.get("app_version") or meta.get("app_version") or "11.4.2 (5391)")
        lang_pack = str(raw.get("lang_pack") or raw.get("lang_code") or lang_code)[:5] or "en"
        system_lang_pack = str(raw.get("system_lang_pack") or raw.get("system_lang_code") or sys_lang)[:10] or "en-US"
        return {
            "api_id": app_id,
            "api_hash": app_hash,
            "device_model": device_model,
            "system_version": system_version,
            "app_version": app_version,
            "lang_code": lang_pack,
            "system_lang_code": system_lang_pack,
            "preserved_from_json": True,
        }

    # Route 0 uses Desktop (2040) for new phone login so Telegram delivers instant in-app OTP (777000) without Firebase push blocks
    profile = OFFICIAL_CLIENT_PROFILES[route_index % len(OFFICIAL_CLIENT_PROFILES)]
    if route_index == 1:
        digest = int(hashlib.sha256((phone_or_key or "default").encode()).hexdigest()[:8], 16)
        dev_model, sys_ver, app_ver = REALISTIC_ANDROID_MODELS[digest % len(REALISTIC_ANDROID_MODELS)]
        return {
            "api_id": 6,
            "api_hash": "eb06d4abfb49dc3eeb1aeb98ae0f581e",
            "device_model": dev_model,
            "system_version": sys_ver,
            "app_version": app_ver,
            "lang_code": lang_code,
            "system_lang_code": sys_lang,
            "preserved_from_json": False,
        }

    return {
        "api_id": int(profile["api_id"]),
        "api_hash": str(profile["api_hash"]),
        "device_model": profile["device_model"],
        "system_version": profile["system_version"],
        "app_version": profile["app_version"],
        "lang_code": lang_code,
        "system_lang_code": sys_lang,
        "preserved_from_json": False,
    }


# ─── Universal Session / SQLite / Hex Format Converter (Zero-Touch Offline) ──
def pack_telethon_string(dc_id: int, auth_key: bytes, server_address: str = "", port: int = 443) -> str:
    if not auth_key or len(auth_key) != 256:
        raise ValueError("auth_key must be exactly 256 bytes")
    dc_id = int(dc_id) if int(dc_id or 2) in DC_ADDRESS_MAP else 2
    def_ip, def_port = DC_ADDRESS_MAP[dc_id]
    try:
        ip_b = ipaddress.ip_address(server_address or def_ip).packed
        if len(ip_b) != 4:
            ip_b = ipaddress.ip_address(def_ip).packed
    except ValueError:
        ip_b = ipaddress.ip_address(def_ip).packed
    packed = struct.pack(">B4sH256s", dc_id, ip_b, int(port or def_port), auth_key)
    return "1" + base64.urlsafe_b64encode(packed).decode("ascii")


def unpack_any_session_string(raw_str: str) -> Tuple[int, str, int, bytes]:
    """
    Unpacks ANY of:
    - 512-char Raw Hex Auth Key (`442f...` or `dc:442f...`)
    - Telethon v1 StringSession (`1...`)
    - Pyrogram / Hydrogram StringSession (271-byte or 267-byte base64)
    Returns `(dc_id, server_ip, port, auth_key_256_bytes)`.
    """
    s = (raw_str or "").strip().strip("'\"\n\r\t ")
    if not s:
        raise ValueError("Empty session string")

    hex_cand = re.sub(r"^(?:0x|hex:)", "", s, flags=re.IGNORECASE).strip()
    dc_ov = 2
    if ":" in hex_cand:
        p1, p2 = hex_cand.split(":", 1)
        if p1.strip().isdigit() and int(p1.strip()) in DC_ADDRESS_MAP:
            dc_ov = int(p1.strip())
            hex_cand = p2.strip()
    if len(hex_cand) == 512 and re.fullmatch(r"[0-9a-fA-F]{512}", hex_cand):
        ip_s, port = DC_ADDRESS_MAP[dc_ov]
        return dc_ov, ip_s, port, bytes.fromhex(hex_cand)

    if s.startswith("1"):
        b64 = s[1:]
        pad = "=" * (-len(b64) % 4)
        dec = base64.urlsafe_b64decode(b64 + pad)
        if len(dec) == 263:
            dc_id, ip_b, port, ak = struct.unpack(">B4sH256s", dec)
            return dc_id, str(ipaddress.ip_address(ip_b)), port, ak
        if len(dec) == 275:
            dc_id, _, port, ak = struct.unpack(">B16sH256s", dec)
            ip_s, _ = DC_ADDRESS_MAP.get(dc_id, ("149.154.167.51", 443))
            return dc_id, ip_s, port, ak

    pad = "=" * (-len(s) % 4)
    dec = base64.urlsafe_b64decode(s + pad)
    if len(dec) in (271, 267):
        dc_id = dec[0] if 1 <= dec[0] <= 5 else 2
        ak = dec[6:262] if len(dec) == 271 else dec[2:258]
        ip_s, port = DC_ADDRESS_MAP[dc_id]
        return dc_id, ip_s, port, ak

    raise ValueError("Unsupported session string or hex key format")


def to_hex_auth_key(session_str: str) -> str:
    try:
        dc_id, _, _, ak = unpack_any_session_string(session_str)
        return f"{dc_id}:{ak.hex()}"
    except Exception:
        return ""


def parse_json_descriptor(raw_bytes: bytes) -> Dict[str, Any]:
    try:
        data = json.loads(raw_bytes.decode("utf-8", errors="ignore"))
        if not isinstance(data, dict):
            return {}
    except Exception:
        return {}

    two_fa = ""
    for k in ("twoFA", "two_fa", "two_fa_password", "password", "current_password", "2fa", "cloud_password"):
        v = data.get(k)
        if v and str(v).strip() and str(v).strip().lower() not in ("none", "null", "false"):
            two_fa = str(v).strip()
            break

    digits = re.sub(r"\D", "", str(data.get("phone") or data.get("phone_number") or ""))
    phone = f"+{digits}" if digits else ""
    uid_raw = data.get("id") or data.get("user_id") or data.get("tg_id")
    uid = int(uid_raw) if str(uid_raw or "").isdigit() and int(uid_raw) > 0 else None

    return {
        "phone": phone,
        "user_id": uid,
        "two_fa_password": two_fa,
        "first_name": str(data.get("first_name") or "").strip(),
        "last_name": str(data.get("last_name") or "").strip(),
        "username": str(data.get("username") or "").strip(),
        "app_id": int(data.get("app_id") or data.get("api_id")) if str(data.get("app_id") or data.get("api_id") or "").isdigit() else None,
        "app_hash": str(data.get("app_hash") or data.get("api_hash") or "").strip() or None,
        "device": str(data.get("device") or data.get("device_model") or "").strip() or None,
        "sdk": str(data.get("sdk") or data.get("system_version") or "").strip() or None,
        "app_version": str(data.get("app_version") or "").strip() or None,
        "lang_pack": str(data.get("lang_pack") or data.get("lang_code") or "en").strip(),
        "system_lang_pack": str(data.get("system_lang_pack") or data.get("system_lang_code") or "en-US").strip(),
        "session_string": str(data.get("session_string") or data.get("string_session") or "").strip(),
        "raw": data,
    }


# ─── Device Whitelist Presets & Matching ─────────────────────────────────────
WHITELIST_PRESETS: Dict[str, Dict[str, Any]] = {
    "android": {
        "label": "📱 Android Phones",
        "patterns": ["android", "samsung", "pixel", "xiaomi", "redmi", "oneplus", "vivo", "oppo", "realme", "poco"],
    },
    "ios": {
        "label": "🍏 iPhone / iOS",
        "patterns": ["iphone", "ipad", "ios", "apple"],
    },
    "desktop": {
        "label": "💻 Desktop (PC/Mac)",
        "patterns": ["desktop", "windows", "macbook", "macos", "imac", "linux", "pc 64bit"],
    },
    "web": {
        "label": "🌐 Telegram Web",
        "patterns": ["webk", "weba", "web", "chrome", "safari", "firefox", "edge"],
    },
}


def is_authorization_whitelisted(
    auth_obj: Any,
    global_whitelist: List[str],
    account_whitelist: List[str],
    temp_whitelisted_hashes: Optional[List[int]] = None,
) -> bool:
    """
    Checks whether a Telethon Authorization object (or dict) matches either the Global Device
    Whitelist, the Per-Account Device Whitelist, or a trusted session hash.
    """
    is_cur = auth_obj.get("current", False) if isinstance(auth_obj, dict) else getattr(auth_obj, "current", False)
    if is_cur:
        return True

    auth_hash = int(auth_obj.get("hash", 0) if isinstance(auth_obj, dict) else getattr(auth_obj, "hash", 0))
    if temp_whitelisted_hashes and (auth_hash in temp_whitelisted_hashes or str(auth_hash) in [str(x) for x in temp_whitelisted_hashes]):
        return True

    dev_model = str((auth_obj.get("device_model") if isinstance(auth_obj, dict) else getattr(auth_obj, "device_model", "")) or "")
    platform = str((auth_obj.get("platform") if isinstance(auth_obj, dict) else getattr(auth_obj, "platform", "")) or "")
    sys_ver = str((auth_obj.get("system_version") if isinstance(auth_obj, dict) else getattr(auth_obj, "system_version", "")) or "")
    app_name = str((auth_obj.get("app_name") if isinstance(auth_obj, dict) else getattr(auth_obj, "app_name", "")) or "")

    combined_tokens = f"{dev_model} {platform} {sys_ver} {app_name} {auth_hash}".lower()

    all_rules = list(global_whitelist or []) + list(account_whitelist or [])
    for rule in all_rules:
        r = str(rule).strip().lower()
        if not r:
            continue
        if r.startswith("preset:"):
            preset_key = r.split(":", 1)[1]
            preset = WHITELIST_PRESETS.get(preset_key)
            if preset and any(pat in combined_tokens for pat in preset["patterns"]):
                return True
        elif r.startswith("hash:"):
            if r.split(":", 1)[1].strip() == str(auth_hash):
                return True
        else:
            if r in combined_tokens:
                return True

    return False
