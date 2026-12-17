"""
Shield Guard — Configuration & Dynamic White-Label Branding
Standalone Telegram Account Guard & Session Manager Bot (VPS & Heroku Ready)
"""
import os
import re
from typing import Dict, Any, Tuple
from dotenv import load_dotenv

load_dotenv()

# ─── White-Label Brand & Community Defaults (Editable Live via /admin) ───────
BOT_NAME = os.getenv("BOT_NAME", "Shield Guard").strip() or "Shield Guard"
OFFICIAL_CHANNEL = os.getenv("OFFICIAL_CHANNEL", "").strip()
OFFICIAL_CHANNEL_URL = os.getenv("OFFICIAL_CHANNEL_URL", "").strip()
SUPPORT_GROUP = os.getenv("SUPPORT_GROUP", "").strip()
SUPPORT_GROUP_URL = os.getenv("SUPPORT_GROUP_URL", "").strip()
SUPPORT_ADMIN = os.getenv("SUPPORT_ADMIN", "").strip()
SUPPORT_ADMIN_URL = os.getenv("SUPPORT_ADMIN_URL", "").strip()


def normalize_tg_link(raw_value: str, fallback_label: str = "Link") -> Tuple[str, str]:
    """
    Normalizes an admin-supplied Telegram handle or URL into (display_label, https_url).
    Pass 'off', 'none', 'clear', '-', or '' to disable/hide the link.
    """
    val = (raw_value or "").strip()
    if not val or val.lower() in ("off", "none", "clear", "remove", "hide", "-", "0", "false"):
        return "", ""

    # Full http(s) URL
    if val.lower().startswith(("http://", "https://")):
        url = val
        m = re.match(r"^https?://(?:t\.me|telegram\.me)/([A-Za-z0-9_]{3,64})/?$", url, re.I)
        if m and not m.group(1).lower().startswith(("joinchat", "+")):
            return f"@{m.group(1)}", f"https://t.me/{m.group(1)}"
        return fallback_label, url

    # Bare t.me/... link without scheme
    if val.lower().startswith(("t.me/", "telegram.me/")):
        url = "https://" + val
        m = re.match(r"^https?://(?:t\.me|telegram\.me)/([A-Za-z0-9_]{3,64})/?$", url, re.I)
        if m and not m.group(1).lower().startswith(("joinchat", "+")):
            return f"@{m.group(1)}", f"https://t.me/{m.group(1)}"
        return fallback_label, url

    # Telegram @username or bare username
    handle = val.lstrip("@").strip()
    if re.match(r"^[A-Za-z0-9_]{3,64}$", handle):
        return f"@{handle}", f"https://t.me/{handle}"

    return val[:32], ""


def _build_default_brand() -> Dict[str, str]:
    ch_lbl, ch_url = normalize_tg_link(OFFICIAL_CHANNEL_URL or OFFICIAL_CHANNEL, "Updates")
    if OFFICIAL_CHANNEL and ch_url and not ch_lbl:
        ch_lbl = OFFICIAL_CHANNEL
    elif OFFICIAL_CHANNEL and OFFICIAL_CHANNEL_URL:
        ch_lbl, ch_url = OFFICIAL_CHANNEL, OFFICIAL_CHANNEL_URL

    grp_lbl, grp_url = normalize_tg_link(SUPPORT_GROUP_URL or SUPPORT_GROUP, "Group")
    if SUPPORT_GROUP and SUPPORT_GROUP_URL:
        grp_lbl, grp_url = SUPPORT_GROUP, SUPPORT_GROUP_URL

    sup_lbl, sup_url = normalize_tg_link(SUPPORT_ADMIN_URL or SUPPORT_ADMIN, "Support")
    if SUPPORT_ADMIN and SUPPORT_ADMIN_URL:
        sup_lbl, sup_url = SUPPORT_ADMIN, SUPPORT_ADMIN_URL

    return {
        "bot_name": BOT_NAME,
        "channel": ch_lbl,
        "channel_url": ch_url,
        "group": grp_lbl,
        "group_url": grp_url,
        "support": sup_lbl,
        "support_url": sup_url,
    }


_RUNTIME_BRAND: Dict[str, str] = _build_default_brand()


def get_brand() -> Dict[str, str]:
    return dict(_RUNTIME_BRAND)


def get_brand_name() -> str:
    return (_RUNTIME_BRAND.get("bot_name") or BOT_NAME or "Shield Guard").strip()


def get_support_contact() -> str:
    sup = (_RUNTIME_BRAND.get("support") or "").strip()
    if sup:
        return sup
    grp = (_RUNTIME_BRAND.get("group") or "").strip()
    if grp:
        return grp
    return "the bot admin"


def set_runtime_brand(updates: Dict[str, Any]) -> Dict[str, str]:
    if not isinstance(updates, dict):
        return get_brand()
    for key in ("bot_name", "channel", "channel_url", "group", "group_url", "support", "support_url"):
        if key in updates and updates[key] is not None:
            _RUNTIME_BRAND[key] = str(updates[key]).strip()
    if not _RUNTIME_BRAND.get("bot_name"):
        _RUNTIME_BRAND["bot_name"] = BOT_NAME
    return get_brand()


def reset_runtime_brand() -> Dict[str, str]:
    global _RUNTIME_BRAND
    _RUNTIME_BRAND = _build_default_brand()
    return get_brand()


# ─── Telegram Bot & API Credentials ──────────────────────────────────────────
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
API_ID = int(os.getenv("API_ID", "2040").strip() or "2040")
API_HASH = os.getenv("API_HASH", "b18441a1ff607e10a989891a5462e627").strip()

# ─── Admin & Access Configuration ────────────────────────────────────────────
ADMIN_ID = int(os.getenv("ADMIN_ID", "0").strip() or "0")
_raw_admins = (
    os.getenv("OWNER_IDS", "")
    + ","
    + os.getenv("ADMIN_IDS", "")
    + ","
    + os.getenv("ADMINS", "")
)
_extra_admins = [
    int(x.strip()) for x in _raw_admins.replace(";", ",").split(",")
    if x.strip().lstrip("-").isdigit() and int(x.strip()) != 0
]
ADMIN_IDS = sorted(list({ADMIN_ID, *_extra_admins} - {0}))

# Allow all users to manage their own isolated vault, or restrict to ADMIN_IDS only
PUBLIC_VAULT_MODE = os.getenv("PUBLIC_VAULT_MODE", "true").strip().lower() in ("1", "true", "yes", "on")

# ─── Database, Encryption & Storage ──────────────────────────────────────────
MONGO_URI = (
    os.getenv("MONGO_URI", "").strip()
    or os.getenv("MONGODB_URI", "").strip()
    or os.getenv("DATABASE_URL", "").strip()
)
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "Shield_Guard_Bot").strip() or "Shield_Guard_Bot"
DEFAULT_ENCRYPTION_KEY_SENTINEL = "Shield_Guard_AES256_Secret_Key_2026"
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY", DEFAULT_ENCRYPTION_KEY_SENTINEL).strip()
LOCAL_DB_PATH = os.getenv("LOCAL_DB_PATH", "data/shield_guard_db.json")
SESSIONS_TEMP_DIR = os.getenv("SESSIONS_TEMP_DIR", "data/temp_sessions")

# ─── Security & Guard Defaults (Anti-Freeze Dual-Layer) ──────────────────────
DEFAULT_PREDEFINED_2FA = os.getenv("DEFAULT_PREDEFINED_2FA", "ShieldGuard@2026")
DEFAULT_2FA_HINT = os.getenv("DEFAULT_2FA_HINT", BOT_NAME)
SLOW_SCAN_INTERVAL_SECONDS = max(300, int(os.getenv("SLOW_SCAN_INTERVAL_SECONDS", "600")))
DEFAULT_HEALTH_REPORT_HOURS = int(os.getenv("DEFAULT_HEALTH_REPORT_HOURS", "12"))
MAX_PERSISTENT_GUARD_CLIENTS = int(os.getenv("MAX_PERSISTENT_GUARD_CLIENTS", "100"))
LOCKDOWN_24H_SECONDS = int(os.getenv("LOCKDOWN_24H_SECONDS", str(24 * 3600 + 60)))
MAX_GMAIL_SLOTS = 5
BUTTON_COLORS_ENABLED = os.getenv("BUTTON_COLORS_ENABLED", "true").strip().lower() not in ("0", "false", "off", "no")

os.makedirs(os.path.dirname(LOCAL_DB_PATH) or ".", exist_ok=True)
os.makedirs(SESSIONS_TEMP_DIR, exist_ok=True)
