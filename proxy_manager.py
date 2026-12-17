"""
Shield Guard — Optional Sticky Country Proxy Manager (`proxy_manager.py`)
Supports SOCKS5 & HTTP proxies (`socks5://user:pass@host:port`, `http://...`,
`host:port:user:pass`, or country-tagged `SG | socks5://...`).
"""
import asyncio
import hashlib
import socket
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import python_socks
    HAS_PYTHON_SOCKS = True
except ImportError:
    python_socks = None
    HAS_PYTHON_SOCKS = False


def parse_proxy_string(raw_line: str) -> Optional[Dict[str, Any]]:
    line = (raw_line or "").strip()
    if not line or line.startswith("#"):
        return None

    country = "GLOBAL"
    if "|" in line:
        left, right = line.split("|", 1)
        if 2 <= len(left.strip()) <= 12 and "://" not in left:
            country = left.strip().upper()
            line = right.strip()

    scheme = "socks5"
    host = ""
    port = 0
    username = None
    password = None

    if "://" in line:
        parsed = urlparse(line)
        sch = (parsed.scheme or "socks5").lower()
        scheme = "http" if sch.startswith("http") else "socks5"
        host = parsed.hostname or ""
        port = int(parsed.port or 0)
        username = parsed.username
        password = parsed.password
    else:
        parts = line.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            host, port = parts[0].strip(), int(parts[1])
        elif len(parts) == 4 and parts[1].isdigit():
            host, port = parts[0].strip(), int(parts[1])
            username, password = parts[2].strip(), parts[3].strip()
        elif len(parts) == 4 and parts[3].isdigit():
            username, password = parts[0].strip(), parts[1].strip()
            host, port = parts[2].strip(), int(parts[3])

    if not host or not (1 <= port <= 65535):
        return None

    return {
        "raw": raw_line.strip(),
        "country": country,
        "scheme": scheme,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
    }


def build_telethon_proxy_arg(proxy_dict: Optional[Dict[str, Any]]) -> Optional[Tuple]:
    if not proxy_dict or not isinstance(proxy_dict, dict):
        return None
    host = proxy_dict.get("host")
    port = int(proxy_dict.get("port") or 0)
    if not host or not port:
        return None

    scheme = (proxy_dict.get("scheme") or "socks5").lower()
    if HAS_PYTHON_SOCKS and python_socks is not None:
        ptype = python_socks.ProxyType.HTTP if scheme == "http" else python_socks.ProxyType.SOCKS5
    else:
        ptype = 3 if scheme == "http" else 2

    user = proxy_dict.get("username") or None
    pwd = proxy_dict.get("password") or None
    if user:
        return (ptype, host, port, True, user, pwd)
    return (ptype, host, port)



COUNTRY_CODE_TO_NAME = {
    "SG": "SINGAPORE", "IN": "INDIA", "US": "USA", "UK": "UNITED KINGDOM",
    "GB": "UNITED KINGDOM", "MY": "MALAYSIA", "ID": "INDONESIA", "RU": "RUSSIA",
    "BD": "BANGLADESH", "IR": "IRAN", "TR": "TURKEY", "AE": "UAE", "UAE": "UAE",
    "DE": "GERMANY", "FR": "FRANCE", "NL": "NETHERLANDS", "CA": "CANADA",
    "BR": "BRAZIL", "PK": "PAKISTAN", "NG": "NIGERIA", "PH": "PHILIPPINES",
    "VN": "VIETNAM", "TH": "THAILAND", "JP": "JAPAN", "KR": "SOUTH KOREA",
}

def pick_sticky_proxy_for_account(
    acc_record: Dict[str, Any],
    user_settings: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    if not user_settings.get("proxy_enabled", False):
        return None

    raw_proxies = user_settings.get("proxies") or []
    parsed_pool = [p for p in (parse_proxy_string(x) if isinstance(x, str) else x for x in raw_proxies) if p]
    if not parsed_pool:
        return None

    existing = acc_record.get("assigned_proxy")
    if isinstance(existing, dict) and existing.get("host") and existing.get("port"):
        for p in parsed_pool:
            if p["host"] == existing["host"] and int(p["port"]) == int(existing["port"]):
                return p

    acc_country = str(acc_record.get("country_name") or "").upper()
    def _matches_country(tag: str) -> bool:
        if not tag or tag == "GLOBAL":
            return False
        mapped = COUNTRY_CODE_TO_NAME.get(tag, tag)
        return mapped in acc_country or tag == acc_country

    country_matches = [p for p in parsed_pool if _matches_country(str(p.get("country", "GLOBAL")).upper())]
    candidates = country_matches if country_matches else parsed_pool

    key = str(acc_record.get("account_id") or acc_record.get("phone") or "0")
    idx = int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % len(candidates)
    return candidates[idx]


def _tcp_ping_proxy_sync(host: str, port: int, timeout: float = 4.0) -> Tuple[bool, int]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            ms = int((time.perf_counter() - t0) * 1000)
            return True, ms
    except Exception:
        return False, 0


async def test_proxy_connectivity(proxy_dict: Dict[str, Any]) -> Tuple[bool, int]:
    if not proxy_dict or not proxy_dict.get("host"):
        return False, 0
    return await asyncio.to_thread(_tcp_ping_proxy_sync, proxy_dict["host"], int(proxy_dict["port"]))
