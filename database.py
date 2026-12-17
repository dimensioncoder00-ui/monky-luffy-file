"""
Shield Guard — Cloud Persistence (AES-256 Encrypted MongoDB + Async Local JSON Fallback)
& 1-Tap Full Backup / Restore Engine (v3.0 Audited & Multi-User Isolated)
"""
import asyncio
import copy
import json
import os
import secrets
import time
from typing import Dict, Any, List, Optional, Tuple
from config import (
    PUBLIC_VAULT_MODE,
    BUTTON_COLORS_ENABLED,
    MONGO_URI,
    MONGO_DB_NAME,
    LOCAL_DB_PATH,
    DEFAULT_PREDEFINED_2FA,
    DEFAULT_2FA_HINT,
    DEFAULT_HEALTH_REPORT_HOURS,
    get_brand,
)
from security import CIPHER, prune_session_lock

try:
    from motor.motor_asyncio import AsyncIOMotorClient
except ImportError:
    AsyncIOMotorClient = None

ACTIVITY_WRITE_THROTTLE_SECONDS = 300  # Persist user last_seen at most once every 5 minutes


class DatabaseManager:
    """
    Unified async storage engine supporting MongoDB (Motor) with AES-256 encryption at rest,
    strict `(owner_id, account_id)` composite key isolation, throttled user activity logging,
    and off-event-loop (`asyncio.to_thread`) local JSON persistence.
    """

    def __init__(self) -> None:
        self.mongo_client = None
        self.db = None
        self.use_mongo = False
        self._lock = asyncio.Lock()
        self._activity_last_persisted: Dict[str, float] = {}
        self._state: Dict[str, Any] = {
            "accounts": {},         # "owner_id:account_id" -> decrypted account dict
            "user_settings": {},    # str(owner_id) -> user settings dict
            "error_logs": [],       # recent error log dicts
            "bot_config": {
                "public_vault_mode": PUBLIC_VAULT_MODE,
                "button_colors_enabled": BUTTON_COLORS_ENABLED,
                "global_guard_paused_until": 0,
                "banned_users": [],
                "allowed_users": [],
                "known_users": {},
                "branding": get_brand(),
                "force_join_enabled": False,
                "force_join_channel": "",
                "force_join_url": "",
            },
        }
        self._load_local_sync()

    @staticmethod
    def make_storage_key(owner_id: int, account_id: str) -> str:
        return f"{int(owner_id)}:{str(account_id)}"

    @staticmethod
    def _encrypt_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
        out = copy.deepcopy(doc)
        if out.get("session_string"):
            out["session_string"] = CIPHER.encrypt(str(out["session_string"]))
        if out.get("two_fa_password"):
            out["two_fa_password"] = CIPHER.encrypt(str(out["two_fa_password"]))
        return out

    @staticmethod
    def _decrypt_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
        out = copy.deepcopy(doc)
        if out.get("session_string"):
            try:
                out["session_string"] = CIPHER.decrypt(str(out["session_string"]))
            except Exception:
                pass
        if out.get("two_fa_password"):
            try:
                out["two_fa_password"] = CIPHER.decrypt(str(out["two_fa_password"]))
            except Exception:
                pass
        return out


    @staticmethod
    def _encrypt_settings(s: Dict[str, Any]) -> Dict[str, Any]:
        """Encrypts sensitive user settings (predefined 2FA, Gmail app passwords, proxy credentials) at rest."""
        out = copy.deepcopy(s)
        if out.get("predefined_2fa"):
            out["predefined_2fa"] = CIPHER.encrypt(str(out["predefined_2fa"]))
        gmails = []
        for g in (out.get("gmail_slots") or []):
            if isinstance(g, dict):
                gc = dict(g)
                for k in ("app_password", "password"):
                    if gc.get(k):
                        gc[k] = CIPHER.encrypt(str(gc[k]))
                gmails.append(gc)
            else:
                gmails.append(g)
        if "gmail_slots" in out:
            out["gmail_slots"] = gmails
        proxies = []
        for p in (out.get("proxies") or []):
            if isinstance(p, dict):
                pc = dict(p)
                for k in ("password", "pass", "raw", "url"):
                    if pc.get(k):
                        pc[k] = CIPHER.encrypt(str(pc[k]))
                proxies.append(pc)
            elif isinstance(p, str) and p:
                proxies.append(CIPHER.encrypt(p))
            else:
                proxies.append(p)
        if "proxies" in out:
            out["proxies"] = proxies
        return out

    @staticmethod
    def _decrypt_settings(s: Dict[str, Any]) -> Dict[str, Any]:
        out = copy.deepcopy(s)
        if out.get("predefined_2fa"):
            try:
                out["predefined_2fa"] = CIPHER.decrypt(str(out["predefined_2fa"]))
            except Exception:
                pass
        gmails = []
        for g in (out.get("gmail_slots") or []):
            if isinstance(g, dict):
                gc = dict(g)
                for k in ("app_password", "password"):
                    if gc.get(k):
                        try:
                            gc[k] = CIPHER.decrypt(str(gc[k]))
                        except Exception:
                            pass
                gmails.append(gc)
            else:
                gmails.append(g)
        if "gmail_slots" in out:
            out["gmail_slots"] = gmails
        proxies = []
        for p in (out.get("proxies") or []):
            if isinstance(p, dict):
                pc = dict(p)
                for k in ("password", "pass", "raw", "url"):
                    if pc.get(k):
                        try:
                            pc[k] = CIPHER.decrypt(str(pc[k]))
                        except Exception:
                            pass
                proxies.append(pc)
            elif isinstance(p, str) and p:
                try:
                    proxies.append(CIPHER.decrypt(p))
                except Exception:
                    proxies.append(p)
            else:
                proxies.append(p)
        if "proxies" in out:
            out["proxies"] = proxies
        return out

    def _load_local_sync(self) -> None:
        if os.path.exists(LOCAL_DB_PATH):
            try:
                with open(LOCAL_DB_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        raw_accs = data.get("accounts", {})
                        migrated: Dict[str, Dict[str, Any]] = {}
                        for k, v in raw_accs.items():
                            if not isinstance(v, dict):
                                continue
                            dec = self._decrypt_doc(v)
                            oid = int(dec.get("owner_id", 0))
                            aid = str(dec.get("account_id") or str(k).split(":")[-1])
                            dec["account_id"] = aid
                            dec["owner_id"] = oid
                            migrated[self.make_storage_key(oid, aid)] = dec
                        self._state["accounts"] = migrated
                        raw_us = data.get("user_settings", {})
                        self._state["user_settings"] = {
                            str(uid): self._decrypt_settings(sdoc)
                            for uid, sdoc in raw_us.items()
                            if isinstance(sdoc, dict)
                        }
                        self._state["error_logs"] = data.get("error_logs", [])[-100:]
                        if isinstance(data.get("bot_config"), dict):
                            self._state["bot_config"].update(data["bot_config"])
            except Exception:
                # Preserve corrupt local file instead of silently overwriting it
                try:
                    corrupt_bak = f"{LOCAL_DB_PATH}.corrupt.{int(time.time())}.bak"
                    os.replace(LOCAL_DB_PATH, corrupt_bak)
                except OSError:
                    pass

    def _write_snapshot_sync(self, snapshot: Dict[str, Any]) -> None:
        os.makedirs(os.path.dirname(LOCAL_DB_PATH) or ".", exist_ok=True)
        tmp_path = f"{LOCAL_DB_PATH}.tmp"
        persisted = {
            "accounts": {k: self._encrypt_doc(v) for k, v in snapshot["accounts"].items()},
            "user_settings": {k: self._encrypt_settings(v) for k, v in snapshot["user_settings"].items()},
            "error_logs": snapshot["error_logs"][-100:],
            "bot_config": snapshot["bot_config"],
        }
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(persisted, f, indent=2, ensure_ascii=False)
        os.replace(tmp_path, LOCAL_DB_PATH)

    async def _save_local_async(self) -> None:
        """Runs encryption + JSON disk dump off the asyncio event loop."""
        snapshot = {
            "accounts": copy.deepcopy(self._state["accounts"]),
            "user_settings": copy.deepcopy(self._state["user_settings"]),
            "error_logs": list(self._state["error_logs"][-100:]),
            "bot_config": copy.deepcopy(self._state["bot_config"]),
        }
        await asyncio.to_thread(self._write_snapshot_sync, snapshot)

    async def connect(self) -> str:
        """Connects to MongoDB if MONGO_URI is provided and syncs into memory cache."""
        if MONGO_URI and AsyncIOMotorClient is not None:
            try:
                self.mongo_client = AsyncIOMotorClient(
                    MONGO_URI, serverSelectionTimeoutMS=6000
                )
                await self.mongo_client.admin.command("ping")
                self.db = self.mongo_client[MONGO_DB_NAME]
                self.use_mongo = True

                fresh_accs: Dict[str, Dict[str, Any]] = {}
                async for doc in self.db.accounts.find({}):
                    doc.pop("_id", None)
                    dec = self._decrypt_doc(doc)
                    oid = int(dec.get("owner_id", 0))
                    aid = str(dec.get("account_id") or "")
                    if not aid:
                        continue
                    dec["account_id"] = aid
                    dec["owner_id"] = oid
                    fresh_accs[self.make_storage_key(oid, aid)] = dec

                fresh_settings: Dict[str, Dict[str, Any]] = {}
                async for doc in self.db.user_settings.find({}):
                    uid = str(doc.get("owner_id") or doc.get("_id"))
                    doc.pop("_id", None)
                    fresh_settings[uid] = self._decrypt_settings(doc)

                self._state["accounts"] = fresh_accs
                self._state["user_settings"] = fresh_settings

                cfg_doc = await self.db.bot_config.find_one({"_id": "global"})
                if isinstance(cfg_doc, dict):
                    cfg_doc.pop("_id", None)
                    self._state["bot_config"].update(cfg_doc)

                await self._save_local_async()
                return f"MongoDB ({MONGO_DB_NAME} • AES-256)"
            except Exception:
                self.use_mongo = False
        return "Local Vault (AES-256)"

    # ─── User Settings (Scope, Predefined 2FA, Auto-2FA Default OFF, Whitelist, Gmails, Proxies) ──
    def _default_user_settings(self, owner_id: int) -> Dict[str, Any]:
        return {
            "owner_id": int(owner_id),
            "selected_account_id": "ALL",
            "predefined_2fa": DEFAULT_PREDEFINED_2FA,
            "predefined_2fa_hint": DEFAULT_2FA_HINT,
            "auto_2fa_enabled": False,     # OFF by default — user opts in explicitly!
            "global_whitelist": [],
            "gmail_slots": [],
            "proxy_enabled": False,
            "proxies": [],
            "health_report_hours": DEFAULT_HEALTH_REPORT_HOURS,
            "last_health_report_at": int(time.time()),
            "updated_at": int(time.time()),
        }

    async def get_user_settings(self, owner_id: int) -> Dict[str, Any]:
        uid = str(owner_id)
        async with self._lock:
            if uid not in self._state["user_settings"]:
                self._state["user_settings"][uid] = self._default_user_settings(owner_id)
                await self._save_local_async()
                if self.use_mongo:
                    await self.db.user_settings.update_one(
                        {"owner_id": int(owner_id)},
                        {"$set": self._encrypt_settings(self._state["user_settings"][uid])},
                        upsert=True,
                    )
            settings = copy.deepcopy(self._state["user_settings"][uid])
            for k, v in self._default_user_settings(owner_id).items():
                settings.setdefault(k, copy.deepcopy(v))
            return settings

    async def update_user_settings(self, owner_id: int, updates: Dict[str, Any]) -> Dict[str, Any]:
        uid = str(owner_id)
        async with self._lock:
            current = self._state["user_settings"].get(uid) or self._default_user_settings(owner_id)
            current.update(updates)
            current["owner_id"] = int(owner_id)
            current["updated_at"] = int(time.time())
            self._state["user_settings"][uid] = current
            await self._save_local_async()
            if self.use_mongo:
                await self.db.user_settings.update_one(
                    {"owner_id": int(owner_id)},
                    {"$set": self._encrypt_settings(current)},
                    upsert=True,
                )
            return copy.deepcopy(current)

    # ─── Account CRUD Operations (Strict Composite Isolation) ────────────────
    async def upsert_account(self, account_data: Dict[str, Any]) -> Dict[str, Any]:
        owner_id = int(account_data.get("owner_id") or 0)
        acc_id = str(account_data.get("account_id") or account_data.get("user_id") or secrets.token_hex(4).upper())
        storage_key = self.make_storage_key(owner_id, acc_id)
        account_data["account_id"] = acc_id
        account_data["owner_id"] = owner_id

        async with self._lock:
            existing = self._state["accounts"].get(storage_key, {})
            merged = {**existing, **account_data, "updated_at": int(time.time())}
            merged["storage_key"] = storage_key
            merged.setdefault("hex_id", existing.get("hex_id") or secrets.token_hex(3).upper())
            merged.setdefault("created_at", int(time.time()))
            merged.setdefault("status", "active")
            merged.setdefault("guard_enabled", True)
            merged.setdefault("account_whitelist", [])
            merged.setdefault("temp_whitelisted_hashes", [])
            merged.setdefault("login_window_until", 0)
            merged.setdefault("pre_window_hashes", [])
            merged.setdefault("scheduled_24h_at", 0)
            merged.setdefault("scheduled_24h_reason", "")
            merged.setdefault("two_fa_password", "")
            merged.setdefault("linked_email", "")
            merged.setdefault("temp_mail_account", None)
            merged.setdefault("stats_blocked_otps", 0)
            merged.setdefault("stats_kicked_devices", 0)
            merged.setdefault("last_kill_ms", 0.0)
            merged.setdefault("last_intruder_details", "")
            merged.setdefault("alerted_24h_hashes", {})
            merged.setdefault("assigned_proxy", None)

            self._state["accounts"][storage_key] = merged
            await self._save_local_async()
            if self.use_mongo:
                await self.db.accounts.update_one(
                    {"owner_id": owner_id, "account_id": acc_id},
                    {"$set": self._encrypt_doc(merged)},
                    upsert=True,
                )
            return dict(merged)

    async def get_account(self, account_id: str, owner_id: Optional[int] = None) -> Optional[Dict[str, Any]]:
        key = str(account_id).lstrip("#")

        # Direct composite key hit when owner_id is known
        if owner_id is not None:
            skey = self.make_storage_key(int(owner_id), key)
            if skey in self._state["accounts"]:
                return dict(self._state["accounts"][skey])
            # Also check if caller passed composite key directly
            if key in self._state["accounts"] and int(self._state["accounts"][key].get("owner_id", 0)) == int(owner_id):
                return dict(self._state["accounts"][key])
            # Fallback search strictly scoped to this owner_id
            for cand in self._state["accounts"].values():
                if int(cand.get("owner_id", 0)) != int(owner_id):
                    continue
                if (
                    str(cand.get("account_id", "")) == key
                    or str(cand.get("hex_id", "")).upper() == key.upper()
                    or str(cand.get("phone", "")) == key
                ):
                    return dict(cand)
            return None

        # Unscoped lookup (internal guard/background loop): check exact composite key first
        if key in self._state["accounts"]:
            return dict(self._state["accounts"][key])
        for cand in self._state["accounts"].values():
            if (
                str(cand.get("account_id", "")) == key
                or str(cand.get("hex_id", "")).upper() == key.upper()
                or str(cand.get("phone", "")) == key
            ):
                return dict(cand)
        return None

    async def list_accounts(self, owner_id: Optional[int] = None) -> List[Dict[str, Any]]:
        results = []
        for acc in self._state["accounts"].values():
            if owner_id is None or int(acc.get("owner_id", 0)) == int(owner_id):
                results.append(dict(acc))
        results.sort(key=lambda x: x.get("created_at", 0), reverse=True)
        return results

    async def delete_account(self, account_id: str, owner_id: Optional[int] = None) -> bool:
        acc = await self.get_account(account_id, owner_id=owner_id)
        if not acc:
            return False
        oid = int(acc["owner_id"])
        acc_id = str(acc["account_id"])
        skey = self.make_storage_key(oid, acc_id)
        sess_str = str(acc.get("session_string") or "")

        async with self._lock:
            self._state["accounts"].pop(skey, None)
            uid = str(oid)
            if uid in self._state["user_settings"]:
                if self._state["user_settings"][uid].get("selected_account_id") == acc_id:
                    self._state["user_settings"][uid]["selected_account_id"] = "ALL"
            await self._save_local_async()
            if self.use_mongo:
                await self.db.accounts.delete_one({"owner_id": oid, "account_id": acc_id})
        if sess_str:
            prune_session_lock(sess_str)
        return True

    async def resolve_target_accounts(self, owner_id: int) -> Tuple[str, List[Dict[str, Any]]]:
        settings = await self.get_user_settings(owner_id)
        all_accs = await self.list_accounts(owner_id)
        selected_id = settings.get("selected_account_id", "ALL")

        if selected_id != "ALL":
            for acc in all_accs:
                if str(acc["account_id"]) == str(selected_id) or str(acc.get("hex_id")) == str(selected_id):
                    return (f"Single Account ({acc.get('phone') or acc['account_id']})", [acc])
            await self.update_user_settings(owner_id, {"selected_account_id": "ALL"})

        return (f"All Accounts ({len(all_accs)})", all_accs)

    # ─── 1-Tap Backup & Restore (Strict Non-Admin Owner Enforcement) ─────────
    async def export_backup_payload(self, owner_id: int, include_all_users: bool = False) -> Dict[str, Any]:
        if include_all_users:
            accounts = {k: self._encrypt_doc(v) for k, v in self._state["accounts"].items()}
            user_settings = {k: self._encrypt_settings(v) for k, v in self._state["user_settings"].items()}
        else:
            accounts = {
                k: self._encrypt_doc(v)
                for k, v in self._state["accounts"].items()
                if int(v.get("owner_id", 0)) == int(owner_id)
            }
            uid = str(owner_id)
            user_settings = {uid: self._encrypt_settings(await self.get_user_settings(owner_id))}

        return {
            "backup_format": "Shield_Guard_v3_Encrypted",
            "exported_at": int(time.time()),
            "owner_id": int(owner_id),
            "accounts_count": len(accounts),
            "accounts": accounts,
            "user_settings": user_settings,
        }

    async def import_backup_payload(
        self, owner_id: int, payload: Dict[str, Any], is_admin: bool = False
    ) -> Tuple[int, int]:
        if not isinstance(payload, dict) or "accounts" not in payload:
            raise ValueError("Invalid Shield Guard backup file structure.")

        accounts_in = payload.get("accounts") or {}
        settings_in = payload.get("user_settings") or {}
        if not isinstance(accounts_in, dict) or not isinstance(settings_in, dict):
            raise ValueError("Invalid Shield Guard backup file structure.")

        # Validate & decrypt entire payload in memory BEFORE mutating live state
        validated_accs = []
        for acc_key, acc_doc in accounts_in.items():
            if not isinstance(acc_doc, dict) or not acc_doc.get("session_string"):
                continue
            raw_sess = str(acc_doc["session_string"])
            dec_sess = CIPHER.decrypt(raw_sess)
            if not dec_sess:
                raise ValueError("Backup decryption failed — check ENCRYPTION_KEY.")
            dec_doc = self._decrypt_doc(dict(acc_doc))
            dec_doc["session_string"] = dec_sess
            raw_aid = str(dec_doc.get("account_id") or str(acc_key).split(":")[-1])
            dec_doc["account_id"] = raw_aid
            dec_doc["owner_id"] = int(dec_doc.get("owner_id") or owner_id) if is_admin else int(owner_id)
            validated_accs.append(dec_doc)

        validated_settings = []
        for _uid, s_doc in settings_in.items():
            if not isinstance(s_doc, dict):
                continue
            dec_s = self._decrypt_settings(dict(s_doc))
            target_uid = int(dec_s.get("owner_id") or owner_id) if is_admin else int(owner_id)
            validated_settings.append((target_uid, dec_s))

        restored_accs = 0
        restored_settings = 0
        for acc_doc in validated_accs:
            await self.upsert_account(acc_doc)
            restored_accs += 1
        for target_uid, dec_s in validated_settings:
            await self.update_user_settings(target_uid, dec_s)
            restored_settings += 1

        return restored_accs, restored_settings

    async def log_error(self, entry: Dict[str, Any]) -> None:
        async with self._lock:
            self._state["error_logs"].append(entry)
            self._state["error_logs"] = self._state["error_logs"][-100:]
            await self._save_local_async()

    # ─── Global Bot Admin Config & Throttled User Registry ───────────────────
    def get_bot_config_sync(self) -> Dict[str, Any]:
        return dict(self._state.get("bot_config") or {})

    async def get_bot_config(self) -> Dict[str, Any]:
        async with self._lock:
            return dict(self._state.get("bot_config") or {})

    async def update_bot_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        async with self._lock:
            cfg = self._state.setdefault("bot_config", {})
            cfg.update(updates)
            await self._save_local_async()
            if self.use_mongo:
                await self.db.bot_config.update_one(
                    {"_id": "global"}, {"$set": cfg}, upsert=True
                )
            return dict(cfg)

    async def register_user_activity(self, user_id: int, username: str = "", first_name: str = "") -> None:
        """Throttled in-memory check so clicking buttons never triggers full DB writes on every tap."""
        if not user_id:
            return
        uid = str(int(user_id))
        now = time.time()
        last_ts = self._activity_last_persisted.get(uid, 0.0)
        known_existing = (self._state.get("bot_config") or {}).get("known_users", {}).get(uid)
        if known_existing and (now - last_ts) < ACTIVITY_WRITE_THROTTLE_SECONDS:
            if known_existing.get("username") == (username or known_existing.get("username", "")):
                return

        self._activity_last_persisted[uid] = now
        async with self._lock:
            cfg = self._state.setdefault("bot_config", {})
            known = cfg.setdefault("known_users", {})
            prev = known.get(uid) or {}
            known[uid] = {
                "user_id": int(user_id),
                "username": username or prev.get("username", ""),
                "first_name": first_name or prev.get("first_name", "User"),
                "first_seen": prev.get("first_seen") or int(now),
                "last_seen": int(now),
            }
            if self.use_mongo:
                await self.db.bot_config.update_one(
                    {"_id": "global"}, {"$set": {f"known_users.{uid}": known[uid]}}, upsert=True
                )
            else:
                await self._save_local_async()

    async def get_recent_errors(self, limit: int = 10) -> List[Dict[str, Any]]:
        async with self._lock:
            return list(self._state.get("error_logs", []))[-limit:]


db = DatabaseManager()
