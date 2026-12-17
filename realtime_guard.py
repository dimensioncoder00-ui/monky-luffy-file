"""
Shield Guard — Dual-Layer <0.5s Real-Time Account Guard & Anti-Spam Notifier (`realtime_guard.py`)
- Per-account `asyncio.Lock` + 12-second raw-update debounce prevents handler pile-up.
- Persisted `alerted_24h_hashes` guarantees 24h-locked devices NEVER trigger repeated spam alerts.
- Strict `UpdateServiceNotification` filter reacts only to genuine login/device/session notices.
- Sticky Proxy support routes guarded accounts through their assigned proxy when enabled.
"""
import asyncio
import html
import random
import time
from typing import Dict, Any, Optional, Callable, Awaitable, List, Tuple

from telethon import TelegramClient, events, functions, types, errors

from config import SLOW_SCAN_INTERVAL_SECONDS, MAX_PERSISTENT_GUARD_CLIENTS, get_brand_name
from database import db
from device_profiles import is_authorization_whitelisted
from proxy_manager import pick_sticky_proxy_for_account
from mtproto_engine import (
    build_telethon_client_from_record,
    extract_otp_from_text,
    explain_session_terminate_error,
    configure_account_2fa,
    kick_all_other_authorizations,
)

LOGIN_EVENT_KEYWORDS = (
    "new login",
    "logged in",
    "new device",
    "login code",
    "unauthorized",
    "session",
    "authorization",
)

RAW_UPDATE_DEBOUNCE_SECONDS = 12.0
LOCK_24H_ALERT_COOLDOWN_SECONDS = 6 * 3600


def _fmt_location(ip: str, country: str) -> str:
    clean_ip = (ip or "").strip()
    clean_cty = (country or "").strip()
    if clean_ip and clean_ip.lower() != "hidden" and clean_cty:
        return f"<code>{html.escape(clean_ip)}</code> ({html.escape(clean_cty)})"
    if clean_ip and clean_ip.lower() != "hidden":
        return f"<code>{html.escape(clean_ip)}</code>"
    if clean_cty:
        return html.escape(clean_cty)
    return "Location Hidden"



def classify_session_exception(exc: Exception) -> Tuple[str, str]:
    """
    Classifies a Telethon exception into (status, human_reason):
    status is 'dead' (terminal — stop reconnecting!) or 'warning' (transient — retry with backoff).
    """
    if isinstance(exc, errors.UserDeactivatedBanError):
        return "dead", "🚫 Account Banned / Frozen by Telegram"
    if isinstance(exc, errors.UserDeactivatedError):
        return "dead", "🗑 Account Deleted / Deactivated"
    if isinstance(exc, errors.PhoneNumberBannedError):
        return "dead", "🚫 Phone Number Banned by Telegram"
    if isinstance(exc, errors.SessionRevokedError):
        return "dead", "🔓 Session Revoked (Logged out from another device)"
    if isinstance(exc, errors.AuthKeyUnregisteredError):
        return "dead", "💀 Session Logged Out / Terminated"
    if isinstance(exc, errors.SessionExpiredError):
        return "dead", "⌛ Session Expired"
    if isinstance(exc, errors.AuthKeyDuplicatedError):
        return "dead", "⚠️ AuthKey Duplicated (Same session used in 2 places at once)"
    if isinstance(exc, errors.UnauthorizedError):
        return "dead", "💀 Unauthorized / Session Logged Out"
    if isinstance(exc, errors.FloodWaitError):
        secs = getattr(exc, "seconds", 60)
        return "warning", f"⏳ Temporary FloodWait ({secs}s — Skipped safely)"
    name = type(exc).__name__
    msg = str(exc) or name
    low = msg.lower()
    if any(k in low for k in ("auth_key_unregistered", "session_revoked", "user_deactivated", "auth_key_duplicated")):
        if "user_deactivated_ban" in low:
            return "dead", "🚫 Account Banned / Frozen by Telegram"
        if "user_deactivated" in low:
            return "dead", "🗑 Account Deleted / Deactivated"
        if "session_revoked" in low:
            return "dead", "🔓 Session Revoked (Logged out from another device)"
        if "auth_key_duplicated" in low:
            return "dead", "⚠️ AuthKey Duplicated (Used in 2 places)"
        return "dead", "💀 Session Logged Out / Terminated"
    return "warning", f"🌐 Temporary Network/Proxy Error ({name})"


def _fmt_ago(ts: int) -> str:
    if not ts:
        return "just now"
    diff = max(0, int(time.time()) - int(ts))
    if diff < 60:
        return f"{diff}s ago"
    if diff < 3600:
        return f"{diff // 60}m ago"
    if diff < 86400:
        return f"{diff // 3600}h ago"
    return f"{diff // 86400}d ago"


class RealtimeGuardEngine:
    def __init__(self) -> None:
        self.clients: Dict[str, TelegramClient] = {}
        self._acc_locks: Dict[str, asyncio.Lock] = {}
        self._last_raw_check: Dict[str, float] = {}
        self._alerted_24h_cache: Dict[str, Dict[str, float]] = {}
        self._reconnect_backoff: Dict[str, float] = {}
        self._health_running_owners: set = set()
        self.notify_callback: Optional[Callable[[int, str, Optional[Any]], Awaitable[None]]] = None
        self._scheduler_task: Optional[asyncio.Task] = None
        self._running = False

    def _get_acc_lock(self, acc_id: str) -> asyncio.Lock:
        if acc_id not in self._acc_locks:
            self._acc_locks[acc_id] = asyncio.Lock()
        return self._acc_locks[acc_id]

    def set_notifier(
        self, callback: Callable[[int, str, Optional[Any]], Awaitable[None]]
    ) -> None:
        self.notify_callback = callback

    async def _notify_owner(
        self, owner_id: int, html_text: str, reply_markup: Optional[Any] = None
    ) -> None:
        if self.notify_callback and owner_id:
            try:
                await self.notify_callback(int(owner_id), html_text, reply_markup)
            except Exception:
                pass

    def _is_24h_hash_recently_alerted(self, acc_id: str, acc_record: Dict[str, Any], h_str: str) -> bool:
        now = time.time()
        mem_map = self._alerted_24h_cache.get(acc_id, {})
        if h_str in mem_map and (now - mem_map[h_str]) < LOCK_24H_ALERT_COOLDOWN_SECONDS:
            return True
        persisted = acc_record.get("alerted_24h_hashes") or {}
        if isinstance(persisted, dict) and h_str in persisted:
            if (now - float(persisted[h_str] or 0)) < LOCK_24H_ALERT_COOLDOWN_SECONDS:
                return True
        return False

    async def _mark_24h_hashes_alerted(self, acc_id: str, acc_record: Dict[str, Any], hashes: List[str]) -> None:
        if not hashes:
            return
        now = time.time()
        mem_map = self._alerted_24h_cache.setdefault(acc_id, {})
        persisted = dict(acc_record.get("alerted_24h_hashes") or {})
        for h in hashes:
            mem_map[str(h)] = now
            persisted[str(h)] = now
        await db.upsert_account({**acc_record, "alerted_24h_hashes": persisted})

    def clear_24h_alert_cache(self, acc_id: str) -> None:
        self._alerted_24h_cache.pop(str(acc_id), None)

    async def _record_account_health(
        self, acc: Dict[str, Any], status: str, reason: str = ""
    ) -> Dict[str, Any]:
        now = int(time.time())
        updates: Dict[str, Any] = {
            **acc,
            "health_status": status,
            "health_reason": reason,
            "health_checked_at": now,
        }
        if status == "dead":
            if not acc.get("health_dead_at"):
                updates["health_dead_at"] = now
        elif status == "active":
            updates["health_dead_at"] = 0
            updates["health_reason"] = ""
        return await db.upsert_account(updates)


    async def start_all(self) -> int:
        self._running = True
        accounts = await db.list_accounts()
        started = 0
        for acc in accounts:
            if acc.get("health_status") == "dead":
                continue
            if acc.get("guard_enabled", True) and started < MAX_PERSISTENT_GUARD_CLIENTS:
                ok = await self.start_guard_for_account(acc["account_id"], owner_id=acc.get("owner_id"))
                if ok:
                    started += 1
                await asyncio.sleep(random.uniform(1.2, 2.4))

        if not self._scheduler_task or self._scheduler_task.done():
            self._scheduler_task = asyncio.create_task(self._background_guard_and_24h_loop())
        return started

    async def stop_all(self) -> None:
        self._running = False
        if self._scheduler_task and not self._scheduler_task.done():
            self._scheduler_task.cancel()
        for acc_id in list(self.clients.keys()):
            await self.stop_guard_for_account(acc_id)

    async def stop_guard_for_account(self, account_id: str, owner_id: Optional[int] = None) -> None:
        gkey = f"{int(owner_id)}:{account_id}" if owner_id is not None else str(account_id)
        client = self.clients.pop(gkey, None) or self.clients.pop(str(account_id), None)
        lock = self._acc_locks.get(gkey)
        if lock and not lock.locked():
            self._acc_locks.pop(gkey, None)
        self._last_raw_check.pop(gkey, None)
        if client:
            try:
                await client.disconnect()
            except Exception:
                pass

    async def restart_all_for_owner(self, owner_id: int) -> int:
        accs = await db.list_accounts(owner_id)
        restarted = 0
        for acc in accs:
            if acc.get("guard_enabled", True):
                ok = await self.start_guard_for_account(acc["account_id"], owner_id=acc.get("owner_id"))
                if ok:
                    restarted += 1
        return restarted

    def _build_intrusion_alert_keyboard(
        self, acc_id: str, extra_devices: List[Dict[str, Any]]
    ) -> Any:
        from ui import cbtn, COLOR_GREEN, COLOR_RED, COLOR_BLUE
        from aiogram.types import InlineKeyboardMarkup

        rows = []
        for dev in (extra_devices or [])[:3]:
            h = dev.get("hash", 0)
            d_name = str(dev.get("device_model") or "Device")[:16]
            if h:
                rows.append([
                    cbtn(f"✅ Whitelist {d_name}", callback_data=f"dev:wl1:{acc_id}:{h}", color=COLOR_GREEN),
                    cbtn("🌟 Always Safe (All)", callback_data=f"dev:wl_global:{acc_id}:{h}", color=COLOR_GREEN),
                ])
                if dev.get("failed_kick"):
                    rows.append([
                        cbtn(f"🥾 Retry Logout ({d_name})", callback_data=f"dev:kick1:{acc_id}:{h}", color=COLOR_RED),
                    ])

        rows.append([
            cbtn("📱 View Active Devices", callback_data=f"dev:acc_active:{acc_id}", color=COLOR_BLUE),
            cbtn("⏱ 70s Login Window", callback_data=f"lw:acc_open:{acc_id}:70", color=COLOR_GREEN),
        ])
        return InlineKeyboardMarkup(inline_keyboard=rows)

    async def start_guard_for_account(self, account_id: str, owner_id: Optional[int] = None) -> bool:
        acc = await db.get_account(str(account_id), owner_id=owner_id)
        if not acc or not acc.get("guard_enabled", True):
            return False
        acc_id = str(acc["account_id"])
        gkey = f"{int(acc['owner_id'])}:{acc_id}"
        await self.stop_guard_for_account(acc_id, owner_id=int(acc['owner_id']))
        if not acc or not acc.get("guard_enabled", True):
            return False

        owner_settings = await db.get_user_settings(int(acc.get("owner_id", 0)))
        sticky_proxy = pick_sticky_proxy_for_account(acc, owner_settings)
        if sticky_proxy and acc.get("assigned_proxy") != sticky_proxy:
            acc = await db.upsert_account({**acc, "assigned_proxy": sticky_proxy})

        client = build_telethon_client_from_record(
            acc, receive_updates=True, proxy_dict=sticky_proxy
        )
        try:
            await asyncio.wait_for(client.connect(), timeout=15)
            if not await asyncio.wait_for(client.is_user_authorized(), timeout=12):
                await client.disconnect()
                await self._record_account_health(
                    acc, "dead", "💀 Session Logged Out / Terminated"
                )
                return False
            self._reconnect_backoff.pop(gkey, None)
            if acc.get("health_status") != "active":
                acc = await self._record_account_health(acc, "active", "")

            @client.on(events.NewMessage(from_users=[777000]))
            async def _on_telegram_service_msg(event: events.NewMessage.Event) -> None:
                async with self._get_acc_lock(acc_id):
                    t0 = time.perf_counter()
                    fresh_acc = await db.get_account(acc_id, owner_id=int(acc['owner_id']))
                    if not fresh_acc:
                        return
                    owner_id = int(fresh_acc.get("owner_id", 0))
                    raw_text = getattr(event.message, "message", "") or ""
                    code = extract_otp_from_text(raw_text)

                    now = int(time.time())
                    in_login_window = int(fresh_acc.get("login_window_until", 0)) > now

                    if in_login_window:
                        rem_s = int(fresh_acc["login_window_until"]) - now
                        two_fa = fresh_acc.get("two_fa_password") or "Not Set"
                        await self._notify_owner(
                            owner_id,
                            f"🟢 <b>Login Window Active ({rem_s}s remaining)</b>\n"
                            f"━━━━━━━━━━━━━━━━━━━━━━\n"
                            f"📞 <b>Account:</b> {fresh_acc.get('country_flag', '🌍')} <code>{fresh_acc.get('phone')}</code> (<code>#{fresh_acc.get('hex_id', acc_id[:6])}</code>)\n"
                            f"🔢 <b>Incoming Login OTP:</b> <code>{code or 'See Notification'}</code>\n"
                            f"🔑 <b>2FA Password:</b> <code>{html.escape(two_fa)}</code>\n\n"
                            f"✅ <i>Sign in now — your new device will be automatically whitelisted!</i>",
                        )
                        await self._auto_whitelist_newest_device(client, fresh_acc)
                        return

                    cfg = db.get_bot_config_sync()
                    if int(cfg.get("global_guard_paused_until", 0)) > int(time.time()):
                        return
                    if not fresh_acc.get("guard_enabled", True):
                        return

                    otp_destroyed = False
                    if code:
                        try:
                            await client(functions.auth.InvalidateSignInCodesRequest(codes=[str(code)]))
                            otp_destroyed = True
                        except Exception:
                            try:
                                await client(functions.account.InvalidateSignInCodesRequest(codes=[str(code)]))
                                otp_destroyed = True
                            except Exception:
                                pass
                    try:
                        await client.delete_messages(777000, [event.message.id], revoke=True)
                    except Exception:
                        pass

                    sweep_res = await self._sweep_and_kick_intruders(
                        client, fresh_acc, skip_known_24h=True
                    )
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

                    kicked_list = sweep_res["kicked_devices"]
                    new_failed_list = sweep_res["failed_kicks"]
                    hit_24h = sweep_res["hit_24h"]

                    updates: Dict[str, Any] = {
                        "stats_blocked_otps": int(fresh_acc.get("stats_blocked_otps", 0)) + (1 if code else 0),
                        "stats_kicked_devices": int(fresh_acc.get("stats_kicked_devices", 0)) + len(kicked_list),
                        "last_kill_ms": elapsed_ms,
                    }
                    if hit_24h and not fresh_acc.get("scheduled_24h_at"):
                        updates["scheduled_24h_at"] = int(time.time()) + 24 * 3600 + 60
                        updates["scheduled_24h_reason"] = "Intruder Auto-Kick + Predefined 2FA after 24h"
                    fresh_acc = await db.upsert_account({**fresh_acc, **updates})
                    if new_failed_list:
                        await self._mark_24h_hashes_alerted(
                            acc_id, fresh_acc, [str(f["hash"]) for f in new_failed_list]
                        )

                    if not (code or kicked_list or new_failed_list):
                        return

                    lines = [
                        f"<blockquote>🛡️ <b>{html.escape(get_brand_name().upper())} — REAL-TIME INTRUSION REPORT</b>",
                        "━━━━━━━━━━━━━━━━━━━━━━━━",
                        f"📞 <b>Account:</b> {fresh_acc.get('country_flag', '🌍')} <code>{fresh_acc.get('phone')}</code> "
                        f"({fresh_acc.get('country_name', '')} • 📅 {fresh_acc.get('creation_year', 'Unknown')})",
                        f"⚡ <b>Reaction Speed:</b> <code>{elapsed_ms} ms</code>",
                    ]
                    if code:
                        lines.append(
                            f"🔥 <b>Unauthorized OTP Blocked:</b> <code>{code}</code> "
                            f"({'Destroyed &amp; Deleted' if otp_destroyed else 'Deleted from 777000'})"
                        )
                    if kicked_list:
                        lines.append("\n🥾 <b>Logged Out Intruder Device(s):</b>")
                        for kd in kicked_list[:5]:
                            lines.append(
                                f" • 📱 <b>{html.escape(kd['device_model'])}</b> (<code>{html.escape(kd['app_name'])}</code>)\n"
                                f"   └ 🌐 {_fmt_location(kd['ip'], kd['country'])} — <b>LOGGED OUT ✅</b>"
                            )
                    if new_failed_list:
                        lines.append("\n⏳ <b>24-Hour New-Session Rule (Auto-Kick Queued):</b>")
                        for fk in new_failed_list[:4]:
                            lines.append(
                                f" • 📱 <b>{html.escape(fk['device_model'])}</b> — {_fmt_location(fk['ip'], fk['country'])}"
                            )
                        lines.append(
                            "<i>Bot session is under 24h old, so Telegram blocks kicking older devices until 24h completes. "
                            "Auto-kick &amp; 2FA lockdown are scheduled automatically — no repeated alerts will be sent.</i>"
                        )
                    lines.append("━━━━━━━━━━━━━━━━━━━━━━━━")
                    lines.append("💡 <i>Tap below to Whitelist, View Active Devices, or Open 70s Login Window:</i></blockquote>")

                    kb = self._build_intrusion_alert_keyboard(acc_id, kicked_list + new_failed_list)
                    await self._notify_owner(owner_id, "\n".join(lines), reply_markup=kb)

            @client.on(events.Raw(types=[types.UpdateNewAuthorization, types.UpdateServiceNotification]))
            async def _on_raw_auth_update(update: Any) -> None:
                if isinstance(update, types.UpdateServiceNotification):
                    msg_low = str(getattr(update, "message", "") or "").lower()
                    if not any(kw in msg_low for kw in LOGIN_EVENT_KEYWORDS):
                        return

                now_mono = time.monotonic()
                if (now_mono - self._last_raw_check.get(acc_id, 0.0)) < RAW_UPDATE_DEBOUNCE_SECONDS:
                    return
                self._last_raw_check[acc_id] = now_mono

                lock = self._get_acc_lock(acc_id)
                if lock.locked():
                    return

                async with lock:
                    t0 = time.perf_counter()
                    fresh_acc = await db.get_account(acc_id, owner_id=int(acc['owner_id']))
                    if not fresh_acc:
                        return
                    owner_id = int(fresh_acc.get("owner_id", 0))
                    now = int(time.time())
                    in_login_window = int(fresh_acc.get("login_window_until", 0)) > now

                    if in_login_window:
                        newly_whitelisted = await self._auto_whitelist_newest_device(client, fresh_acc)
                        if newly_whitelisted:
                            await self._notify_owner(
                                owner_id,
                                f"✅ <b>Your New Device Is Now Whitelisted!</b>\n"
                                f"━━━━━━━━━━━━━━━━━━━━━━\n"
                                f"📞 <b>Account:</b> <code>{fresh_acc.get('phone')}</code>\n"
                                f"💻 <b>Trusted Device:</b> <code>{html.escape(newly_whitelisted)}</code>\n"
                                f"🟢 <b>Login Window stays open until timer ends (or tap Close Window).</b>",
                            )
                        return

                    cfg = db.get_bot_config_sync()
                    if int(cfg.get("global_guard_paused_until", 0)) > int(time.time()):
                        return
                    if not fresh_acc.get("guard_enabled", True):
                        return

                    sweep_res = await self._sweep_and_kick_intruders(
                        client, fresh_acc, skip_known_24h=True
                    )
                    kicked_list = sweep_res["kicked_devices"]
                    new_failed_list = sweep_res["failed_kicks"]
                    hit_24h = sweep_res["hit_24h"]

                    if not kicked_list and not new_failed_list:
                        return

                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    updates: Dict[str, Any] = {
                        "stats_kicked_devices": int(fresh_acc.get("stats_kicked_devices", 0)) + len(kicked_list),
                        "last_kill_ms": elapsed_ms,
                    }
                    if hit_24h and not fresh_acc.get("scheduled_24h_at"):
                        updates["scheduled_24h_at"] = int(time.time()) + 24 * 3600 + 60
                        updates["scheduled_24h_reason"] = "Intruder Auto-Kick + Predefined 2FA after 24h"
                    fresh_acc = await db.upsert_account({**fresh_acc, **updates})

                    if new_failed_list:
                        await self._mark_24h_hashes_alerted(
                            acc_id, fresh_acc, [str(f["hash"]) for f in new_failed_list]
                        )

                    lines = [
                        f"<blockquote>🚨 <b>{html.escape(get_brand_name().upper())} — UNKNOWN LOGIN DETECTED &amp; HANDLED!</b>",
                        "━━━━━━━━━━━━━━━━━━━━━━━━",
                        f"📞 <b>Account:</b> {fresh_acc.get('country_flag', '🌍')} <code>{fresh_acc.get('phone')}</code> "
                        f"({fresh_acc.get('country_name', '')} • 📅 {fresh_acc.get('creation_year', 'Unknown')})",
                        f"⚡ <b>Guard Speed:</b> <code>{elapsed_ms} ms</code>",
                        f"🔢 <b>Active Sessions Remaining:</b> <code>{1 + sweep_res['total_unwhitelisted_remaining']}</code> (Target: <code>1</code>)",
                    ]
                    if kicked_list:
                        lines.append("\n🥾 <b>Immediately Logged Out Device(s):</b>")
                        for kd in kicked_list[:5]:
                            lines.append(
                                f" • 📱 <b>{html.escape(kd['device_model'])}</b> (<code>{html.escape(kd['app_name'])}</code>)\n"
                                f"   └ 🌐 {_fmt_location(kd['ip'], kd['country'])} — <b>LOGGED OUT ✅</b>"
                            )
                    if new_failed_list:
                        lines.append("\n⏳ <b>Could Not Kick Immediately (24h New-Session Rule):</b>")
                        for fk in new_failed_list[:4]:
                            lines.append(
                                f" • 📱 <b>{html.escape(fk['device_model'])}</b> — {_fmt_location(fk['ip'], fk['country'])}"
                            )
                        lines.append(
                            "\n💡 <i>Current bot session is under 24h old (<code>FRESH_RESET_AUTHORISATION_FORBIDDEN</code>). "
                            "Auto-kick &amp; 2FA lockdown are scheduled automatically after 24h. "
                            "If these are your own devices, tap Whitelist below:</i>"
                        )
                    lines.append("━━━━━━━━━━━━━━━━━━━━━━━━</blockquote>")

                    kb = self._build_intrusion_alert_keyboard(acc_id, kicked_list + new_failed_list)
                    await self._notify_owner(owner_id, "\n".join(lines), reply_markup=kb)

            self.clients[gkey] = client
            return True
        except Exception as exc:
            try:
                await client.disconnect()
            except Exception:
                pass
            status, reason = classify_session_exception(exc)
            if status == "dead":
                await self._record_account_health(acc, "dead", reason)
            else:
                # Anti-freeze backoff: do NOT hammer Telegram every 30s on network/FloodWait errors
                wait_s = getattr(exc, "seconds", 0)
                cooldown = max(300, int(wait_s) + 60) if wait_s else 600
                self._reconnect_backoff[gkey] = time.time() + cooldown
                await self._record_account_health(acc, "warning", reason)
            return False

    async def _sweep_and_kick_intruders(
        self,
        client: TelegramClient,
        acc_record: Dict[str, Any],
        skip_known_24h: bool = True,
    ) -> Dict[str, Any]:
        acc_id = str(acc_record["account_id"])
        kicked_devices: List[Dict[str, Any]] = []
        failed_kicks: List[Dict[str, Any]] = []
        skipped_known_24h_count = 0
        hit_24h = False

        try:
            owner_settings = await db.get_user_settings(int(acc_record.get("owner_id", 0)))
            global_wl = owner_settings.get("global_whitelist", [])
            auths = await client(functions.account.GetAuthorizationsRequest())
            for a in auths.authorizations:
                if a.current:
                    continue
                if is_authorization_whitelisted(
                    a,
                    global_whitelist=global_wl,
                    account_whitelist=acc_record.get("account_whitelist", []),
                    temp_whitelisted_hashes=acc_record.get("temp_whitelisted_hashes", []),
                ):
                    continue

                h_str = str(int(a.hash))
                if skip_known_24h and self._is_24h_hash_recently_alerted(acc_id, acc_record, h_str):
                    skipped_known_24h_count += 1
                    hit_24h = True
                    continue

                dev_info = {
                    "hash": int(a.hash),
                    "device_model": a.device_model or "Unknown Device",
                    "app_name": a.app_name or "Telegram",
                    "platform": f"{a.platform or ''} {a.system_version or ''}".strip(),
                    "ip": a.ip or "",
                    "country": a.country or "",
                }
                try:
                    await client(functions.account.ResetAuthorizationRequest(hash=a.hash))
                    kicked_devices.append({**dev_info, "failed_kick": False})
                except Exception as e:
                    short_code, reason = explain_session_terminate_error(e)
                    if "24H_NEW_SESSION_LOCK" in short_code or "FRESH_RESET" in short_code.upper():
                        hit_24h = True
                    failed_kicks.append({
                        **dev_info,
                        "failed_kick": True,
                        "short_code": short_code,
                        "reason": reason,
                    })
        except Exception as exc:
            st, rsn = classify_session_exception(exc)
            if st == "dead":
                await self._record_account_health(acc_record, "dead", rsn)
                await self.stop_guard_for_account(
                    str(acc_record["account_id"]), owner_id=acc_record.get("owner_id")
                )

        return {
            "kicked_devices": kicked_devices,
            "failed_kicks": failed_kicks,
            "hit_24h": hit_24h,
            "total_unwhitelisted_remaining": len(failed_kicks) + skipped_known_24h_count,
        }

    async def _auto_whitelist_newest_device(
        self, client: TelegramClient, acc_record: Dict[str, Any]
    ) -> Optional[str]:
        try:
            owner_settings = await db.get_user_settings(int(acc_record.get("owner_id", 0)))
            global_wl = owner_settings.get("global_whitelist", [])
            auths = await client(functions.account.GetAuthorizationsRequest())
            acc_wl = list(acc_record.get("account_whitelist", []))
            temp_hashes = list(acc_record.get("temp_whitelisted_hashes", []))
            pre_hashes = set(int(x) for x in (acc_record.get("pre_window_hashes") or []))

            for a in auths.authorizations:
                if a.current:
                    continue
                if int(a.hash) in pre_hashes:
                    continue
                if not is_authorization_whitelisted(a, global_wl, acc_wl, temp_hashes):
                    temp_hashes.append(int(a.hash))
                    if a.device_model and a.device_model not in acc_wl:
                        acc_wl.append(a.device_model)
                    # Keep login_window_until active until timer expires or user closes it manually
                    await db.upsert_account({
                        **acc_record,
                        "account_whitelist": acc_wl,
                        "temp_whitelisted_hashes": temp_hashes,
                    })
                    return f"{a.device_model} ({a.platform} • {a.country or a.ip or 'Verified'})"
        except Exception:
            pass
        return None

    async def open_smart_login_window(
        self, account_id: str, duration_seconds: int, owner_id: Optional[int] = None
    ) -> Optional[Dict[str, Any]]:
        acc = await db.get_account(account_id, owner_id=owner_id)
        if not acc:
            return None
        acc_id = str(acc["account_id"])
        pre_hashes: List[int] = []
        gkey_lw = f"{int(acc['owner_id'])}:{acc_id}"
        cl = self.clients.get(gkey_lw) or self.clients.get(acc_id)
        if cl and cl.is_connected():
            try:
                auths = await cl(functions.account.GetAuthorizationsRequest())
                pre_hashes = [int(a.hash) for a in auths.authorizations if not a.current]
            except Exception:
                pass
        until_ts = int(time.time()) + max(10, int(duration_seconds))
        updated = await db.upsert_account({
            **acc,
            "login_window_until": until_ts,
            "pre_window_hashes": pre_hashes,
        })
        if gkey_lw not in self.clients:
            await self.start_guard_for_account(acc_id, owner_id=int(acc['owner_id']))
        return updated

    async def run_health_report_for_owner(
        self, owner_id: int, manual: bool = False
    ) -> Tuple[str, Any]:
        """
        Zero-Freeze Session Health Audit for an owner's accounts:
        - Reuses already-connected persistent guard sockets (0 new handshakes!)
        - Skips already-dead accounts (0 unnecessary reconnects!)
        - Gently checks disconnected accounts 1-by-1 with 3.5-5.5s jitter + sticky proxy
        """
        from ui import build_health_report_keyboard

        owner_id = int(owner_id)
        settings = await db.get_user_settings(owner_id)
        interval_hrs = int(settings.get("health_report_hours", 12))
        accs = await db.list_accounts(owner_id)

        if not accs:
            kb = build_health_report_keyboard(0, interval_hrs)
            return (
                f"🩺 <b>{html.escape(get_brand_name())} — Session Health Report</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"📭 You have no accounts added yet.\n"
                f"⏱ <b>Auto-Report Schedule:</b> <code>{'Every ' + str(interval_hrs) + 'h' if interval_hrs > 0 else 'OFF'}</code>",
                kb,
            )

        if owner_id in self._health_running_owners:
            kb = build_health_report_keyboard(0, interval_hrs)
            return "⏳ A health check is already running for your accounts. Please wait a moment.", kb

        self._health_running_owners.add(owner_id)
        active_list: List[Dict[str, Any]] = []
        dead_list: List[Dict[str, Any]] = []
        warn_list: List[Dict[str, Any]] = []

        try:
            for acc in accs:
                acc_id = str(acc["account_id"])
                gkey = f"{owner_id}:{acc_id}"

                # 1. If already confirmed dead, do NOT reconnect-hammer it unless manual check
                if acc.get("health_status") == "dead" and not manual:
                    dead_list.append(acc)
                    continue

                # 2. Reuse already-connected persistent guard socket (ZERO new logins!)
                cl = self.clients.get(gkey)
                if cl and cl.is_connected():
                    try:
                        authed = await asyncio.wait_for(cl.is_user_authorized(), timeout=10)
                        if authed:
                            acc = await self._record_account_health(acc, "active", "")
                            active_list.append(acc)
                        else:
                            acc = await self._record_account_health(
                                acc, "dead", "💀 Session Logged Out / Terminated"
                            )
                            await self.stop_guard_for_account(acc_id, owner_id=owner_id)
                            dead_list.append(acc)
                    except Exception as exc:
                        st, rsn = classify_session_exception(exc)
                        acc = await self._record_account_health(acc, st, rsn)
                        if st == "dead":
                            await self.stop_guard_for_account(acc_id, owner_id=owner_id)
                            dead_list.append(acc)
                        else:
                            warn_list.append(acc)
                    await asyncio.sleep(random.uniform(1.2, 2.2))
                    continue

                # 3. Gently check disconnected account 1-by-1 with anti-freeze pacing
                sticky_proxy = pick_sticky_proxy_for_account(acc, settings)
                tmp_client = build_telethon_client_from_record(
                    acc, receive_updates=False, proxy_dict=sticky_proxy
                )
                try:
                    await asyncio.wait_for(tmp_client.connect(), timeout=15)
                    authed = await asyncio.wait_for(tmp_client.is_user_authorized(), timeout=12)
                    if authed:
                        acc = await self._record_account_health(acc, "active", "")
                        active_list.append(acc)
                    else:
                        acc = await self._record_account_health(
                            acc, "dead", "💀 Session Logged Out / Terminated"
                        )
                        dead_list.append(acc)
                except Exception as exc:
                    st, rsn = classify_session_exception(exc)
                    acc = await self._record_account_health(acc, st, rsn)
                    if st == "dead":
                        dead_list.append(acc)
                    else:
                        warn_list.append(acc)
                finally:
                    try:
                        await tmp_client.disconnect()
                    except Exception:
                        pass

                await asyncio.sleep(random.uniform(3.2, 5.2))

            await db.update_user_settings(owner_id, {"last_health_report_at": int(time.time())})
        finally:
            self._health_running_owners.discard(owner_id)

        sched_str = f"Every {interval_hrs}h" if interval_hrs > 0 else "OFF (Manual Only)"
        header_icon = "🚨" if dead_list else ("⚠️" if warn_list else "✅")
        lines = [
            f"<blockquote>{header_icon} <b>{html.escape(get_brand_name())} — Session Health Report</b>",
            f"━━━━━━━━━━━━━━━━━━━━━━━━",
            f"🟢 <b>Active:</b> <b>{len(active_list)}</b>  |  💀 <b>Dead / Logged Out:</b> <b>{len(dead_list)}</b>  |  ⚠️ <b>Warning:</b> <b>{len(warn_list)}</b>",
            f"⏱ <b>Auto-Report:</b> <code>{sched_str}</code>  |  🛡 <b>Anti-Freeze Mode:</b> <code>ON</code>",
        ]

        if dead_list:
            lines.append("")
            lines.append("<b>💀 Dead / Logged Out Sessions:</b>")
            for d in dead_list[:15]:
                flag = d.get("country_flag", "📱")
                phone = html.escape(str(d.get("phone") or d.get("account_id")))
                rsn = html.escape(str(d.get("health_reason") or "Session Logged Out"))
                ago = _fmt_ago(int(d.get("health_dead_at") or d.get("health_checked_at") or 0))
                lines.append(f"• {flag} <code>{phone}</code> — {rsn} <i>({ago})</i>")
            if len(dead_list) > 15:
                lines.append(f"<i>...and {len(dead_list) - 15} more dead session(s).</i>")

        if warn_list:
            lines.append("")
            lines.append("<b>⚠️ Temporary Warnings (Not Dead — Will Retry Safely):</b>")
            for w in warn_list[:8]:
                flag = w.get("country_flag", "📱")
                phone = html.escape(str(w.get("phone") or w.get("account_id")))
                rsn = html.escape(str(w.get("health_reason") or "Temporary Network Error"))
                lines.append(f"• {flag} <code>{phone}</code> — {rsn}")

        if not dead_list and not warn_list:
            lines.append("")
            lines.append("✨ <i>All sessions are alive and protected!</i>")

        lines.append("</blockquote>")
        kb = build_health_report_keyboard(len(dead_list), interval_hrs)
        return "\n".join(lines), kb

    async def _background_guard_and_24h_loop(self) -> None:
        last_slow_scan = time.time()
        last_health_tick = time.time()
        while self._running:
            try:
                now = int(time.time())
                all_accounts = await db.list_accounts()

                for acc in all_accounts:
                    acc_id = str(acc["account_id"])
                    owner_id = int(acc.get("owner_id", 0))
                    gkey_loop = f"{owner_id}:{acc_id}"

                    # Anti-freeze guard: NEVER reconnect-hammer dead accounts or accounts in cooldown!
                    if (
                        acc.get("guard_enabled", True)
                        and acc.get("health_status") != "dead"
                        and gkey_loop not in self.clients
                        and len(self.clients) < MAX_PERSISTENT_GUARD_CLIENTS
                        and time.time() >= float(self._reconnect_backoff.get(gkey_loop, 0))
                    ):
                        await self.start_guard_for_account(acc_id, owner_id=owner_id)
                        await asyncio.sleep(random.uniform(1.5, 2.8))

                    sched_at = int(acc.get("scheduled_24h_at") or 0)
                    if sched_at <= 0 or now < sched_at or acc.get("health_status") == "dead":
                        continue

                    settings = await db.get_user_settings(owner_id)
                    global_wl = settings.get("global_whitelist", [])
                    predefined_2fa = settings.get("predefined_2fa", "")
                    sticky_proxy = pick_sticky_proxy_for_account(acc, settings)

                    kick_res = await kick_all_other_authorizations(
                        acc, global_wl, respect_whitelist=True, proxy_dict=sticky_proxy
                    )
                    if kick_res["hit_24h"]:
                        await db.upsert_account({
                            **acc,
                            "scheduled_24h_at": now + 1800,
                        })
                        continue

                    auto_2fa_on = bool(settings.get("auto_2fa_enabled", False))
                    two_fa_msg = "Skipped (Auto-2FA is OFF)" if not auto_2fa_on else "Already Set"
                    if auto_2fa_on and predefined_2fa and not acc.get("two_fa_password"):
                        status, _ = await configure_account_2fa(
                            acc,
                            new_password=predefined_2fa,
                            current_password=None,
                            hint=settings.get("predefined_2fa_hint") or get_brand_name(),
                            proxy_dict=sticky_proxy,
                        )
                        if status == "OK":
                            acc["two_fa_password"] = predefined_2fa
                            two_fa_msg = f"Applied ({predefined_2fa})"

                    kicked_cnt = kick_res["kicked_count"]
                    self.clear_24h_alert_cache(acc_id)
                    await db.upsert_account({
                        **acc,
                        "scheduled_24h_at": 0,
                        "scheduled_24h_reason": "",
                        "alerted_24h_hashes": {},
                        "stats_kicked_devices": int(acc.get("stats_kicked_devices", 0)) + kicked_cnt,
                    })
                    await self._notify_owner(
                        owner_id,
                        f"<blockquote>🔒 <b>24-HOUR AUTOMATIC LOCKDOWN COMPLETED!</b>\n"
                        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
                        f"📞 <b>Account:</b> {acc.get('country_flag', '🌍')} <code>{acc.get('phone')}</code>\n"
                        f"🥾 <b>Logged Out Unknown Devices:</b> <code>{kicked_cnt}</code>\n"
                        f"🔑 <b>Predefined 2FA Status:</b> <code>{html.escape(two_fa_msg)}</code></blockquote>",
                    )

                # Gentle slow scan (default every 10 minutes with 2.5s anti-freeze pacing)
                if (now - last_slow_scan) >= SLOW_SCAN_INTERVAL_SECONDS:
                    last_slow_scan = now
                    for gkey, cl in list(self.clients.items()):
                        parts = gkey.split(":", 1)
                        oid_s = int(parts[0]) if len(parts) == 2 and parts[0].lstrip("-").isdigit() else None
                        aid_s = parts[1] if len(parts) == 2 else gkey
                        fresh_acc = await db.get_account(aid_s, owner_id=oid_s)
                        if not fresh_acc or not fresh_acc.get("guard_enabled", True) or fresh_acc.get("health_status") == "dead":
                            continue
                        if int(fresh_acc.get("login_window_until", 0)) > now:
                            continue
                        if cl.is_connected() and not self._get_acc_lock(aid_s).locked():
                            async with self._get_acc_lock(aid_s):
                                await self._sweep_and_kick_intruders(cl, fresh_acc, skip_known_24h=True)
                            await asyncio.sleep(random.uniform(2.0, 3.2))

                # Periodic 12h / 24h Session Health Digest (checked once every 5 minutes)
                if (now - last_health_tick) >= 300:
                    last_health_tick = now
                    owner_ids = sorted({int(a.get("owner_id", 0)) for a in all_accounts if a.get("owner_id")})
                    for oid in owner_ids:
                        uset = await db.get_user_settings(oid)
                        hrs = int(uset.get("health_report_hours", 12))
                        if hrs <= 0:
                            continue
                        last_rep = int(uset.get("last_health_report_at") or 0)
                        if last_rep == 0:
                            await db.update_user_settings(oid, {"last_health_report_at": now})
                            continue
                        if (now - last_rep) >= (hrs * 3600):
                            report_html, report_kb = await self.run_health_report_for_owner(oid, manual=False)
                            await self._notify_owner(oid, report_html, report_kb)

            except asyncio.CancelledError:
                break
            except Exception:
                pass
            await asyncio.sleep(30)


guard_engine = RealtimeGuardEngine()
