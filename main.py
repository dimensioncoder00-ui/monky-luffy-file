"""
Shield Guard — Main Bot Application & Router (`main.py`)
Complete Standalone Telegram Account Guard & Session Manager Bot
- 100% White-Label Dynamic Branding (Customizable live via /admin or /branding)
- Native Coloured Inline Buttons (Blue, Green, Red)
- Friendly 1-Line Customer Error Handler + Private Admin DM Detailed Error Reporter
- Dedicated `📱 Active Devices (View / Logout / Whitelist)` Manager
- Full Detailed Intrusion & Logout Activity Notifications with Interactive Whitelist/Kick Buttons
- Direct Chat Drop Support for `.zip`, `.session`, `.json`, `StringSession`, and `512-char Hex Key`
"""
import asyncio
import html
import io
import json
import logging
import os
import tempfile
import time
import traceback
from typing import Any, Callable, Dict, Awaitable, Optional, List, Tuple

from aiohttp import web
from aiogram import Bot, Dispatcher, Router, F, BaseMiddleware
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramRetryAfter
from aiogram.filters import CommandStart, Command, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import (
    Message,
    CallbackQuery,
    BufferedInputFile,
    InlineKeyboardMarkup,
    TelegramObject,
    ErrorEvent,
)

from config import (
    BOT_TOKEN,
    ADMIN_ID,
    ADMIN_IDS,
    PUBLIC_VAULT_MODE,
    SESSIONS_TEMP_DIR,
    MAX_GMAIL_SLOTS,
    ENCRYPTION_KEY,
    DEFAULT_ENCRYPTION_KEY_SENTINEL,
    DEFAULT_PREDEFINED_2FA,
    get_brand,
    get_brand_name,
    get_support_contact,
    set_runtime_brand,
    reset_runtime_brand,
    normalize_tg_link,
)
from database import db
from device_profiles import WHITELIST_PRESETS, to_hex_auth_key, parse_json_descriptor
from email_engine import TempMailEngine, GmailImapEngine
from mtproto_engine import (
    phone_login_manager,
    convert_hex_or_string_to_telethon_session,
    extract_session_string_from_sqlite_file,
    validate_and_build_account_record,
    import_bulk_zip_archive,
    export_accounts_to_zip_bytes,
    fetch_latest_otp_for_account,
    list_active_authorizations,
    kick_authorization_by_hash,
    kick_all_other_authorizations,
    configure_account_2fa,
    reset_forgotten_2fa_password,
    bind_and_verify_email_on_account,
)
from proxy_manager import parse_proxy_string, test_proxy_connectivity
from realtime_guard import guard_engine
from ui import (
    COLOR_BLUE,
    COLOR_GREEN,
    COLOR_RED,
    cbtn,
    render_home_text,
    build_home_keyboard,
    build_cancel_keyboard,
    build_otp_entry_keyboard,
    build_import_menu_keyboard,
    render_accounts_list_text,
    build_accounts_list_keyboard,
    render_single_account_text,
    build_single_account_keyboard,
    build_active_devices_account_picker_keyboard,
    build_active_sessions_keyboard,
    build_login_window_keyboard,
    build_2fa_menu_keyboard,
    build_email_menu_keyboard,
    build_devices_menu_keyboard,
    build_export_menu_keyboard,
    build_backup_menu_keyboard,
    build_proxy_menu_keyboard,
    build_admin_panel_keyboard,
    render_branding_panel_text,
    build_branding_panel_keyboard,
    build_health_report_keyboard,
    render_force_join_gate_text,
    build_force_join_gate_keyboard,
    render_admin_fsub_text,
    build_admin_fsub_keyboard,
    set_runtime_button_colors,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("Shield_Guard")

router = Router()
DB_MODE_LABEL = "Local Vault (AES-256)"
BOT_START_TIME = time.time()


def is_admin_user(user_id: int) -> bool:
    return bool(user_id and (int(user_id) in ADMIN_IDS or int(user_id) == int(ADMIN_ID)))


# ─── FSM States for Step-by-Step User Inputs ─────────────────────────────────
class ShieldStates(StatesGroup):
    waiting_phone = State()
    waiting_otp = State()
    waiting_2fa_login = State()
    waiting_session_import = State()
    waiting_custom_lw = State()
    waiting_predefined_2fa = State()
    waiting_new_2fa = State()
    waiting_change_2fa = State()
    waiting_remove_2fa = State()
    waiting_custom_device = State()
    waiting_gmail_add = State()
    waiting_backup_file = State()
    waiting_proxy_add = State()
    waiting_admin_broadcast = State()
    waiting_brand_name = State()
    waiting_brand_channel = State()
    waiting_brand_group = State()
    waiting_brand_support = State()
    waiting_fsub_channel = State()
    waiting_fsub_url = State()


# ─── Friendly 1-Line User Message + Admin DM Detailed Error Reporter ─────────
async def notify_admin_error(
    bot: Bot,
    user_id: int,
    username: str,
    action_label: str,
    exc: Exception,
) -> None:
    """
    Logs the full technical error privately to ADMIN_ID / ADMIN_IDS and saves in DB,
    while the customer only ever sees a short, friendly 1-line message.
    """
    tb_short = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-1500:]
    await db.log_error({
        "timestamp": int(time.time()),
        "user_id": user_id,
        "username": username,
        "action": action_label,
        "error": str(exc),
    })
    admin_targets = ADMIN_IDS or ([ADMIN_ID] if ADMIN_ID else [])
    report_html = (
        f"⚠️ <b>{html.escape(get_brand_name())} — Technical Error Report</b>\n"
        f"👤 <b>User:</b> <code>{user_id}</code> ({'@' + html.escape(username) if username else 'No Username'})\n"
        f"🎯 <b>Action:</b> <code>{html.escape(action_label)}</code>\n"
        f"❌ <b>Error:</b> <code>{html.escape(str(exc)[:200])}</code>\n\n"
        f"<pre>{html.escape(tb_short)}</pre>"
    )
    for adm in admin_targets:
        try:
            await bot.send_message(adm, report_html)
        except Exception:
            pass


def _friendly_1line_for_action(action_label: str) -> str:
    low = (action_label or "").lower()
    if "login" in low or "phone" in low or "otp" in low:
        return f"⚠️ Couldn't complete the login step right now. Please try again or contact {get_support_contact()}."
    if "dev:" in low or "kick" in low:
        return f"⚠️ Couldn't update device sessions right now. Please try again or contact {get_support_contact()}."
    if "2fa" in low:
        return f"⚠️ Couldn't update 2FA settings right now. Please try again or contact {get_support_contact()}."
    if "email" in low or "gmail" in low or "tempmail" in low:
        return f"⚠️ Couldn't complete the email action right now. Please try again or contact {get_support_contact()}."
    if "export" in low or "backup" in low:
        return f"⚠️ Couldn't generate the export file right now. Please try again or contact {get_support_contact()}."
    return f"⚠️ Unable to complete this request right now. Please try again or contact {get_support_contact()}."



_FSUB_VERIFIED_CACHE: Dict[int, float] = {}
_FSUB_CACHE_TTL_SECONDS = 300.0


def _parse_fsub_channel_target(raw_ch: str) -> Any:
    s = (raw_ch or "").strip()
    if s.lstrip("-").isdigit():
        return int(s)
    if not s.startswith("@"):
        s = "@" + s
    return s


async def _is_user_joined_force_channel(bot: Bot, user_id: int, cfg: Dict[str, Any], force_refresh: bool = False) -> bool:
    if is_admin_user(user_id):
        return True
    if not cfg.get("force_join_enabled"):
        return True
    ch_raw = str(cfg.get("force_join_channel") or "").strip()
    if not ch_raw:
        return True
    now = time.time()
    if not force_refresh and (now - float(_FSUB_VERIFIED_CACHE.get(user_id, 0))) < _FSUB_CACHE_TTL_SECONDS:
        return True
    try:
        member = await bot.get_chat_member(chat_id=_parse_fsub_channel_target(ch_raw), user_id=int(user_id))
        status = str(getattr(member, "status", "") or "").lower()
        # Handle enum value or string
        if "." in status:
            status = status.split(".")[-1]
        if status in ("member", "administrator", "creator"):
            _FSUB_VERIFIED_CACHE[user_id] = now
            return True
        if status == "restricted" and bool(getattr(member, "is_member", False)):
            _FSUB_VERIFIED_CACHE[user_id] = now
            return True
        _FSUB_VERIFIED_CACHE.pop(user_id, None)
        return False
    except Exception as exc:
        logger.warning("Force-join check failed for channel %s: %s", ch_raw, exc)
        return False


class FriendlyErrorBoundaryMiddleware(BaseMiddleware):
    async def __call__(
        self,
        handler: Callable[[TelegramObject, Dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: Dict[str, Any],
    ) -> Any:
        bot: Bot = data.get("bot")
        user = getattr(event, "from_user", None)
        user_id = getattr(user, "id", 0) if user else 0
        username = getattr(user, "username", "") if user else ""

        # SECURITY: Enforce private DM chats only so backups/exports/OTPs never leak into groups
        chat_obj = getattr(event, "chat", None)
        if chat_obj is None and isinstance(event, CallbackQuery) and event.message:
            chat_obj = getattr(event.message, "chat", None)
        if not user_id or (chat_obj is not None and getattr(chat_obj, "type", "private") != "private"):
            if isinstance(event, CallbackQuery):
                try:
                    await event.answer("🔒 Please use this bot in a private chat.", show_alert=True)
                except Exception:
                    pass
            return None

        bot_cfg = db.get_bot_config_sync()
        if not is_admin_user(user_id):
            if int(user_id) in [int(x) for x in bot_cfg.get("banned_users", [])]:
                if isinstance(event, CallbackQuery):
                    await event.answer(f"🚫 You are restricted from using this bot. Contact {get_support_contact()}.", show_alert=True)
                elif isinstance(event, Message):
                    await event.answer(f"🚫 You are restricted from using this bot. Contact {get_support_contact()}.")
                return None

            is_pub = bool(bot_cfg.get("public_vault_mode", PUBLIC_VAULT_MODE))
            allowed_list = [int(x) for x in bot_cfg.get("allowed_users", [])]
            if not is_pub and int(user_id) not in allowed_list:
                if isinstance(event, CallbackQuery):
                    await event.answer(f"🔒 Private Bot. Contact {get_support_contact()} for access.", show_alert=True)
                elif isinstance(event, Message):
                    await event.answer(f"🔒 This bot is currently in Private Mode. Contact {get_support_contact()} for access.")
                return None

        first_name = getattr(user, "first_name", "") if user else ""
        await db.register_user_activity(user_id, username=username, first_name=first_name)

        # Force Join Gate (skipped for Admins and the Verify button itself)
        is_fsub_verify = isinstance(event, CallbackQuery) and event.data == "fsub:verify"
        if bot and not is_fsub_verify and not is_admin_user(user_id) and bot_cfg.get("force_join_enabled") and bot_cfg.get("force_join_channel"):
            joined = await _is_user_joined_force_channel(bot, user_id, bot_cfg, force_refresh=False)
            if not joined:
                ch_disp = str(bot_cfg.get("force_join_channel") or "")
                ch_url = str(bot_cfg.get("force_join_url") or "")
                if not ch_url and ch_disp.startswith("@"):
                    ch_url = f"https://t.me/{ch_disp.lstrip('@')}"
                gate_txt = render_force_join_gate_text(ch_disp)
                gate_kb = build_force_join_gate_keyboard(ch_url)
                if isinstance(event, CallbackQuery):
                    try:
                        await event.answer("📢 Please join our channel first!", show_alert=True)
                    except Exception:
                        pass
                    if event.message:
                        try:
                            await event.message.answer(gate_txt, reply_markup=gate_kb)
                        except Exception:
                            pass
                elif isinstance(event, Message):
                    try:
                        await event.answer(gate_txt, reply_markup=gate_kb)
                    except Exception:
                        pass
                return None

        # SECURITY: Never log raw user text (could contain 2FA/Gmail passwords); use safe action labels only
        action_label = "bot_action"
        if isinstance(event, CallbackQuery):
            action_label = f"callback:{(event.data or '')[:32]}"
        elif isinstance(event, Message):
            raw_t = (event.text or "").strip()
            if raw_t.startswith("/"):
                action_label = f"cmd:{raw_t.split()[0][:24]}"
            elif event.document:
                action_label = "message:document_upload"
            else:
                action_label = "message:text_input"

        try:
            return await handler(event, data)
        except Exception as exc:
            if "message is not modified" in str(exc).lower():
                if isinstance(event, CallbackQuery):
                    try:
                        await event.answer()
                    except Exception:
                        pass
                return None
            logger.error("Caught exception in %s: %s", action_label, exc)
            friendly_1line = _friendly_1line_for_action(action_label)
            if isinstance(event, CallbackQuery):
                try:
                    await event.answer(friendly_1line[:190], show_alert=True)
                except Exception:
                    pass
                try:
                    if event.message:
                        await event.message.answer(friendly_1line)
                except Exception:
                    pass
            elif isinstance(event, Message):
                try:
                    await event.answer(friendly_1line)
                except Exception:
                    pass

            if bot:
                await notify_admin_error(bot, user_id, username, action_label, exc)
            return None


# ─── Helper to Render or Edit the Home Screen Cleanly ────────────────────────
async def show_home_screen(
    target: Message | CallbackQuery, user_id: int, edit: bool = False
) -> None:
    accounts = await db.list_accounts(user_id)
    settings = await db.get_user_settings(user_id)
    active_count = sum(
        1 for a in accounts
        if a.get("guard_enabled", True) and (f"{user_id}:{a['account_id']}" in guard_engine.clients or str(a["account_id"]) in guard_engine.clients)
    )
    text = render_home_text(accounts, settings, active_count, DB_MODE_LABEL)
    kb = build_home_keyboard(accounts, settings)

    if isinstance(target, CallbackQuery):
        if edit and target.message:
            try:
                await target.message.edit_text(text, reply_markup=kb)
                return
            except Exception:
                pass
        if target.message:
            await target.message.answer(text, reply_markup=kb)
    else:
        await target.answer(text, reply_markup=kb)


# ─── /start & Home Navigation ────────────────────────────────────────────────
@router.message(CommandStart())
async def cmd_start(message: Message, state: FSMContext) -> None:
    await state.clear()
    await phone_login_manager.cancel_flow(message.from_user.id)
    await show_home_screen(message, message.from_user.id, edit=False)


@router.callback_query(F.data == "menu:home")
async def cb_menu_home(cb: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    await phone_login_manager.cancel_flow(cb.from_user.id)
    await cb.answer()
    await show_home_screen(cb, cb.from_user.id, edit=True)


@router.callback_query(F.data == "scope:set_all")
async def cb_scope_set_all(cb: CallbackQuery) -> None:
    await db.update_user_settings(cb.from_user.id, {"selected_account_id": "ALL"})
    await cb.answer("🌐 Switched to All Accounts Mode!")
    await show_home_screen(cb, cb.from_user.id, edit=True)


# ─── 1. Multi-Country Phone + OTP + 2FA Login Flow ──────────────────────────
@router.callback_query(F.data == "login:phone")
async def cb_login_phone(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_phone)
    await cb.answer()
    prompt = (
        "📱 <b>Phone + OTP Login (All Countries Supported)</b>\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "Send the phone number with country code:\n"
        "• Examples: <code>+919876543210</code>, <code>+12345678900</code>, <code>+79991234567</code>, "
        "<code>+447700900077</code>, <code>+628123456789</code>, <code>+8801712345678</code>, <code>+989123456789</code>\n\n"
        "<i>Original device profile &amp; language are matched automatically so your account stays safe from freeze or ban.</i>"
    )
    await cb.message.edit_text(prompt, reply_markup=build_cancel_keyboard("menu:home"))


@router.callback_query(F.data == "login:cancel")
async def cb_login_cancel(cb: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    await phone_login_manager.cancel_flow(cb.from_user.id)
    await cb.answer("Login cancelled.")
    await show_home_screen(cb, cb.from_user.id, edit=True)


@router.message(ShieldStates.waiting_phone)
async def msg_receive_phone(message: Message, state: FSMContext) -> None:
    status_msg = await message.answer("⏳ <b>Connecting &amp; requesting OTP code...</b>")
    ok, human_msg, _ = await phone_login_manager.start_phone_login(
        message.from_user.id, message.text or ""
    )
    if not ok:
        await status_msg.edit_text(human_msg, reply_markup=build_cancel_keyboard("menu:home"))
        return

    await state.set_state(ShieldStates.waiting_otp)
    await status_msg.edit_text(
        f"{human_msg}\n\n"
        "🔢 <b>Now send the 5-digit OTP code</b> (tip: send with spaces like <code>1 2 3 4 5</code> so Telegram doesn't block it):",
        reply_markup=build_otp_entry_keyboard(),
    )


@router.callback_query(F.data == "login:resend_otp")
async def cb_resend_otp(cb: CallbackQuery) -> None:
    await cb.answer("🔄 Requesting fresh OTP...")
    ok, msg = await phone_login_manager.resend_otp(cb.from_user.id)
    await cb.message.edit_text(
        f"{msg}\n\n🔢 <b>Send the 5-digit OTP code</b> (e.g. <code>1 2 3 4 5</code>):",
        reply_markup=build_otp_entry_keyboard(),
    )


@router.message(ShieldStates.waiting_otp)
async def msg_receive_otp(message: Message, state: FSMContext) -> None:
    status, human_msg, record = await phone_login_manager.submit_otp(
        message.from_user.id, message.text or ""
    )
    if status == "NEED_2FA":
        await state.set_state(ShieldStates.waiting_2fa_login)
        await message.answer(human_msg, reply_markup=build_cancel_keyboard("login:cancel"))
        return
    if status == "RETRY":
        await message.answer(human_msg, reply_markup=build_otp_entry_keyboard())
        return
    if status == "EXPIRED":
        await state.clear()
        await message.answer(human_msg, reply_markup=build_cancel_keyboard("menu:home"))
        return

    await state.clear()
    saved = await db.upsert_account(record)
    await guard_engine.start_guard_for_account(saved["account_id"], owner_id=saved["owner_id"])
    await message.answer(
        f"<blockquote>✅ <b>Account Logged In &amp; 24/7 Guard Activated!</b>\n"
        f"📱 <b>Phone:</b> {saved.get('country_flag', '🌍')} <code>{saved.get('phone')}</code> (<code>#{saved.get('hex_id')}</code>)\n"
        f"📅 <b>Creation Year:</b> <b>{saved.get('creation_year')}</b>\n"
        f"📲 <b>Preserved Device:</b> <code>{html.escape(saved['fingerprint']['device_model'])}</code></blockquote>"
    )
    await show_home_screen(message, message.from_user.id, edit=False)


@router.message(ShieldStates.waiting_2fa_login)
async def msg_receive_2fa_login(message: Message, state: FSMContext) -> None:
    status, human_msg, record = await phone_login_manager.submit_2fa_password(
        message.from_user.id, message.text or ""
    )
    if status == "RETRY":
        await message.answer(human_msg, reply_markup=build_cancel_keyboard("login:cancel"))
        return
    if status == "EXPIRED":
        await state.clear()
        await message.answer(human_msg, reply_markup=build_cancel_keyboard("menu:home"))
        return

    await state.clear()
    saved = await db.upsert_account(record)
    await guard_engine.start_guard_for_account(saved["account_id"], owner_id=saved["owner_id"])
    await message.answer(
        f"<blockquote>✅ <b>2FA Verified &amp; 24/7 Guard Activated!</b>\n"
        f"📱 <b>Phone:</b> {saved.get('country_flag', '🌍')} <code>{saved.get('phone')}</code> (<code>#{saved.get('hex_id')}</code>)\n"
        f"📅 <b>Creation Year:</b> <b>{saved.get('creation_year')}</b>\n"
        f"🔑 <b>Stored 2FA:</b> <code>{html.escape(saved.get('two_fa_password', ''))}</code></blockquote>"
    )
    await show_home_screen(message, message.from_user.id, edit=False)


# ─── 2. Bulk .zip, Single .session & Session String / Hex Key Import ────────
@router.callback_query(F.data == "login:import")
async def cb_login_import(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_session_import)
    await cb.answer()
    text = (
        "📥 <b>Add Session / Bulk ZIP Import</b>\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "Send any of the following right here in chat:\n"
        "1️⃣ <b>Bulk <code>.zip</code> Pack</b> — Supports <code>.session</code> + <code>.json</code>, Telegram Desktop <code>tdata</code> folders, and <code>.txt</code> packs.\n"
        "2️⃣ <b>Single <code>.session</code> or <code>.json</code> File</b> — Supports both Telethon &amp; Pyrogram <code>.session</code> files.\n"
        "3️⃣ <b>Hex:DC / 512-Char Hex / Session String</b> — Paste single or multi-line <code>Hex:DC</code>, <code>512-char Hex</code>, Telethon or Pyrogram Strings (or send a <code>.txt</code> file)."
    )
    await cb.message.edit_text(text, reply_markup=build_import_menu_keyboard())


async def _handle_uploaded_session_or_zip(message: Message, state: FSMContext, bot: Bot) -> None:
    doc = message.document
    fname = (doc.file_name or "").lower()
    wait_msg = await message.answer(f"⏳ <b>Processing <code>{html.escape(doc.file_name or 'file')}</code>...</b>")

    buf = io.BytesIO()
    await bot.download(doc, destination=buf)
    raw_bytes = buf.getvalue()

    if fname.endswith(".zip"):
        imported, failed = await import_bulk_zip_archive(message.from_user.id, raw_bytes)
        saved_records = []
        for rec in imported:
            saved = await db.upsert_account(rec)
            saved_records.append(saved)
            await guard_engine.start_guard_for_account(saved["account_id"], owner_id=saved["owner_id"])

        await state.clear()
        await db.update_user_settings(message.from_user.id, {"selected_account_id": "ALL"})
        summary = (
            f"<blockquote>📦 <b>Bulk ZIP Import Complete!</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"✅ <b>Imported &amp; Protected:</b> <b>{len(saved_records)}</b> account(s)\n"
            f"⚠️ <b>Skipped / Dead:</b> <b>{len(failed)}</b>"
        )
        if saved_records:
            sample_lines = [
                f"• {r.get('country_flag', '🌍')} <code>{r.get('phone')}</code> (📅 {r.get('creation_year')} • <code>#{r.get('hex_id', '')}</code>)"
                for r in saved_records[:12]
            ]
            summary += "\n\n" + "\n".join(sample_lines)
        summary += "</blockquote>"
        await wait_msg.edit_text(summary)
        await show_home_screen(message, message.from_user.id, edit=False)
        return

    if fname.endswith(".txt"):
        lines = raw_bytes.decode("utf-8", errors="ignore").splitlines()
        saved_records = []
        failed_cnt = 0
        for ln in lines:
            sess_str = convert_hex_or_string_to_telethon_session(ln)
            if not sess_str:
                continue
            ok, _msg, record = await validate_and_build_account_record(message.from_user.id, sess_str)
            if ok and record:
                saved = await db.upsert_account(record)
                saved_records.append(saved)
                await guard_engine.start_guard_for_account(saved["account_id"], owner_id=saved["owner_id"])
            else:
                failed_cnt += 1
        await state.clear()
        await wait_msg.edit_text(
            f"<blockquote>📄 <b>Text Key Import Complete!</b>\n"
            f"✅ <b>Imported &amp; Protected:</b> <b>{len(saved_records)}</b>  |  ⚠️ <b>Skipped:</b> <b>{failed_cnt}</b></blockquote>"
        )
        await show_home_screen(message, message.from_user.id, edit=False)
        return

    if fname.endswith(".session") or fname.endswith(".json"):
        sess_str = None
        meta = {}
        if fname.endswith(".json"):
            meta = parse_json_descriptor(raw_bytes)
            if meta.get("session_string"):
                sess_str = convert_hex_or_string_to_telethon_session(meta["session_string"])
        else:
            with tempfile.NamedTemporaryFile(dir=SESSIONS_TEMP_DIR, suffix=".session", delete=False) as tf:
                tf.write(raw_bytes)
                tmp_path = tf.name
            try:
                sess_str = extract_session_string_from_sqlite_file(tmp_path)
            finally:
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass

        if not sess_str:
            await wait_msg.edit_text(
                "❌ Could not extract a valid session from this file. Upload a <code>.session</code> or <code>.zip</code> pack.",
                reply_markup=build_import_menu_keyboard(),
            )
            return

        ok, msg, record = await validate_and_build_account_record(
            message.from_user.id, sess_str, json_meta=meta
        )
        if not ok or not record:
            await wait_msg.edit_text(f"❌ Session invalid or expired: {html.escape(msg)}", reply_markup=build_import_menu_keyboard())
            return

        await state.clear()
        saved = await db.upsert_account(record)
        await guard_engine.start_guard_for_account(saved["account_id"], owner_id=saved["owner_id"])
        await wait_msg.edit_text(
            f"<blockquote>✅ <b>Session Imported &amp; 24/7 Guard Activated!</b>\n"
            f"📱 <b>Phone:</b> {saved.get('country_flag', '🌍')} <code>{saved.get('phone')}</code> (<code>#{saved.get('hex_id')}</code>)\n"
            f"📅 <b>Created:</b> <b>{saved.get('creation_year')}</b></blockquote>"
        )
        await show_home_screen(message, message.from_user.id, edit=False)
        return

    await wait_msg.edit_text(
        "⚠️ Please upload a <code>.zip</code> archive or a <code>.session</code> file, or paste a Session String.",
        reply_markup=build_import_menu_keyboard(),
    )


@router.message(ShieldStates.waiting_session_import, F.document)
async def msg_import_document(message: Message, state: FSMContext, bot: Bot) -> None:
    await _handle_uploaded_session_or_zip(message, state, bot)


@router.message(ShieldStates.waiting_session_import, F.text)
async def msg_import_string(message: Message, state: FSMContext) -> None:
    raw_text = (message.text or "").strip()
    parsed_sessions = []
    for ln in raw_text.splitlines():
        s = convert_hex_or_string_to_telethon_session(ln)
        if s and s not in parsed_sessions:
            parsed_sessions.append(s)

    if not parsed_sessions:
        await message.answer(
            "❌ Unrecognized Session String or Hex Key format. Paste a valid <code>Hex:DC</code>, <code>512-char Hex</code>, or Telethon/Pyrogram StringSession.",
            reply_markup=build_import_menu_keyboard(),
        )
        return

    wait_msg = await message.answer(f"⏳ <b>Verifying {len(parsed_sessions)} session(s)...</b>")
    saved_records = []
    last_err = ""
    for sess_str in parsed_sessions:
        ok, msg, record = await validate_and_build_account_record(message.from_user.id, sess_str)
        if ok and record:
            saved = await db.upsert_account(record)
            saved_records.append(saved)
            await guard_engine.start_guard_for_account(saved["account_id"], owner_id=saved["owner_id"])
        else:
            last_err = msg

    if not saved_records:
        await wait_msg.edit_text(f"❌ Session failed verification: {html.escape(last_err or 'Invalid/Expired')}", reply_markup=build_import_menu_keyboard())
        return

    await state.clear()
    if len(saved_records) == 1:
        s0 = saved_records[0]
        await wait_msg.edit_text(
            f"<blockquote>✅ <b>Session Imported &amp; 24/7 Guard Activated!</b>\n"
            f"📱 <b>Phone:</b> {s0.get('country_flag', '🌍')} <code>{s0.get('phone')}</code>\n"
            f"📅 <b>Created:</b> <b>{s0.get('creation_year')}</b></blockquote>"
        )
    else:
        await wait_msg.edit_text(
            f"<blockquote>✅ <b>Imported &amp; Protected {len(saved_records)}/{len(parsed_sessions)} session(s)!</b></blockquote>"
        )
    await show_home_screen(message, message.from_user.id, edit=False)


# ─── 3. My Accounts & Single-Account Selection ───────────────────────────────
@router.callback_query(F.data.startswith("menu:accounts"))
async def cb_menu_accounts(cb: CallbackQuery) -> None:
    parts = cb.data.split(":")
    page = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
    accounts = await db.list_accounts(cb.from_user.id)
    settings = await db.get_user_settings(cb.from_user.id)
    await cb.answer()
    await cb.message.edit_text(
        render_accounts_list_text(accounts, settings),
        reply_markup=build_accounts_list_keyboard(accounts, settings, page=page),
    )


@router.callback_query(F.data.startswith("acc:view:"))
async def cb_acc_view(cb: CallbackQuery) -> None:
    acc_id = cb.data.split(":", 2)[2]
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found.", show_alert=True)
        return

    await db.update_user_settings(cb.from_user.id, {"selected_account_id": str(acc["account_id"])})
    await cb.answer(f"🎯 Selected {acc.get('phone')} for Single-Account Control!")
    await cb.message.edit_text(
        render_single_account_text(acc),
        reply_markup=build_single_account_keyboard(acc),
    )


@router.callback_query(F.data.startswith("acc:toggle_guard:"))
async def cb_acc_toggle_guard(cb: CallbackQuery) -> None:
    acc_id = cb.data.split(":", 2)[2]
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found.", show_alert=True)
        return

    new_state = not acc.get("guard_enabled", True)
    updated = await db.upsert_account({**acc, "guard_enabled": new_state})
    if new_state:
        await guard_engine.start_guard_for_account(updated["account_id"], owner_id=updated["owner_id"])
        await cb.answer("🟢 Real-Time <0.5s Guard Activated!")
    else:
        await guard_engine.stop_guard_for_account(updated["account_id"], owner_id=updated["owner_id"])
        await cb.answer("⏸ Real-Time Guard Paused.")

    await cb.message.edit_text(
        render_single_account_text(updated),
        reply_markup=build_single_account_keyboard(updated),
    )


@router.callback_query(F.data.startswith("acc:delete:"))
async def cb_acc_delete(cb: CallbackQuery) -> None:
    acc_id = cb.data.split(":", 2)[2]
    await guard_engine.stop_guard_for_account(acc_id, owner_id=cb.from_user.id)
    deleted = await db.delete_account(acc_id, owner_id=cb.from_user.id)
    await cb.answer("🗑 Account removed from bot." if deleted else "⚠️ Account not found.")
    accounts = await db.list_accounts(cb.from_user.id)
    settings = await db.get_user_settings(cb.from_user.id)
    await cb.message.edit_text(
        render_accounts_list_text(accounts, settings),
        reply_markup=build_accounts_list_keyboard(accounts, settings, page=0),
    )


# ─── 4. Instant OTP Fetcher (777000 + Linked Email) ──────────────────────────
@router.callback_query(F.data == "action:fetch_otp")
async def cb_fetch_otp(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ Add an account first!", show_alert=True)
        return

    await cb.answer("⚡ Reading latest OTP codes...")
    settings = await db.get_user_settings(cb.from_user.id)
    gmail_slots = settings.get("gmail_slots", [])

    lines = [f"⚡ <b>Instant OTP &amp; 2FA Reader — {html.escape(mode_label)}</b>\n━━━━━━━━━━━━━━━━━━━━━━━━"]
    for acc in targets[:10]:
        res = await fetch_latest_otp_for_account(acc, gmail_slots=gmail_slots)
        tg_code = f"<code>{res['telegram_otp']}</code>" if res["telegram_otp"] else "<i>No recent 777000 code</i>"
        em_code = f"\n   📧 <b>Email Code:</b> <code>{res['email_otp']}</code>" if res["email_otp"] else ""
        pw_str = f"<code>{html.escape(res['two_fa_password'])}</code>" if res["two_fa_password"] else "<i>None</i>"
        lines.append(
            f"📱 <b>{acc.get('country_flag', '🌍')} {acc.get('phone')}</b> (<code>#{acc.get('hex_id', '')}</code>)\n"
            f"   🔢 <b>777000 OTP:</b> {tg_code}{em_code}\n"
            f"   🔑 <b>2FA Password:</b> {pw_str}"
        )

    kb = InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn("🔄 Refresh OTP", callback_data="action:fetch_otp", color=COLOR_GREEN),
                cbtn("⏱ Open 70s Login Window", callback_data="lw:open:70", color=COLOR_BLUE),
            ],
            [
                cbtn("📱 View Active Devices & Logout", callback_data="dev:hub", color=COLOR_GREEN),
            ],
            [cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)],
        ]
    )
    await cb.message.edit_text("\n\n".join(lines), reply_markup=kb)


# ─── 5. Dedicated Active Devices Manager (View / Logout / Whitelist) ─────────
async def _render_active_devices_for_account(
    cb: CallbackQuery, acc: Dict[str, Any]
) -> None:
    acc_id = str(acc["account_id"])
    settings = await db.get_user_settings(cb.from_user.id)
    ok, devices, err = await list_active_authorizations(acc, settings.get("global_whitelist", []))
    if not ok:
        await cb.message.edit_text(
            f"⚠️ Could not load active devices for <code>{acc.get('phone')}</code>: {html.escape(err)}",
            reply_markup=build_devices_menu_keyboard(settings.get("global_whitelist", [])),
        )
        return

    lines = [
        f"📱 <b>Active Devices — {acc.get('country_flag', '🌍')} <code>{acc.get('phone')}</code> ({len(devices)} Session(s))</b>",
        "━━━━━━━━━━━━━━━━━━━━━━━━",
    ]
    for idx, d in enumerate(devices, 1):
        if d["current"]:
            badge = "🟢 <b>[CURRENT BOT SESSION]</b>"
        elif d["whitelisted"]:
            badge = "🛡 <b>[WHITELISTED SAFE]</b>"
        else:
            badge = "🔴 <b>[OTHER DEVICE]</b>"

        dt_part = f" • 🕒 {d['date_active']}" if d.get("date_active") else ""
        lines.append(
            f"{idx}. {badge}\n"
            f"   📲 <b>{html.escape(d['device_model'])}</b> (<code>{html.escape(d['app_name'])} {html.escape(d['app_version'])}</code>)\n"
            f"   🖥 {html.escape(d['platform'])} {html.escape(d['system_version'])} • 🌐 "
            + (f"<code>{html.escape(d['ip'])}</code> ({html.escape(d['country'])})" if d.get('ip') else html.escape(d.get('country') or 'Location Hidden'))
            + dt_part
        )

    lines.append("\n💡 <i>Tap <b>🚪 Logout</b> to kick any device, or <b>🛡 Whitelist</b> so the 24/7 Guard never kicks it:</i>")
    await cb.message.edit_text(
        "\n".join(lines),
        reply_markup=build_active_sessions_keyboard(acc_id, devices),
    )


@router.callback_query(F.data.in_({"dev:hub", "dev:list_active", "dev:pick_account"}))
async def cb_dev_hub(cb: CallbackQuery) -> None:
    all_accs = await db.list_accounts(cb.from_user.id)
    if not all_accs:
        await cb.answer("⚠️ Add an account first!", show_alert=True)
        return

    _, targets = await db.resolve_target_accounts(cb.from_user.id)
    if cb.data != "dev:pick_account" and len(targets) == 1:
        await cb.answer("📱 Loading active devices...")
        await _render_active_devices_for_account(cb, targets[0])
        return

    await cb.answer()
    await cb.message.edit_text(
        f"📱 <b>Active Devices Manager ({len(all_accs)} Account(s))</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"Select an account below to <b>View Active Devices</b>, <b>Logout (Kick)</b> individual sessions, or <b>Whitelist</b> trusted devices (or tap <b>Logout All Other Devices</b> to clean all accounts in 1 tap):",
        reply_markup=build_active_devices_account_picker_keyboard(all_accs),
    )


@router.callback_query(F.data.startswith("dev:acc_active:"))
async def cb_dev_acc_active(cb: CallbackQuery) -> None:
    acc_id = cb.data.split(":", 2)[2]
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found.", show_alert=True)
        return
    await cb.answer("📱 Fetching live active devices...")
    await _render_active_devices_for_account(cb, acc)


@router.callback_query(F.data.startswith("dev:kick1:"))
async def cb_dev_kick1(cb: CallbackQuery) -> None:
    _, _, acc_id, hash_str = cb.data.split(":", 3)
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found.", show_alert=True)
        return

    status, msg = await kick_authorization_by_hash(acc, int(hash_str))
    if status == "SCHEDULED_24H":
        await db.upsert_account({
            **acc,
            "scheduled_24h_at": int(time.time()) + 24 * 3600 + 60,
            "scheduled_24h_reason": "Auto-Kick after 24h New Session Rule",
        })
    elif status == "KICKED":
        await db.upsert_account({
            **acc,
            "stats_kicked_devices": int(acc.get("stats_kicked_devices", 0)) + 1,
        })
    await cb.answer(msg[:190], show_alert=True)
    fresh_acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if fresh_acc:
        await _render_active_devices_for_account(cb, fresh_acc)


@router.callback_query(F.data.startswith("dev:wl1:"))
async def cb_dev_wl1(cb: CallbackQuery) -> None:
    _, _, acc_id, hash_str = cb.data.split(":", 3)
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found.", show_alert=True)
        return

    h = int(hash_str)
    temp_hashes = list(acc.get("temp_whitelisted_hashes", []))
    if h in temp_hashes:
        temp_hashes.remove(h)
        await cb.answer("Removed device from this account's safe list.")
    else:
        temp_hashes.append(h)
        await cb.answer("✅ Device whitelisted on this account!", show_alert=True)
    updated = await db.upsert_account({**acc, "temp_whitelisted_hashes": temp_hashes})
    await _render_active_devices_for_account(cb, updated)


@router.callback_query(F.data.startswith("dev:wl_global:"))
async def cb_dev_wl_global(cb: CallbackQuery) -> None:
    _, _, acc_id, hash_str = cb.data.split(":", 3)
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found.", show_alert=True)
        return

    h = int(hash_str)
    settings = await db.get_user_settings(cb.from_user.id)
    g_wl = list(settings.get("global_whitelist", []))
    _, devices, _ = await list_active_authorizations(acc, g_wl)
    matched_model = next((d["device_model"] for d in devices if int(d["hash"]) == h), None)

    temp_hashes = list(acc.get("temp_whitelisted_hashes", []))
    if h not in temp_hashes:
        temp_hashes.append(h)
    updated_acc = await db.upsert_account({**acc, "temp_whitelisted_hashes": temp_hashes})

    if matched_model and matched_model not in g_wl:
        g_wl.append(matched_model)
        await db.update_user_settings(cb.from_user.id, {"global_whitelist": g_wl})

    await cb.answer(f"🌟 Whitelisted {matched_model or 'Device'} across ALL accounts!", show_alert=True)
    await _render_active_devices_for_account(cb, updated_acc)


@router.callback_query(F.data.startswith("dev:acc_kick_all:"))
async def cb_dev_acc_kick_all(cb: CallbackQuery) -> None:
    acc_id = cb.data.split(":", 2)[2]
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found.", show_alert=True)
        return

    await cb.answer("🥾 Logging out all other non-whitelisted sessions...")
    settings = await db.get_user_settings(cb.from_user.id)
    res = await kick_all_other_authorizations(acc, settings.get("global_whitelist", []), respect_whitelist=True)
    if res["hit_24h"]:
        await db.upsert_account({
            **acc,
            "scheduled_24h_at": int(time.time()) + 24 * 3600 + 60,
            "scheduled_24h_reason": "Auto-Kick after 24h New Session Rule",
        })
    fresh_acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if fresh_acc:
        await _render_active_devices_for_account(cb, fresh_acc)


# ─── 6. Smart Login Window (70s / 5m / Custom) ──────────────────────────────
@router.callback_query(F.data == "menu:login_window")
async def cb_menu_login_window(cb: CallbackQuery) -> None:
    mode_label, _ = await db.resolve_target_accounts(cb.from_user.id)
    await cb.answer()
    text = (
        f"⏱ <b>Smart Login Window</b>\n"
        f"🎯 <b>Target Scope:</b> <code>{html.escape(mode_label)}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "Need to log into your account on your own phone or PC?\n"
        "• Temporarily pauses intruder kicks for <b>70 seconds</b>, <b>5 minutes</b>, or a <b>Custom time</b>.\n"
        "• Automatically forwards incoming <b>777000 OTP + 2FA password</b> right here in chat.\n"
        "• Automatically <b>whitelists your new device</b> as soon as you sign in!"
    )
    await cb.message.edit_text(text, reply_markup=build_login_window_keyboard())


@router.callback_query(F.data.startswith("lw:open:"))
async def cb_open_login_window(cb: CallbackQuery) -> None:
    seconds = int(cb.data.split(":")[2])
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ No accounts found!", show_alert=True)
        return

    for acc in targets:
        await guard_engine.open_smart_login_window(acc["account_id"], seconds, owner_id=acc["owner_id"])

    await cb.answer(f"🟢 {seconds}s Login Window opened!")
    await cb.message.edit_text(
        f"🟢 <b>Smart Login Window Active ({seconds}s)!</b>\n"
        f"🎯 <b>Applied To:</b> <code>{html.escape(mode_label)}</code>\n\n"
        "📲 <b>Log in on your phone or PC right now:</b>\n"
        "1. Request the login code in your Telegram app.\n"
        f"2. {html.escape(get_brand_name())} will forward the incoming <b>OTP + 2FA password</b> here immediately.\n"
        "3. Once you sign in, your new device will be <b>whitelisted automatically</b>!",
        reply_markup=build_login_window_keyboard(),
    )


@router.callback_query(F.data.startswith("lw:acc_open:"))
async def cb_acc_open_login_window(cb: CallbackQuery) -> None:
    _, _, acc_id, sec_str = cb.data.split(":", 3)
    seconds = int(sec_str)
    acc = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if not acc:
        await cb.answer("⚠️ Account not found!", show_alert=True)
        return

    await guard_engine.open_smart_login_window(acc["account_id"], seconds, owner_id=acc["owner_id"])
    await cb.answer(f"🟢 {seconds}s Login Window opened for {acc.get('phone')}!", show_alert=True)
    fresh = await db.get_account(acc_id, owner_id=cb.from_user.id)
    if fresh:
        await cb.message.edit_text(
            render_single_account_text(fresh),
            reply_markup=build_single_account_keyboard(fresh),
        )


@router.callback_query(F.data == "lw:custom")
async def cb_lw_custom(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_custom_lw)
    await cb.answer()
    await cb.message.edit_text(
        "⚙️ <b>Custom Login Window Duration</b>\n\n"
        "Send seconds (e.g. <code>120</code>) OR minutes with <code>m</code> (e.g. <code>3m</code> for 3 minutes, <code>10m</code> for 10 minutes):",
        reply_markup=build_cancel_keyboard("menu:login_window"),
    )


@router.message(ShieldStates.waiting_custom_lw)
async def msg_custom_lw(message: Message, state: FSMContext) -> None:
    raw = (message.text or "").strip().lower()
    mult = 60 if raw.endswith("m") else 1
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not digits:
        await message.answer("❌ Please send a valid duration in seconds (e.g. <code>120</code>).")
        return

    seconds = max(30, min(3600, int(digits) * mult))
    await state.clear()
    mode_label, targets = await db.resolve_target_accounts(message.from_user.id)
    for acc in targets:
        await guard_engine.open_smart_login_window(acc["account_id"], seconds, owner_id=acc["owner_id"])

    await message.answer(
        f"🟢 <b>Custom Login Window ({seconds}s) Opened for {html.escape(mode_label)}!</b>\n"
        "Log into your device now — incoming OTP &amp; 2FA will appear here automatically.",
        reply_markup=build_login_window_keyboard(),
    )


@router.callback_query(F.data == "lw:close")
async def cb_lw_close(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    for acc in targets:
        await db.upsert_account({**acc, "login_window_until": 0})
    await cb.answer("🔒 Login Window closed & Guard resumed!")
    await cb.message.edit_text(
        f"🔒 <b>Login Window Closed ({html.escape(mode_label)})</b>\n"
        "Real-Time 24/7 Guard is actively blocking unauthorized logins.",
        reply_markup=build_login_window_keyboard(),
    )


# ─── 7. Complete 2FA Password Control ────────────────────────────────────────
@router.callback_query(F.data == "menu:2fa")
async def cb_menu_2fa(cb: CallbackQuery) -> None:
    mode_label, _ = await db.resolve_target_accounts(cb.from_user.id)
    settings = await db.get_user_settings(cb.from_user.id)
    pre_2fa = settings.get("predefined_2fa", DEFAULT_PREDEFINED_2FA)
    auto_on = bool(settings.get("auto_2fa_enabled", False))
    await cb.answer()
    text = (
        f"🔑 <b>Complete 2FA Password Control</b>\n"
        f"🎯 <b>Target Scope:</b> <code>{html.escape(mode_label)}</code>\n"
        f"🔒 <b>Predefined 1-Tap 2FA:</b> <code>{html.escape(pre_2fa)}</code>\n"
        f"⚙️ <b>Auto-2FA After 24h:</b> <b>{'🟢 ON' if auto_on else '⚪ OFF (Manual Only)'}</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "Toggle Auto-2FA ON/OFF above or choose an action below:"
    )
    await cb.message.edit_text(text, reply_markup=build_2fa_menu_keyboard(auto_2fa_enabled=auto_on))


@router.callback_query(F.data == "2fa:toggle_auto")
async def cb_2fa_toggle_auto(cb: CallbackQuery) -> None:
    settings = await db.get_user_settings(cb.from_user.id)
    new_val = not bool(settings.get("auto_2fa_enabled", False))
    await db.update_user_settings(cb.from_user.id, {"auto_2fa_enabled": new_val})
    await cb.answer("🟢 Auto-2FA After 24h: ON" if new_val else "⚪ Auto-2FA After 24h: OFF")
    await cb_menu_2fa(cb)


@router.callback_query(F.data == "2fa:apply_predefined")
async def cb_2fa_apply_predefined(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ Add an account first!", show_alert=True)
        return

    settings = await db.get_user_settings(cb.from_user.id)
    pre_pw = settings.get("predefined_2fa") or DEFAULT_PREDEFINED_2FA
    await cb.answer("🔑 Applying Predefined 2FA...")

    ok_count = 0
    sched_count = 0
    results = []
    for acc in targets:
        status, msg = await configure_account_2fa(acc, new_password=pre_pw)
        if status == "OK":
            ok_count += 1
            await db.upsert_account({**acc, "two_fa_password": pre_pw})
        elif status == "SCHEDULED_24H":
            sched_count += 1
            await db.upsert_account({
                **acc,
                "scheduled_24h_at": int(time.time()) + 24 * 3600 + 60,
                "scheduled_24h_reason": "Predefined 2FA Lockdown after 24h",
            })
        results.append(f"• <code>{acc.get('phone')}</code>: {msg}")

    await cb.message.edit_text(
        f"🔑 <b>Predefined 2FA Result ({html.escape(mode_label)})</b>\n"
        f"✅ Applied Immediately: <b>{ok_count}</b>  |  ⏳ Queued for 24h: <b>{sched_count}</b>\n\n"
        + "\n".join(results[:10]),
        reply_markup=build_2fa_menu_keyboard(),
    )


@router.callback_query(F.data == "2fa:edit_predefined")
async def cb_2fa_edit_predefined(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_predefined_2fa)
    await cb.answer()
    await cb.message.edit_text(
        "✏️ <b>Edit Predefined 2FA Password</b>\n\n"
        "Send the new default 2FA password you want saved for 1-Tap &amp; 24-Hour Auto-Lockdown:",
        reply_markup=build_cancel_keyboard("menu:2fa"),
    )


@router.message(ShieldStates.waiting_predefined_2fa)
async def msg_edit_predefined_2fa(message: Message, state: FSMContext) -> None:
    pw = (message.text or "").strip()
    if len(pw) < 4:
        await message.answer("❌ Please enter a password with at least 4 characters.")
        return
    await state.clear()
    await db.update_user_settings(message.from_user.id, {"predefined_2fa": pw})
    await message.answer(
        f"✅ <b>Predefined 2FA updated to:</b> <code>{html.escape(pw)}</code>",
        reply_markup=build_2fa_menu_keyboard(),
    )


@router.callback_query(F.data == "2fa:set_new")
async def cb_2fa_set_new(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_new_2fa)
    await cb.answer()
    await cb.message.edit_text(
        "➕ <b>Set New 2FA Password</b>\n\n"
        "Send the new 2FA password to apply to the selected account(s):",
        reply_markup=build_cancel_keyboard("menu:2fa"),
    )


@router.message(ShieldStates.waiting_new_2fa)
async def msg_set_new_2fa(message: Message, state: FSMContext) -> None:
    pw = (message.text or "").strip()
    await state.clear()
    mode_label, targets = await db.resolve_target_accounts(message.from_user.id)
    lines = [f"🔑 <b>Set New 2FA — {html.escape(mode_label)}</b>\n"]
    for acc in targets:
        status, msg = await configure_account_2fa(acc, new_password=pw)
        if status == "OK":
            await db.upsert_account({**acc, "two_fa_password": pw})
        lines.append(f"• <code>{acc.get('phone')}</code>: {msg}")
    await message.answer("\n".join(lines[:12]), reply_markup=build_2fa_menu_keyboard())


@router.callback_query(F.data == "2fa:change")
async def cb_2fa_change(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_change_2fa)
    await cb.answer()
    await cb.message.edit_text(
        "🔄 <b>Change Existing 2FA Password</b>\n\n"
        "Send the <b>Old Password</b> and <b>New Password</b> separated by <code>|</code>:\n"
        "Example: <code>OldPass123 | NewPass456</code>",
        reply_markup=build_cancel_keyboard("menu:2fa"),
    )


@router.message(ShieldStates.waiting_change_2fa)
async def msg_change_2fa(message: Message, state: FSMContext) -> None:
    raw = (message.text or "").strip()
    if "|" not in raw:
        await message.answer("❌ Please use the format: <code>OldPassword | NewPassword</code>")
        return
    old_pw, new_pw = [x.strip() for x in raw.split("|", 1)]
    await state.clear()
    mode_label, targets = await db.resolve_target_accounts(message.from_user.id)
    lines = [f"🔄 <b>Change 2FA — {html.escape(mode_label)}</b>\n"]
    for acc in targets:
        status, msg = await configure_account_2fa(acc, new_password=new_pw, current_password=old_pw)
        if status == "OK":
            await db.upsert_account({**acc, "two_fa_password": new_pw})
        lines.append(f"• <code>{acc.get('phone')}</code>: {msg}")
    await message.answer("\n".join(lines[:12]), reply_markup=build_2fa_menu_keyboard())


@router.callback_query(F.data == "2fa:remove")
async def cb_2fa_remove(cb: CallbackQuery, state: FSMContext) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ No accounts found!", show_alert=True)
        return

    if all(acc.get("two_fa_password") for acc in targets):
        await cb.answer("🔓 Removing 2FA...")
        lines = [f"🔓 <b>Remove 2FA — {html.escape(mode_label)}</b>\n"]
        for acc in targets:
            status, msg = await configure_account_2fa(
                acc, new_password=None, current_password=acc.get("two_fa_password")
            )
            if status == "OK":
                await db.upsert_account({**acc, "two_fa_password": ""})
            lines.append(f"• <code>{acc.get('phone')}</code>: {msg}")
        await cb.message.edit_text("\n".join(lines[:12]), reply_markup=build_2fa_menu_keyboard())
        return

    await state.set_state(ShieldStates.waiting_remove_2fa)
    await cb.answer()
    await cb.message.edit_text(
        "🔓 <b>Remove (Turn Off) 2FA Password</b>\n\n"
        "Send the current 2FA password to turn off 2FA on the selected account(s):",
        reply_markup=build_cancel_keyboard("menu:2fa"),
    )


@router.message(ShieldStates.waiting_remove_2fa)
async def msg_remove_2fa(message: Message, state: FSMContext) -> None:
    cur_pw = (message.text or "").strip()
    await state.clear()
    mode_label, targets = await db.resolve_target_accounts(message.from_user.id)
    lines = [f"🔓 <b>Remove 2FA — {html.escape(mode_label)}</b>\n"]
    for acc in targets:
        status, msg = await configure_account_2fa(acc, new_password=None, current_password=cur_pw)
        if status == "OK":
            await db.upsert_account({**acc, "two_fa_password": ""})
        lines.append(f"• <code>{acc.get('phone')}</code>: {msg}")
    await message.answer("\n".join(lines[:12]), reply_markup=build_2fa_menu_keyboard())


@router.callback_query(F.data == "2fa:reset_forgotten")
async def cb_2fa_reset_forgotten(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ Add an account first!", show_alert=True)
        return

    await cb.answer("♻️ Starting auto email 2FA recovery...")
    settings = await db.get_user_settings(cb.from_user.id)
    pre_pw = settings.get("predefined_2fa", DEFAULT_PREDEFINED_2FA)
    gmail_slots = settings.get("gmail_slots", [])

    await cb.message.edit_text(f"⏳ <b>Recovering forgotten 2FA for {html.escape(mode_label)} via linked email...</b>")
    lines = [f"♻️ <b>Reset Forgotten 2FA — {html.escape(mode_label)}</b>\n"]
    for acc in targets[:5]:
        ok, msg = await reset_forgotten_2fa_password(acc, new_password=pre_pw, gmail_slots=gmail_slots)
        if ok and "updated" in msg:
            await db.upsert_account({**acc, "two_fa_password": pre_pw})
        lines.append(f"• <code>{acc.get('phone')}</code>: {msg}")

    await cb.message.edit_text("\n".join(lines), reply_markup=build_2fa_menu_keyboard())


# ─── 8. 1-Tap Temp-Mail & Multi-Gmail Auto-OTP ───────────────────────────────
@router.callback_query(F.data == "menu:email")
async def cb_menu_email(cb: CallbackQuery) -> None:
    mode_label, _ = await db.resolve_target_accounts(cb.from_user.id)
    settings = await db.get_user_settings(cb.from_user.id)
    gmail_slots = settings.get("gmail_slots", [])
    await cb.answer()

    slot_lines = []
    for idx, s in enumerate(gmail_slots, 1):
        slot_lines.append(
            f"   <b>Priority {idx}:</b> <code>{html.escape(s['email'])}</code> ({len(s.get('used_aliases', []))} variations used)"
        )
    slots_text = "\n".join(slot_lines) if slot_lines else "   <i>No Gmail accounts connected yet (0/5)</i>"

    text = (
        f"📧 <b>1-Tap Temp-Mail &amp; Gmail Auto-OTP</b>\n"
        f"🎯 <b>Target Scope:</b> <code>{html.escape(mode_label)}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"📬 <b>Connected Gmail Slots ({len(gmail_slots)}/{MAX_GMAIL_SLOTS}):</b>\n{slots_text}\n\n"
        "• <b>1-Tap Bind Free Temp-Mail:</b> Generates a free disposable email (GrabMail / 1secmail) &amp; auto-verifies Telegram's 6-digit code.\n"
        "• <b>1-Tap Bind Gmail Alias:</b> Assigns a unique Gmail casing/dot variation &amp; reads Telegram's 6-digit code via SSL IMAP automatically."
    )
    await cb.message.edit_text(text, reply_markup=build_email_menu_keyboard(gmail_slots))


@router.callback_query(F.data == "email:bind_tempmail")
async def cb_email_bind_tempmail(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ Add an account first!", show_alert=True)
        return

    await cb.answer("⚡ Generating free Temp-Mail & auto-verifying...")
    settings = await db.get_user_settings(cb.from_user.id)
    await cb.message.edit_text(
        f"⏳ <b>Generating disposable email &amp; waiting for Telegram's 6-digit code ({html.escape(mode_label)})...</b>"
    )

    lines = [f"📧 <b>1-Tap Temp-Mail Bind — {html.escape(mode_label)}</b>\n"]
    for acc in targets[:5]:
        mailbox = await TempMailEngine.create_temp_mailbox()
        addr = mailbox["address"]

        async def _poll_temp() -> Optional[str]:
            return await TempMailEngine.fetch_latest_code(mailbox, wait_seconds=38)

        ok, msg = await bind_and_verify_email_on_account(
            acc,
            email_address=addr,
            code_fetcher_coro=_poll_temp,
            two_fa_password=acc.get("two_fa_password") or settings.get("predefined_2fa"),
        )
        await db.upsert_account({
            **acc,
            "linked_email": addr if ok else acc.get("linked_email", ""),
            "temp_mail_account": mailbox,
        })
        lines.append(f"• <code>{acc.get('phone')}</code>: {msg}")

    await cb.message.edit_text(
        "\n".join(lines),
        reply_markup=build_email_menu_keyboard(settings.get("gmail_slots", [])),
    )


@router.callback_query(F.data == "email:add_gmail")
async def cb_email_add_gmail(cb: CallbackQuery, state: FSMContext) -> None:
    settings = await db.get_user_settings(cb.from_user.id)
    if len(settings.get("gmail_slots", [])) >= MAX_GMAIL_SLOTS:
        await cb.answer("⚠️ All 5 Gmail slots are full! Remove a slot first.", show_alert=True)
        return

    await state.set_state(ShieldStates.waiting_gmail_add)
    await cb.answer()
    await cb.message.edit_text(
        "➕ <b>Connect Gmail Account (Up to 5 Priority Slots)</b>\n\n"
        "Send your <b>Gmail Address</b> and <b>16-character Google App Password</b> separated by <code>|</code> (or space):\n"
        "Example: <code>myname@gmail.com | abcd efgh ijkl mnop</code>\n\n"
        "<i>(Create an App Password in Google Account → Security → 2-Step Verification → App Passwords)</i>",
        reply_markup=build_cancel_keyboard("menu:email"),
    )


@router.message(ShieldStates.waiting_gmail_add)
async def msg_add_gmail(message: Message, state: FSMContext) -> None:
    raw = (message.text or "").strip()
    if "|" in raw:
        email_addr, app_pw = [x.strip() for x in raw.split("|", 1)]
    else:
        parts = raw.split()
        if len(parts) < 2 or "@" not in parts[0]:
            await message.answer("❌ Please send in format: <code>email@gmail.com | 16_char_app_password</code>")
            return
        email_addr = parts[0].strip()
        app_pw = "".join(parts[1:]).strip()

    wait_msg = await message.answer("⏳ <b>Testing Gmail SSL IMAP connection...</b>")
    ok, err = await GmailImapEngine.verify_gmail_credentials(email_addr, app_pw)
    if not ok:
        await wait_msg.edit_text(
            f"❌ Could not log in to Gmail IMAP: <code>{html.escape(err[:80])}</code>\n"
            "Please make sure 2-Step Verification is enabled and you used a 16-character Google App Password.",
            reply_markup=build_cancel_keyboard("menu:email"),
        )
        return

    await state.clear()
    settings = await db.get_user_settings(message.from_user.id)
    slots = list(settings.get("gmail_slots", []))
    slots.append({
        "email": email_addr,
        "app_password": app_pw,
        "used_aliases": [],
        "added_at": int(time.time()),
    })
    await db.update_user_settings(message.from_user.id, {"gmail_slots": slots})
    await wait_msg.edit_text(
        f"✅ <b>Gmail Priority {len(slots)} Connected!</b> (<code>{html.escape(email_addr)}</code>)",
        reply_markup=build_email_menu_keyboard(slots),
    )


@router.callback_query(F.data == "email:clear_gmail")
async def cb_email_clear_gmail(cb: CallbackQuery) -> None:
    settings = await db.get_user_settings(cb.from_user.id)
    slots = list(settings.get("gmail_slots", []))
    if slots:
        removed = slots.pop()
        await db.update_user_settings(cb.from_user.id, {"gmail_slots": slots})
        await cb.answer(f"🗑 Removed {removed['email']}")
    else:
        await cb.answer("No Gmail connected.")
    await cb_menu_email(cb)


@router.callback_query(F.data == "email:bind_gmail")
async def cb_email_bind_gmail(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    settings = await db.get_user_settings(cb.from_user.id)
    slots = list(settings.get("gmail_slots", []))
    if not slots:
        await cb.answer("⚠️ Connect at least 1 Gmail account first!", show_alert=True)
        return
    if not targets:
        await cb.answer("⚠️ Add a Telegram account first!", show_alert=True)
        return

    await cb.answer("📨 Binding Gmail alias & auto-reading IMAP OTP...")
    await cb.message.edit_text(f"⏳ <b>Binding Gmail alias &amp; waiting for IMAP OTP ({html.escape(mode_label)})...</b>")

    lines = [f"📨 <b>1-Tap Gmail Auto-Bind — {html.escape(mode_label)}</b>\n"]
    for acc in targets[:5]:
        chosen_slot = None
        chosen_alias = None
        for slot in slots:
            alias = GmailImapEngine.generate_unique_alias(slot["email"], slot.get("used_aliases", []))
            if alias:
                chosen_slot = slot
                chosen_alias = alias
                break

        if not chosen_slot or not chosen_alias:
            lines.append(f"• <code>{acc.get('phone')}</code>: ⚠️ All Gmail alias slots exhausted.")
            continue

        async def _poll_gmail() -> Optional[str]:
            return await GmailImapEngine.poll_gmail_for_otp(
                chosen_slot["email"],
                chosen_slot["app_password"],
                target_alias=chosen_alias,
                wait_seconds=38,
            )

        ok, msg = await bind_and_verify_email_on_account(
            acc,
            email_address=chosen_alias,
            code_fetcher_coro=_poll_gmail,
            two_fa_password=acc.get("two_fa_password") or settings.get("predefined_2fa"),
        )
        if ok:
            chosen_slot.setdefault("used_aliases", []).append(chosen_alias)
            await db.upsert_account({**acc, "linked_email": chosen_alias})
        lines.append(f"• <code>{acc.get('phone')}</code>: {msg}")

    await db.update_user_settings(cb.from_user.id, {"gmail_slots": slots})
    await cb.message.edit_text("\n".join(lines), reply_markup=build_email_menu_keyboard(slots))


# ─── 9. Global Safe Devices Whitelist & 1-Tap Kick All ───────────────────────
@router.callback_query(F.data == "menu:devices")
async def cb_menu_devices(cb: CallbackQuery) -> None:
    mode_label, _ = await db.resolve_target_accounts(cb.from_user.id)
    settings = await db.get_user_settings(cb.from_user.id)
    g_wl = settings.get("global_whitelist", [])
    await cb.answer()

    wl_labels = []
    for item in g_wl:
        if str(item).startswith("preset:"):
            pkey = str(item).split(":", 1)[1]
            wl_labels.append(WHITELIST_PRESETS.get(pkey, {}).get("label", item))
        else:
            wl_labels.append(f"💻 {item}")
    wl_str = ", ".join(wl_labels) if wl_labels else "None (All unknown devices are kicked immediately)"

    text = (
        f"🛡 <b>Safe Devices Whitelist &amp; Session Manager</b>\n"
        f"🎯 <b>Target Scope:</b> <code>{html.escape(mode_label)}</code>\n"
        f"✅ <b>Global Whitelist:</b> <code>{html.escape(wl_str)}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "• Whitelisted device presets or custom names are <b>never kicked</b> across any of your accounts.\n"
        "• Tap <b>📱 View Active Devices &amp; Logout / Whitelist</b> to inspect live sessions on each account."
    )
    await cb.message.edit_text(text, reply_markup=build_devices_menu_keyboard(g_wl))


@router.callback_query(F.data.startswith("dev:toggle_preset:"))
async def cb_dev_toggle_preset(cb: CallbackQuery) -> None:
    pkey = cb.data.split(":", 2)[2]
    tag = f"preset:{pkey}"
    settings = await db.get_user_settings(cb.from_user.id)
    g_wl = list(settings.get("global_whitelist", []))
    if tag in g_wl:
        g_wl.remove(tag)
        await cb.answer(f"Removed {pkey.upper()} from whitelist")
    else:
        g_wl.append(tag)
        await cb.answer(f"✅ Whitelisted {pkey.upper()} devices!")
    await db.update_user_settings(cb.from_user.id, {"global_whitelist": g_wl})
    await cb_menu_devices(cb)


@router.callback_query(F.data == "dev:add_custom")
async def cb_dev_add_custom(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_custom_device)
    await cb.answer()
    await cb.message.edit_text(
        "✍️ <b>Add Custom Safe Device Name</b>\n\n"
        "Send your device model or name (e.g. <code>iPhone 15 Pro</code>, <code>Samsung S24</code>, <code>MacBook Pro</code>):",
        reply_markup=build_cancel_keyboard("menu:devices"),
    )


@router.message(ShieldStates.waiting_custom_device)
async def msg_add_custom_device(message: Message, state: FSMContext) -> None:
    name = (message.text or "").strip()
    await state.clear()
    settings = await db.get_user_settings(message.from_user.id)
    g_wl = list(settings.get("global_whitelist", []))
    if name and name not in g_wl:
        g_wl.append(name)
    await db.update_user_settings(message.from_user.id, {"global_whitelist": g_wl})
    await message.answer(
        f"✅ Added <code>{html.escape(name)}</code> to your Global Safe Devices whitelist!",
        reply_markup=build_devices_menu_keyboard(g_wl),
    )


@router.callback_query(F.data == "dev:clear_wl")
async def cb_dev_clear_wl(cb: CallbackQuery) -> None:
    await db.update_user_settings(cb.from_user.id, {"global_whitelist": []})
    await cb.answer("🧹 Cleared Global Device Whitelist.")
    await cb_menu_devices(cb)


@router.callback_query(F.data == "dev:kick_all")
async def cb_dev_kick_all(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ No accounts found!", show_alert=True)
        return

    await cb.answer("🥾 Logging out all other non-whitelisted devices...")
    settings = await db.get_user_settings(cb.from_user.id)
    g_wl = settings.get("global_whitelist", [])

    total_kicked = 0
    total_skipped = 0
    sched_24h = 0
    kicked_summary: List[str] = []

    for acc in targets:
        res = await kick_all_other_authorizations(acc, g_wl, respect_whitelist=True)
        total_kicked += res["kicked_count"]
        total_skipped += res["skipped_count"]
        for kd in res["kicked_devices"][:3]:
            kicked_summary.append(f"• <code>{acc.get('phone')}</code> → {html.escape(kd)}")
        if res["hit_24h"]:
            sched_24h += 1
            await db.upsert_account({
                **acc,
                "scheduled_24h_at": int(time.time()) + 24 * 3600 + 60,
                "scheduled_24h_reason": "Auto-Kick after 24h New Session Rule",
            })

    extra_block = ("\n\n<b>Logged Out Sessions:</b>\n" + "\n".join(kicked_summary[:10])) if kicked_summary else ""
    await cb.message.edit_text(
        f"🥾 <b>1-Tap Logout All Other Devices ({html.escape(mode_label)})</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"✅ <b>Logged Out Immediately:</b> <b>{total_kicked}</b> session(s)\n"
        f"🛡 <b>Whitelisted Safe Kept:</b> <b>{total_skipped}</b> session(s)\n"
        f"⏳ <b>Queued for 24h Auto-Kick:</b> <b>{sched_24h}</b> account(s)"
        f"{extra_block}",
        reply_markup=build_devices_menu_keyboard(g_wl),
    )


# ─── 10. Export Accounts (.zip with .session + .json, Session String, 1-Device Splitter) ─
@router.callback_query(F.data == "menu:export")
async def cb_menu_export(cb: CallbackQuery) -> None:
    mode_label, _ = await db.resolve_target_accounts(cb.from_user.id)
    await cb.answer()
    await cb.message.edit_text(
        f"📦 <b>Export Accounts</b>\n"
        f"🎯 <b>Target Scope:</b> <code>{html.escape(mode_label)}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "• <b>Download .zip (.session + .json):</b> Includes valid SQLite <code>.session</code> + <code>.json</code> with preserved device fingerprint &amp; 2FA.\n"
        "• <b>Get Session String &amp; Hex Key:</b> Copyable Telethon StringSession + 512-char Hex Key.\n"
        "• <b>1-Device Clean Splitter:</b> Kicks other devices and splits Clean 1-Device accounts vs 24h-Locked accounts into separate ZIPs.",
        reply_markup=build_export_menu_keyboard(),
    )


@router.callback_query(F.data == "export:zip")
async def cb_export_zip(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ No accounts to export!", show_alert=True)
        return

    await cb.answer("📦 Packaging .session + .json ZIP...")
    zip_bytes = export_accounts_to_zip_bytes(targets)
    fname = (
        f"Shield_Export_{targets[0].get('phone', 'account').lstrip('+')}.zip"
        if len(targets) == 1
        else f"Shield_Export_{len(targets)}_Accounts.zip"
    )
    doc = BufferedInputFile(zip_bytes, filename=fname)
    await cb.message.answer_document(
        doc,
        caption=(
            f"📦 <b>{html.escape(get_brand_name())} — Session + JSON Export</b>\n"
            f"🎯 <b>Exported:</b> <code>{html.escape(mode_label)}</code>\n"
            f"✅ Includes <code>.session</code> + <code>.json</code> with original device fingerprint &amp; 2FA."
        ),
    )


@router.callback_query(F.data == "export:string")
async def cb_export_string(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ No accounts to export!", show_alert=True)
        return

    await cb.answer("🔑 Preparing Session Strings...")
    chunk_size = 3
    total_chunks = (len(targets) + chunk_size - 1) // chunk_size
    for idx in range(0, len(targets), chunk_size):
        batch = targets[idx : idx + chunk_size]
        part_num = (idx // chunk_size) + 1
        blocks = [f"🔑 <b>Session String &amp; Hex Key Export ({part_num}/{total_chunks}) — {html.escape(mode_label)}</b>\n"]
        for acc in batch:
            hex_k = to_hex_auth_key(acc.get("session_string", ""))
            blocks.append(
                f"📱 <b>{acc.get('country_flag', '🌍')} {acc.get('phone')}</b> (📅 {acc.get('creation_year')} • <code>#{acc.get('hex_id', '')}</code>)\n"
                f"🔑 <b>2FA:</b> <code>{html.escape(acc.get('two_fa_password') or 'None')}</code>\n"
                f"🧵 <b>StringSession:</b>\n<code>{acc.get('session_string')}</code>\n"
                f"💠 <b>Hex Key:</b>\n<code>{hex_k}</code>"
            )
        is_last = (idx + chunk_size) >= len(targets)
        await cb.message.answer(
            "\n\n".join(blocks),
            reply_markup=build_export_menu_keyboard() if is_last else None,
        )


@router.callback_query(F.data == "export:splitter")
async def cb_export_splitter(cb: CallbackQuery) -> None:
    mode_label, targets = await db.resolve_target_accounts(cb.from_user.id)
    if not targets:
        await cb.answer("⚠️ No accounts to split!", show_alert=True)
        return

    await cb.answer("✂️ Running 1-Device Clean Splitter...")
    await cb.message.edit_text(f"⏳ <b>Running 1-Device Clean Splitter on {html.escape(mode_label)}...</b>")
    settings = await db.get_user_settings(cb.from_user.id)
    g_wl = settings.get("global_whitelist", [])

    clean_1dev = []
    locked_24h = []
    total_kicked = 0

    for acc in targets:
        res = await kick_all_other_authorizations(acc, g_wl, respect_whitelist=False)
        total_kicked += res["kicked_count"]
        if res["remaining_others"] == 0:
            clean_1dev.append(acc)
        else:
            locked_24h.append(acc)

    await cb.message.edit_text(
        f"✂️ <b>1-Device Clean Splitter Complete!</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"✅ <b>Clean (Only 1 Device Active):</b> <b>{len(clean_1dev)}</b>\n"
        f"⏳ <b>Multi-Device (24h Locked):</b> <b>{len(locked_24h)}</b>\n"
        f"🥾 <b>Other Sessions Logged Out:</b> <b>{total_kicked}</b>",
        reply_markup=build_export_menu_keyboard(),
    )
    if clean_1dev:
        z1 = export_accounts_to_zip_bytes(clean_1dev)
        await cb.message.answer_document(
            BufferedInputFile(z1, filename=f"Clean_1Device_{len(clean_1dev)}_Accounts.zip"),
            caption=f"✅ <b>Clean 1-Device Pack ({len(clean_1dev)} Accounts)</b>",
        )
    if locked_24h:
        z2 = export_accounts_to_zip_bytes(locked_24h)
        await cb.message.answer_document(
            BufferedInputFile(z2, filename=f"24h_Locked_{len(locked_24h)}_Accounts.zip"),
            caption=f"⏳ <b>24h-Locked Multi-Device Pack ({len(locked_24h)} Accounts)</b>",
        )


# ─── 11. Cloud Persistence & 1-Tap Backup / Restore ──────────────────────────
@router.callback_query(F.data == "menu:backup")
async def cb_menu_backup(cb: CallbackQuery) -> None:
    accounts = await db.list_accounts(cb.from_user.id)
    await cb.answer()
    await cb.message.edit_text(
        f"☁️ <b>Cloud Persistence &amp; 1-Tap Backup</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"🗄 <b>Active Database:</b> <code>{html.escape(DB_MODE_LABEL)}</code>\n"
        f"📱 <b>Protected Accounts in Vault:</b> <b>{len(accounts)}</b>\n\n"
        "• All accounts, sessions, whitelists, 2FA passwords, and Gmail slots are saved automatically with AES-256 encryption.\n"
        "• Download a <b>1-Tap Full Backup File</b> anytime and restore it in 1 tap!",
        reply_markup=build_backup_menu_keyboard(),
    )


@router.callback_query(F.data == "backup:download")
async def cb_backup_download(cb: CallbackQuery) -> None:
    await cb.answer("📥 Generating 1-Tap Backup file...")
    is_admin = cb.from_user.id in ADMIN_IDS or cb.from_user.id == ADMIN_ID
    payload = await db.export_backup_payload(cb.from_user.id, include_all_users=is_admin)
    raw_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
    fname = f"Shield_Backup_{int(time.time())}.json"
    await cb.message.answer_document(
        BufferedInputFile(raw_bytes, filename=fname),
        caption=(
            f"☁️ <b>{html.escape(get_brand_name())} — 1-Tap Complete Backup</b>\n"
            f"📱 <b>Accounts Included:</b> <b>{payload['accounts_count']}</b>\n"
            f"<i>Upload this file anytime via '📤 Restore from Backup File' to restore everything in 1 tap.</i>"
        ),
    )


@router.callback_query(F.data == "backup:restore_prompt")
async def cb_backup_restore_prompt(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_backup_file)
    await cb.answer()
    await cb.message.edit_text(
        "📤 <b>1-Tap Restore from Backup File</b>\n\n"
        "Upload your <code>Shield_Backup_*.json</code> file now to restore all accounts, whitelists, 2FA, and Gmail settings:",
        reply_markup=build_cancel_keyboard("menu:backup"),
    )


@router.message(ShieldStates.waiting_backup_file, F.document)
async def msg_backup_restore_file(message: Message, state: FSMContext, bot: Bot) -> None:
    buf = io.BytesIO()
    await bot.download(message.document, destination=buf)
    try:
        payload = json.loads(buf.getvalue().decode("utf-8"))
        restored_accs, restored_settings = await db.import_backup_payload(
            message.from_user.id, payload, is_admin=is_admin_user(message.from_user.id)
        )
    except Exception:
        await message.answer(
            "❌ Invalid backup file. Please upload a valid <code>Shield_Backup_*.json</code> file.",
            reply_markup=build_cancel_keyboard("menu:backup"),
        )
        return

    await state.clear()
    await guard_engine.start_all()
    await message.answer(
        f"✅ <b>1-Tap Backup Restored Successfully!</b>\n"
        f"📱 <b>Restored Accounts:</b> <b>{restored_accs}</b>\n"
        f"⚙️ <b>Restored Settings Profiles:</b> <b>{restored_settings}</b>\n"
        f"🛡 <b>24/7 Real-Time Guard restarted for all accounts!</b>"
    )
    await show_home_screen(message, message.from_user.id, edit=False)


# ─── 11B. Optional Sticky Proxy Manager (HTTP / SOCKS5 + Direct ₹0 Fallback) ─
@router.callback_query(F.data == "menu:proxy")
async def cb_menu_proxy(cb: CallbackQuery) -> None:
    settings = await db.get_user_settings(cb.from_user.id)
    proxies = settings.get("proxies", [])
    enabled = bool(settings.get("proxy_enabled", False))
    await cb.answer()

    if proxies:
        p_lines = []
        for idx, raw_p in enumerate(proxies[:10], 1):
            parsed = parse_proxy_string(raw_p) if isinstance(raw_p, str) else raw_p
            if parsed:
                p_lines.append(
                    f"   {idx}. [{parsed['country']}] <code>{parsed['scheme']}://{parsed['host']}:{parsed['port']}</code>"
                )
        pool_text = "\n".join(p_lines)
    else:
        pool_text = "   <i>No proxies added yet (Direct ₹0 Mode active)</i>"

    status_badge = "🟢 ON (Sticky Per-Account Routing)" if (enabled and proxies) else "⚡ Direct Mode (₹0 Cost)"
    text = (
        f"🌐 <b>Optional Sticky Proxy Manager</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"📡 <b>Status:</b> <b>{status_badge}</b>\n"
        f"📦 <b>Saved Proxies ({len(proxies)}):</b>\n{pool_text}\n\n"
        "• Supports <b>SOCKS5 &amp; HTTP</b> proxies with optional country tags (e.g. <code>SG | socks5://user:pass@host:port</code>).\n"
        "• Keeps each account sticky to its country IP so Heroku's Ashburn US location never appears.\n"
        "• Leave empty or turn OFF anytime to run in free Direct Mode."
    )
    await cb.message.edit_text(text, reply_markup=build_proxy_menu_keyboard(enabled, len(proxies)))


@router.callback_query(F.data == "proxy:toggle")
async def cb_proxy_toggle(cb: CallbackQuery) -> None:
    settings = await db.get_user_settings(cb.from_user.id)
    proxies = settings.get("proxies", [])
    new_val = not bool(settings.get("proxy_enabled", False))
    if new_val and not proxies:
        await cb.answer("⚠️ Add at least 1 proxy first before turning Proxy Mode ON!", show_alert=True)
        return
    await db.update_user_settings(cb.from_user.id, {"proxy_enabled": new_val})
    await cb.answer("🟢 Sticky Proxy Mode ON! Reconnecting guards..." if new_val else "⚡ Switched to Direct Mode!")
    await guard_engine.restart_all_for_owner(cb.from_user.id)
    await cb_menu_proxy(cb)


@router.callback_query(F.data == "proxy:add")
async def cb_proxy_add(cb: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(ShieldStates.waiting_proxy_add)
    await cb.answer()
    await cb.message.edit_text(
        "➕ <b>Add Sticky Proxy (1 or Multiple Lines)</b>\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "Send your SOCKS5 or HTTP proxy in any of these formats:\n"
        "• <code>socks5://user:pass@host:port</code>\n"
        "• <code>http://user:pass@host:port</code>\n"
        "• <code>SG | socks5://user:pass@host:port</code> (Country-tagged)\n"
        "• <code>IN | host:port:user:pass</code>\n\n"
        "<i>You can send multiple proxies separated by new lines.</i>",
        reply_markup=build_cancel_keyboard("menu:proxy"),
    )


@router.message(ShieldStates.waiting_proxy_add)
async def msg_proxy_add(message: Message, state: FSMContext) -> None:
    raw_lines = [ln.strip() for ln in (message.text or "").splitlines() if ln.strip()]
    valid_lines = [ln for ln in raw_lines if parse_proxy_string(ln)]

    if not valid_lines:
        await message.answer(
            "❌ Could not parse proxy format. Example: <code>SG | socks5://user:pass@1.2.3.4:1080</code>",
            reply_markup=build_cancel_keyboard("menu:proxy"),
        )
        return

    await state.clear()
    settings = await db.get_user_settings(message.from_user.id)
    proxies = list(settings.get("proxies", []))
    for vl in valid_lines:
        if vl not in proxies:
            proxies.append(vl)

    await db.update_user_settings(
        message.from_user.id, {"proxies": proxies, "proxy_enabled": True}
    )
    await guard_engine.restart_all_for_owner(message.from_user.id)
    await message.answer(
        f"✅ <b>Added {len(valid_lines)} Proxy(s) &amp; Enabled Sticky Proxy Mode!</b>\n"
        f"🛡 Active Guard sockets reconnected through your sticky proxy pool.",
        reply_markup=build_proxy_menu_keyboard(True, len(proxies)),
    )


@router.callback_query(F.data == "proxy:test")
async def cb_proxy_test(cb: CallbackQuery) -> None:
    settings = await db.get_user_settings(cb.from_user.id)
    proxies = settings.get("proxies", [])
    if not proxies:
        await cb.answer("⚠️ No proxies saved to test!", show_alert=True)
        return

    await cb.answer("⚡ Testing proxy connectivity...")
    lines = ["⚡ <b>Proxy Connectivity Check</b>\n━━━━━━━━━━━━━━━━━━━━━━━━"]
    alive_cnt = 0
    for idx, raw_p in enumerate(proxies[:10], 1):
        parsed = parse_proxy_string(raw_p) if isinstance(raw_p, str) else raw_p
        if not parsed:
            continue
        ok, ms = await test_proxy_connectivity(parsed)
        if ok:
            alive_cnt += 1
            lines.append(f"{idx}. 🟢 [{parsed['country']}] <code>{parsed['host']}:{parsed['port']}</code> — <b>{ms} ms</b>")
        else:
            lines.append(f"{idx}. 🔴 [{parsed['country']}] <code>{parsed['host']}:{parsed['port']}</code> — <b>Offline</b>")
    lines.append(f"\n✅ <b>Alive:</b> {alive_cnt}/{len(proxies[:10])}")
    await cb.message.edit_text(
        "\n".join(lines),
        reply_markup=build_proxy_menu_keyboard(bool(settings.get("proxy_enabled")), len(proxies)),
    )


@router.callback_query(F.data == "proxy:clear")
async def cb_proxy_clear(cb: CallbackQuery) -> None:
    await db.update_user_settings(cb.from_user.id, {"proxies": [], "proxy_enabled": False})
    await cb.answer("🗑 Proxies cleared — switched to Direct ₹0 Mode!")
    await guard_engine.restart_all_for_owner(cb.from_user.id)
    await cb_menu_proxy(cb)


# ─── 11C. Complete Admin Control Panel (`/admin`) & Quick Slash Commands ─────
async def _render_admin_panel_text() -> str:
    cfg = await db.get_bot_config()
    all_accs = await db.list_accounts()
    known_users = cfg.get("known_users") or {}
    banned = cfg.get("banned_users") or []
    allowed = cfg.get("allowed_users") or []
    active_guards = len(guard_engine.clients)
    up_sec = int(time.time() - BOT_START_TIME)
    hrs, rem = divmod(up_sec, 3600)
    mins, _ = divmod(rem, 60)

    paused_until = int(cfg.get("global_guard_paused_until", 0))
    now = int(time.time())
    guard_line = (
        f"⏸ Paused ({max(1, (paused_until - now) // 60)}m left)"
        if paused_until > now
        else f"🟢 Active ({active_guards} live sockets)"
    )
    pub_str = "🌐 PUBLIC (All Users)" if cfg.get("public_vault_mode", True) else f"🔒 PRIVATE ({len(allowed)} Allowed)"
    col_str = "🟢 ON" if cfg.get("button_colors_enabled", True) else "⚪ OFF"

    return (
        f"👑 <b>{html.escape(get_brand_name())} — Admin Control Panel</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"👥 <b>Total Users:</b> <b>{len(known_users)}</b>  |  🚫 <b>Banned:</b> <b>{len(banned)}</b>\n"
        f"📱 <b>Total Vault Accounts:</b> <b>{len(all_accs)}</b>\n"
        f"🛡 <b>24/7 Guard Engine:</b> <code>{guard_line}</code>\n"
        f"🔐 <b>Access Mode:</b> <code>{pub_str}</code>\n"
        f"🎨 <b>Coloured Buttons:</b> <code>{col_str}</code>  |  📢 <b>Force Join:</b> <code>{'🟢 ON' if cfg.get('force_join_enabled') else '⚪ OFF'}</code>\n"
        f"☁️ <b>Database:</b> <code>{html.escape(DB_MODE_LABEL)}</code>  |  ⏱ <b>Uptime:</b> <code>{hrs}h {mins}m</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"<b>⚡ Quick Admin Commands:</b>\n"
        f"• <code>/admin</code> — Open this control panel\n"
        f"• <code>/stats</code> — Quick bot &amp; guard statistics\n"
        f"• <code>/broadcast &lt;text&gt;</code> — Send message to all users\n"
        f"• <code>/ban &lt;user_id&gt;</code> | <code>/unban &lt;user_id&gt;</code>\n"
        f"• <code>/allow &lt;user_id&gt;</code> | <code>/disallow &lt;user_id&gt;</code> (Private mode)\n"
        f"• <code>/mode public</code> | <code>/mode private</code>\n"
        f"• <code>/buttoncolors on</code> | <code>/buttoncolors off</code>\n"
        f"• <code>/pauseguard &lt;mins&gt;</code> | <code>/resumeguard</code>\n"
        f"• <code>/branding</code> — Live White-Label Branding Panel\n"
        f"• <code>/setbrand &lt;Name&gt;</code> — Change bot display name\n"
        f"• <code>/setchannel &lt;@ch|link|off&gt;</code> — Set/hide Updates Channel\n"
        f"• <code>/setgroup &lt;@grp|link|off&gt;</code> — Set/hide Support Group\n"
        f"• <code>/setsupport &lt;@user|link|off&gt;</code> — Set/hide Support Contact\n"
        f"• <code>/resetbrand</code> — Reset branding to defaults\n"
        f"• <code>/setforcejoin &lt;@ch|-100id&gt; [link]</code> — Set Force Join channel\n"
        f"• <code>/forcejoin on|off</code> — Toggle Force Join gate\n"
        f"• <code>/errors</code> — View recent technical error logs"
    )


@router.message(Command("admin"))
async def cmd_admin_panel(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        return
    await state.clear()
    cfg = await db.get_bot_config()
    await message.answer(
        await _render_admin_panel_text(),
        reply_markup=build_admin_panel_keyboard(cfg),
    )


@router.message(Command("stats"))
async def cmd_admin_stats(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    cfg = await db.get_bot_config()
    await message.answer(
        await _render_admin_panel_text(),
        reply_markup=build_admin_panel_keyboard(cfg),
    )


@router.message(Command("mode"))
async def cmd_admin_mode(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    arg = parts[1].lower() if len(parts) > 1 else ""
    if arg not in ("public", "private"):
        await message.answer("Usage: <code>/mode public</code> or <code>/mode private</code>")
        return
    is_pub = arg == "public"
    await db.update_bot_config({"public_vault_mode": is_pub})
    await message.answer(
        f"✅ Bot Access Mode set to: <b>{'🌐 PUBLIC (All Users)' if is_pub else '🔒 PRIVATE (Admin &amp; Allowed Only)'}</b>"
    )


@router.message(Command("buttoncolors"))
async def cmd_admin_buttoncolors(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    arg = parts[1].lower() if len(parts) > 1 else ""
    if arg not in ("on", "off"):
        await message.answer("Usage: <code>/buttoncolors on</code> or <code>/buttoncolors off</code>")
        return
    enabled = arg == "on"
    set_runtime_button_colors(enabled)
    await db.update_bot_config({"button_colors_enabled": enabled})
    await message.answer(f"✅ Native Coloured Buttons turned <b>{'ON 🎨' if enabled else 'OFF ⚪'}</b>.")


@router.message(Command("ban"))
async def cmd_admin_ban(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
        await message.answer("Usage: <code>/ban 123456789</code>")
        return
    uid = int(parts[1])
    if is_admin_user(uid):
        await message.answer("⚠️ You cannot ban an Admin.")
        return
    cfg = await db.get_bot_config()
    banned = list(cfg.get("banned_users", []))
    if uid not in banned:
        banned.append(uid)
        await db.update_bot_config({"banned_users": banned})
    await message.answer(f"🚫 Banned user <code>{uid}</code> from using {html.escape(get_brand_name())}.")


@router.message(Command("unban"))
async def cmd_admin_unban(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
        await message.answer("Usage: <code>/unban 123456789</code>")
        return
    uid = int(parts[1])
    cfg = await db.get_bot_config()
    banned = [int(x) for x in cfg.get("banned_users", []) if int(x) != uid]
    await db.update_bot_config({"banned_users": banned})
    await message.answer(f"✅ Unbanned user <code>{uid}</code>.")


@router.message(Command("allow"))
async def cmd_admin_allow(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
        await message.answer("Usage: <code>/allow 123456789</code>")
        return
    uid = int(parts[1])
    cfg = await db.get_bot_config()
    allowed = list(cfg.get("allowed_users", []))
    if uid not in allowed:
        allowed.append(uid)
        await db.update_bot_config({"allowed_users": allowed})
    await message.answer(f"✅ Added <code>{uid}</code> to Private Mode allowed users.")


@router.message(Command("disallow"))
async def cmd_admin_disallow(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    if len(parts) < 2 or not parts[1].lstrip("-").isdigit():
        await message.answer("Usage: <code>/disallow 123456789</code>")
        return
    uid = int(parts[1])
    cfg = await db.get_bot_config()
    allowed = [int(x) for x in cfg.get("allowed_users", []) if int(x) != uid]
    await db.update_bot_config({"allowed_users": allowed})
    await message.answer(f"🗑 Removed <code>{uid}</code> from allowed users.")


@router.message(Command("pauseguard"))
async def cmd_admin_pauseguard(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    mins = int(parts[1]) if (len(parts) > 1 and parts[1].isdigit()) else 30
    mins = max(1, min(1440, mins))
    await db.update_bot_config({"global_guard_paused_until": int(time.time()) + mins * 60})
    await message.answer(f"⏸ <b>Global 24/7 Guard Paused for {mins} minutes.</b> Use <code>/resumeguard</code> to resume early.")


@router.message(Command("resumeguard"))
async def cmd_admin_resumeguard(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    await db.update_bot_config({"global_guard_paused_until": 0})
    started = await guard_engine.start_all()
    await message.answer(f"▶️ <b>Global 24/7 Guard Resumed!</b> ({started} active listener(s))")


@router.message(Command("errors"))
async def cmd_admin_errors(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    errs = await db.get_recent_errors(limit=8)
    if not errs:
        await message.answer("✅ <b>No technical errors recorded!</b>")
        return
    lines = ["📋 <b>Recent Technical Error Logs</b>\n━━━━━━━━━━━━━━━━━━━━━━━━"]
    for idx, e in enumerate(reversed(errs), 1):
        lines.append(
            f"{idx}. <code>{html.escape(str(e.get('action', '')))}</code> (User: <code>{e.get('user_id')}</code>)\n"
            f"   └ <code>{html.escape(str(e.get('error', ''))[:120])}</code>"
        )
    await message.answer("\n".join(lines))


async def _run_broadcast(bot: Bot, text: str) -> Tuple[int, int]:
    cfg = await db.get_bot_config()
    known = cfg.get("known_users") or {}
    safe_body = html.escape(text or "")
    sent = 0
    failed = 0
    for uid_str in list(known.keys()):
        try:
            await bot.send_message(int(uid_str), f"📢 <b>{html.escape(get_brand_name())} Announcement</b>\n\n{safe_body}")
            sent += 1
        except TelegramRetryAfter as e:
            await asyncio.sleep(float(e.retry_after) + 0.5)
            try:
                await bot.send_message(int(uid_str), f"📢 <b>{html.escape(get_brand_name())} Announcement</b>\n\n{safe_body}")
                sent += 1
            except Exception:
                failed += 1
        except Exception:
            failed += 1
        await asyncio.sleep(0.05)
    return sent, failed


@router.message(Command("broadcast"))
async def cmd_admin_broadcast(message: Message, bot: Bot) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split(None, 1)
    if len(parts) < 2 or not parts[1].strip():
        await message.answer("Usage: <code>/broadcast Your announcement message here</code>")
        return
    wait_m = await message.answer("📢 <b>Sending broadcast to all users...</b>")
    sent, failed = await _run_broadcast(bot, parts[1].strip())
    await wait_m.edit_text(f"✅ <b>Broadcast Complete!</b>\n• Delivered: <b>{sent}</b>  |  Failed/Blocked: <b>{failed}</b>")


# ─── Admin Panel Inline Callbacks ────────────────────────────────────────────
@router.callback_query(F.data == "adm:panel")
async def cb_adm_panel(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        await cb.answer("🔒 Admin only.", show_alert=True)
        return
    await cb.answer()
    cfg = await db.get_bot_config()
    await cb.message.edit_text(
        await _render_admin_panel_text(),
        reply_markup=build_admin_panel_keyboard(cfg),
    )


@router.callback_query(F.data == "adm:toggle_public")
async def cb_adm_toggle_public(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    cfg = await db.get_bot_config()
    new_val = not bool(cfg.get("public_vault_mode", True))
    cfg = await db.update_bot_config({"public_vault_mode": new_val})
    await cb.answer("🌐 Switched to PUBLIC Mode" if new_val else "🔒 Switched to PRIVATE Mode")
    await cb.message.edit_text(await _render_admin_panel_text(), reply_markup=build_admin_panel_keyboard(cfg))


@router.callback_query(F.data == "adm:toggle_colors")
async def cb_adm_toggle_colors(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    cfg = await db.get_bot_config()
    new_val = not bool(cfg.get("button_colors_enabled", True))
    set_runtime_button_colors(new_val)
    cfg = await db.update_bot_config({"button_colors_enabled": new_val})
    await cb.answer("🎨 Button Colours: ON" if new_val else "⚪ Button Colours: OFF")
    await cb.message.edit_text(await _render_admin_panel_text(), reply_markup=build_admin_panel_keyboard(cfg))


@router.callback_query(F.data == "adm:pause_guard")
async def cb_adm_pause_guard(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    cfg = await db.update_bot_config({"global_guard_paused_until": int(time.time()) + 1800})
    await cb.answer("⏸ Global Guard Paused for 30 minutes!", show_alert=True)
    await cb.message.edit_text(await _render_admin_panel_text(), reply_markup=build_admin_panel_keyboard(cfg))


@router.callback_query(F.data == "adm:resume_guard")
async def cb_adm_resume_guard(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    cfg = await db.update_bot_config({"global_guard_paused_until": 0})
    await guard_engine.start_all()
    await cb.answer("▶️ Global Guard Resumed!", show_alert=True)
    await cb.message.edit_text(await _render_admin_panel_text(), reply_markup=build_admin_panel_keyboard(cfg))


@router.callback_query(F.data == "adm:restart_guards")
async def cb_adm_restart_guards(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await cb.answer("🔄 Restarting all 24/7 Guard sockets...")
    cnt = await guard_engine.start_all()
    cfg = await db.get_bot_config()
    await cb.message.edit_text(
        f"✅ <b>Restarted {cnt} Active 24/7 Guard Socket(s)!</b>\n\n" + await _render_admin_panel_text(),
        reply_markup=build_admin_panel_keyboard(cfg),
    )


@router.callback_query(F.data == "adm:users")
async def cb_adm_users(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await cb.answer()
    cfg = await db.get_bot_config()
    known = cfg.get("known_users") or {}
    all_accs = await db.list_accounts()
    banned = set(int(x) for x in cfg.get("banned_users", []))

    acc_counts: Dict[int, int] = {}
    for a in all_accs:
        oid = int(a.get("owner_id", 0))
        acc_counts[oid] = acc_counts.get(oid, 0) + 1

    lines = [f"👥 <b>Registered Users ({len(known)})</b>\n━━━━━━━━━━━━━━━━━━━━━━━━"]
    for idx, u in enumerate(list(known.values())[:20], 1):
        uid = int(u["user_id"])
        uname = f"@{u['username']}" if u.get("username") else html.escape(u.get("first_name", "User"))
        status = "🚫 BANNED" if uid in banned else ("👑 ADMIN" if is_admin_user(uid) else "🟢")
        lines.append(f"{idx}. {status} {uname} (<code>{uid}</code>) — <b>{acc_counts.get(uid, 0)}</b> accs")

    kb = InlineKeyboardMarkup(inline_keyboard=[[cbtn("⬅️ Back to Admin Panel", callback_data="adm:panel", color=COLOR_BLUE)]])
    await cb.message.edit_text("\n".join(lines), reply_markup=kb)


@router.callback_query(F.data == "adm:errors")
async def cb_adm_errors(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await cb.answer()
    errs = await db.get_recent_errors(limit=8)
    if not errs:
        text = "✅ <b>No technical errors recorded!</b>"
    else:
        lines = ["📋 <b>Recent Technical Error Logs</b>\n━━━━━━━━━━━━━━━━━━━━━━━━"]
        for idx, e in enumerate(reversed(errs), 1):
            lines.append(
                f"{idx}. <code>{html.escape(str(e.get('action', '')))}</code> (User: <code>{e.get('user_id')}</code>)\n"
                f"   └ <code>{html.escape(str(e.get('error', ''))[:110])}</code>"
            )
        text = "\n".join(lines)
    kb = InlineKeyboardMarkup(inline_keyboard=[[cbtn("⬅️ Back to Admin Panel", callback_data="adm:panel", color=COLOR_BLUE)]])
    await cb.message.edit_text(text, reply_markup=kb)


@router.callback_query(F.data == "adm:broadcast")
async def cb_adm_broadcast(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.set_state(ShieldStates.waiting_admin_broadcast)
    await cb.answer()
    await cb.message.edit_text(
        "📢 <b>Broadcast Message to All Users</b>\n\nSend the text you want to broadcast to every user of the bot:",
        reply_markup=build_cancel_keyboard("adm:panel"),
    )


@router.message(ShieldStates.waiting_admin_broadcast)
async def msg_adm_broadcast(message: Message, state: FSMContext, bot: Bot) -> None:
    if not is_admin_user(message.from_user.id):
        await state.clear()
        return
    await state.clear()
    wait_m = await message.answer("📢 <b>Sending broadcast...</b>")
    sent, failed = await _run_broadcast(bot, message.text or "")
    cfg = await db.get_bot_config()
    await wait_m.edit_text(
        f"✅ <b>Broadcast Complete!</b>\n• Delivered: <b>{sent}</b>  |  Failed/Blocked: <b>{failed}</b>",
        reply_markup=build_admin_panel_keyboard(cfg),
    )




# ─── 11D. Live White-Label Branding Commands & Interactive Panel ─────────────
async def _save_brand_update(updates: Dict[str, Any]) -> Dict[str, str]:
    brand = set_runtime_brand(updates)
    await db.update_bot_config({"branding": brand})
    return brand


@router.message(Command("branding"))
async def cmd_admin_branding(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        return
    await state.clear()
    brand = get_brand()
    await message.answer(
        render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.message(Command("setbrand"))
async def cmd_admin_setbrand(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    raw = (message.text or "").split(maxsplit=1)
    if len(raw) < 2 or not raw[1].strip():
        await message.answer("Usage: <code>/setbrand My Shield Bot</code>")
        return
    new_name = raw[1].strip()[:48]
    brand = await _save_brand_update({"bot_name": new_name})
    await message.answer(
        f"✅ Bot Brand Name updated to <b>{html.escape(brand['bot_name'])}</b>!",
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.message(Command("setchannel"))
async def cmd_admin_setchannel(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    raw = (message.text or "").split(maxsplit=1)
    if len(raw) < 2:
        await message.answer("Usage: <code>/setchannel @YourChannel</code> or <code>/setchannel off</code>")
        return
    lbl, url = normalize_tg_link(raw[1], "Updates")
    brand = await _save_brand_update({"channel": lbl, "channel_url": url})
    msg = f"✅ Updates Channel set to <b>{html.escape(lbl)}</b> ({html.escape(url)})" if url else "✅ Updates Channel button hidden."
    await message.answer(msg, reply_markup=build_branding_panel_keyboard(brand))


@router.message(Command("setgroup"))
async def cmd_admin_setgroup(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    raw = (message.text or "").split(maxsplit=1)
    if len(raw) < 2:
        await message.answer("Usage: <code>/setgroup @YourGroup</code> or <code>/setgroup off</code>")
        return
    lbl, url = normalize_tg_link(raw[1], "Group")
    brand = await _save_brand_update({"group": lbl, "group_url": url})
    msg = f"✅ Support Group set to <b>{html.escape(lbl)}</b> ({html.escape(url)})" if url else "✅ Support Group button hidden."
    await message.answer(msg, reply_markup=build_branding_panel_keyboard(brand))


@router.message(Command("setsupport"))
async def cmd_admin_setsupport(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    raw = (message.text or "").split(maxsplit=1)
    if len(raw) < 2:
        await message.answer("Usage: <code>/setsupport @YourAdmin</code> or <code>/setsupport off</code>")
        return
    lbl, url = normalize_tg_link(raw[1], "Support")
    brand = await _save_brand_update({"support": lbl, "support_url": url})
    msg = f"✅ Support Contact set to <b>{html.escape(lbl)}</b> ({html.escape(url)})" if url else "✅ Support Contact button hidden."
    await message.answer(msg, reply_markup=build_branding_panel_keyboard(brand))


@router.message(Command("resetbrand"))
async def cmd_admin_resetbrand(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    brand = reset_runtime_brand()
    await db.update_bot_config({"branding": brand})
    await message.answer(
        "♻️ <b>Branding reset to clean defaults!</b>\n\n" + render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.callback_query(F.data == "adm:branding")
async def cb_adm_branding(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.clear()
    await cb.answer()
    brand = get_brand()
    await cb.message.edit_text(
        render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.callback_query(F.data == "adm:brand_name")
async def cb_adm_brand_name(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.set_state(ShieldStates.waiting_brand_name)
    await cb.answer()
    await cb.message.edit_text(
        "✏️ <b>Set Bot Display Name</b>\n\nSend the new brand name you want shown across the bot (e.g. <code>Nova Guard</code>):",
        reply_markup=build_cancel_keyboard("adm:branding"),
    )


@router.message(ShieldStates.waiting_brand_name)
async def msg_adm_brand_name(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        await state.clear()
        return
    await state.clear()
    new_name = (message.text or "").strip()[:48]
    if not new_name:
        await message.answer("❌ Brand name cannot be empty.")
        return
    brand = await _save_brand_update({"bot_name": new_name})
    await message.answer(
        f"✅ <b>Bot Name updated to {html.escape(brand['bot_name'])}!</b>\n\n" + render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.callback_query(F.data == "adm:brand_channel")
async def cb_adm_brand_channel(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.set_state(ShieldStates.waiting_brand_channel)
    await cb.answer()
    await cb.message.edit_text(
        "📢 <b>Set Updates Channel</b>\n\nSend your channel <code>@username</code> or <code>https://t.me/...</code> link (or send <code>off</code> to hide):",
        reply_markup=build_cancel_keyboard("adm:branding"),
    )


@router.message(ShieldStates.waiting_brand_channel)
async def msg_adm_brand_channel(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        await state.clear()
        return
    await state.clear()
    lbl, url = normalize_tg_link(message.text or "", "Updates")
    brand = await _save_brand_update({"channel": lbl, "channel_url": url})
    await message.answer(
        render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.callback_query(F.data == "adm:brand_group")
async def cb_adm_brand_group(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.set_state(ShieldStates.waiting_brand_group)
    await cb.answer()
    await cb.message.edit_text(
        "💬 <b>Set Support Group</b>\n\nSend your group <code>@username</code> or <code>https://t.me/...</code> link (or send <code>off</code> to hide):",
        reply_markup=build_cancel_keyboard("adm:branding"),
    )


@router.message(ShieldStates.waiting_brand_group)
async def msg_adm_brand_group(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        await state.clear()
        return
    await state.clear()
    lbl, url = normalize_tg_link(message.text or "", "Group")
    brand = await _save_brand_update({"group": lbl, "group_url": url})
    await message.answer(
        render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.callback_query(F.data == "adm:brand_support")
async def cb_adm_brand_support(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.set_state(ShieldStates.waiting_brand_support)
    await cb.answer()
    await cb.message.edit_text(
        "👨‍💻 <b>Set Support / Owner Contact</b>\n\nSend your <code>@username</code> or <code>https://t.me/...</code> link (or send <code>off</code> to hide):",
        reply_markup=build_cancel_keyboard("adm:branding"),
    )


@router.message(ShieldStates.waiting_brand_support)
async def msg_adm_brand_support(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        await state.clear()
        return
    await state.clear()
    lbl, url = normalize_tg_link(message.text or "", "Support")
    brand = await _save_brand_update({"support": lbl, "support_url": url})
    await message.answer(
        render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.callback_query(F.data == "adm:brand_clear_links")
async def cb_adm_brand_clear_links(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    brand = await _save_brand_update({
        "channel": "",
        "channel_url": "",
        "group": "",
        "group_url": "",
        "support": "",
        "support_url": "",
    })
    await cb.answer("🗑 All community links hidden!")
    await cb.message.edit_text(
        render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )


@router.callback_query(F.data == "adm:brand_reset")
async def cb_adm_brand_reset(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    brand = reset_runtime_brand()
    await db.update_bot_config({"branding": brand})
    await cb.answer("♻️ Branding reset to defaults!")
    await cb.message.edit_text(
        render_branding_panel_text(brand),
        reply_markup=build_branding_panel_keyboard(brand),
    )




# ─── 11E. Zero-Freeze Periodic Session Health Report (/health & Callbacks) ───
async def _render_health_overview(owner_id: int) -> tuple[str, InlineKeyboardMarkup]:
    settings = await db.get_user_settings(owner_id)
    interval_hrs = int(settings.get("health_report_hours", 12))
    accs = await db.list_accounts(owner_id)
    dead = [a for a in accs if a.get("health_status") == "dead"]
    warn = [a for a in accs if a.get("health_status") == "warning"]
    active = [a for a in accs if a.get("health_status") not in ("dead", "warning")]
    sched_str = f"Every {interval_hrs}h" if interval_hrs > 0 else "OFF (Manual Only)"

    lines = [
        f"🩺 <b>{html.escape(get_brand_name())} — Session Health Monitor</b>",
        "━━━━━━━━━━━━━━━━━━━━━━━━",
        f"🟢 <b>Active:</b> <b>{len(active)}</b>  |  💀 <b>Dead:</b> <b>{len(dead)}</b>  |  ⚠️ <b>Warning:</b> <b>{len(warn)}</b>",
        f"⏱ <b>Auto-Report Schedule:</b> <code>{sched_str}</code>",
        "🛡 <b>Anti-Freeze Protection:</b> <code>Reuses live guard sockets + gentle pacing</code>",
    ]
    if dead:
        lines.append("")
        lines.append("<b>💀 Dead / Logged Out Sessions:</b>")
        for d in dead[:12]:
            flag = d.get("country_flag", "📱")
            phone = html.escape(str(d.get("phone") or d.get("account_id")))
            rsn = html.escape(str(d.get("health_reason") or "Session Logged Out"))
            lines.append(f"• {flag} <code>{phone}</code> — {rsn}")
        if len(dead) > 12:
            lines.append(f"<i>...and {len(dead) - 12} more dead session(s).</i>")
    else:
        lines.append("")
        lines.append("✨ <i>No dead sessions detected right now.</i>")
    return "\n".join(lines), build_health_report_keyboard(len(dead), interval_hrs)


@router.message(Command("health"))
async def cmd_session_health(message: Message, state: FSMContext) -> None:
    await state.clear()
    txt, kb = await _render_health_overview(message.from_user.id)
    await message.answer(txt, reply_markup=kb)


@router.callback_query(F.data == "health:menu")
async def cb_health_menu(cb: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    await cb.answer()
    txt, kb = await _render_health_overview(cb.from_user.id)
    await cb.message.edit_text(txt, reply_markup=kb)


@router.callback_query(F.data == "health:run_now")
async def cb_health_run_now(cb: CallbackQuery) -> None:
    await cb.answer("🩺 Running anti-freeze session health check...")
    await cb.message.edit_text(
        "🩺 <b>Running Anti-Freeze Session Health Check...</b>\n\n"
        "<i>Checking live guard sockets first and pacing any offline sessions gently so accounts stay safe...</i>"
    )
    rep_html, rep_kb = await guard_engine.run_health_report_for_owner(cb.from_user.id, manual=True)
    await cb.message.edit_text(rep_html, reply_markup=rep_kb)


@router.callback_query(F.data.startswith("health:set:"))
async def cb_health_set_interval(cb: CallbackQuery) -> None:
    raw = cb.data.split(":")[-1]
    hrs = int(raw) if raw in ("0", "12", "24") else 12
    await db.update_user_settings(
        cb.from_user.id,
        {"health_report_hours": hrs, "last_health_report_at": int(time.time())},
    )
    label = f"Every {hrs}h" if hrs > 0 else "OFF"
    await cb.answer(f"✅ Auto Health Report set to: {label}")
    txt, kb = await _render_health_overview(cb.from_user.id)
    await cb.message.edit_text(txt, reply_markup=kb)


@router.callback_query(F.data == "health:clean_dead")
async def cb_health_clean_dead(cb: CallbackQuery) -> None:
    owner_id = cb.from_user.id
    accs = await db.list_accounts(owner_id)
    removed = 0
    for acc in accs:
        if acc.get("health_status") == "dead":
            await guard_engine.stop_guard_for_account(str(acc["account_id"]), owner_id=owner_id)
            if await db.delete_account(str(acc["account_id"]), owner_id=owner_id):
                removed += 1
    await cb.answer(f"🗑 Removed {removed} dead session(s)!")
    txt, kb = await _render_health_overview(owner_id)
    await cb.message.edit_text(f"✅ <b>Removed {removed} dead session(s).</b>\n\n" + txt, reply_markup=kb)




# ─── 11F. Force Join Verify Button & Admin Controls (/forcejoin, /setforcejoin) ─
@router.callback_query(F.data == "fsub:verify")
async def cb_fsub_verify(cb: CallbackQuery, bot: Bot) -> None:
    cfg = await db.get_bot_config()
    joined = await _is_user_joined_force_channel(bot, cb.from_user.id, cfg, force_refresh=True)
    if not joined:
        await cb.answer(
            "❌ You haven't joined the channel yet! Please join first and tap Verify again.",
            show_alert=True,
        )
        return
    await cb.answer("✅ Verified! Welcome!")
    try:
        await cb.message.delete()
    except Exception:
        pass
    await show_home_screen(cb.message, cb.from_user.id, edit=False)


@router.message(Command("forcejoin"))
async def cmd_admin_forcejoin(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    arg = parts[1].lower() if len(parts) > 1 else ""
    cfg = await db.get_bot_config()
    if arg not in ("on", "off"):
        await message.answer(
            render_admin_fsub_text(cfg),
            reply_markup=build_admin_fsub_keyboard(cfg),
        )
        return
    enable = arg == "on"
    if enable and not cfg.get("force_join_channel"):
        await message.answer("⚠️ Set a channel first using <code>/setforcejoin @YourChannel</code>.")
        return
    _FSUB_VERIFIED_CACHE.clear()
    cfg = await db.update_bot_config({"force_join_enabled": enable})
    await message.answer(
        f"✅ Force Join turned <b>{'🟢 ON' if enable else '⚪ OFF'}</b>!\n\n" + render_admin_fsub_text(cfg),
        reply_markup=build_admin_fsub_keyboard(cfg),
    )


@router.message(Command("setforcejoin"))
async def cmd_admin_setforcejoin(message: Message) -> None:
    if not is_admin_user(message.from_user.id):
        return
    parts = (message.text or "").split()
    if len(parts) < 2:
        await message.answer(
            "Usage:\n"
            "• Public channel: <code>/setforcejoin @YourChannel</code>\n"
            "• Private channel: <code>/setforcejoin -1001234567890 https://t.me/+InviteLink</code>\n"
            "• Turn off: <code>/forcejoin off</code>"
        )
        return
    raw_ch = parts[1].strip()
    if raw_ch.lower() in ("off", "none", "clear"):
        _FSUB_VERIFIED_CACHE.clear()
        cfg = await db.update_bot_config({"force_join_enabled": False, "force_join_channel": "", "force_join_url": ""})
        await message.answer("✅ Force Join cleared & disabled.", reply_markup=build_admin_fsub_keyboard(cfg))
        return

    raw_url = parts[2].strip() if len(parts) >= 3 else ""
    if raw_ch.lstrip("-").isdigit():
        ch_val = raw_ch
        url_val = raw_url
    else:
        lbl, norm_url = normalize_tg_link(raw_ch, "Channel")
        ch_val = lbl or raw_ch
        url_val = raw_url or norm_url

    _FSUB_VERIFIED_CACHE.clear()
    cfg = await db.update_bot_config({
        "force_join_channel": ch_val,
        "force_join_url": url_val,
        "force_join_enabled": True,
    })
    await message.answer(
        "✅ <b>Force Join Channel Saved &amp; Enabled!</b>\n\n" + render_admin_fsub_text(cfg),
        reply_markup=build_admin_fsub_keyboard(cfg),
    )


@router.callback_query(F.data == "adm:fsub")
async def cb_adm_fsub(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.clear()
    await cb.answer()
    cfg = await db.get_bot_config()
    await cb.message.edit_text(
        render_admin_fsub_text(cfg),
        reply_markup=build_admin_fsub_keyboard(cfg),
    )


@router.callback_query(F.data == "adm:fsub_toggle")
async def cb_adm_fsub_toggle(cb: CallbackQuery) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    cfg = await db.get_bot_config()
    new_val = not bool(cfg.get("force_join_enabled", False))
    if new_val and not cfg.get("force_join_channel"):
        await cb.answer("⚠️ Set a channel first!", show_alert=True)
        return
    _FSUB_VERIFIED_CACHE.clear()
    cfg = await db.update_bot_config({"force_join_enabled": new_val})
    await cb.answer(f"📢 Force Join: {'ON' if new_val else 'OFF'}")
    await cb.message.edit_text(
        render_admin_fsub_text(cfg),
        reply_markup=build_admin_fsub_keyboard(cfg),
    )


@router.callback_query(F.data == "adm:fsub_set_ch")
async def cb_adm_fsub_set_ch(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.set_state(ShieldStates.waiting_fsub_channel)
    await cb.answer()
    await cb.message.edit_text(
        "✏️ <b>Set Force Join Channel</b>\n\n"
        "Send your public channel <code>@username</code> (e.g. <code>@MyUpdates</code>) "
        "or private channel ID (e.g. <code>-1001234567890</code>).\n\n"
        "<i>Make sure this bot is added as an Admin in that channel!</i>",
        reply_markup=build_cancel_keyboard("adm:fsub"),
    )


@router.message(ShieldStates.waiting_fsub_channel)
async def msg_adm_fsub_channel(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        await state.clear()
        return
    await state.clear()
    raw = (message.text or "").strip().split()[0] if (message.text or "").strip() else ""
    if not raw:
        await message.answer("❌ Invalid channel.")
        return
    cfg = await db.get_bot_config()
    if raw.lstrip("-").isdigit():
        ch_val = raw
        url_val = str(cfg.get("force_join_url") or "")
    else:
        lbl, norm_url = normalize_tg_link(raw, "Channel")
        ch_val = lbl or raw
        url_val = norm_url or str(cfg.get("force_join_url") or "")
    _FSUB_VERIFIED_CACHE.clear()
    cfg = await db.update_bot_config({
        "force_join_channel": ch_val,
        "force_join_url": url_val,
        "force_join_enabled": True,
    })
    await message.answer(
        "✅ <b>Force Join Channel Updated &amp; Enabled!</b>\n\n" + render_admin_fsub_text(cfg),
        reply_markup=build_admin_fsub_keyboard(cfg),
    )


@router.callback_query(F.data == "adm:fsub_set_url")
async def cb_adm_fsub_set_url(cb: CallbackQuery, state: FSMContext) -> None:
    if not is_admin_user(cb.from_user.id):
        return
    await state.set_state(ShieldStates.waiting_fsub_url)
    await cb.answer()
    await cb.message.edit_text(
        "🔗 <b>Set Custom Channel Invite Link</b>\n\n"
        "Send the full <code>https://t.me/...</code> join link (especially useful for private channels):",
        reply_markup=build_cancel_keyboard("adm:fsub"),
    )


@router.message(ShieldStates.waiting_fsub_url)
async def msg_adm_fsub_url(message: Message, state: FSMContext) -> None:
    if not is_admin_user(message.from_user.id):
        await state.clear()
        return
    await state.clear()
    _, url_val = normalize_tg_link(message.text or "", "Channel")
    if not url_val:
        await message.answer("❌ Please send a valid <code>https://t.me/...</code> link.")
        return
    cfg = await db.update_bot_config({"force_join_url": url_val})
    await message.answer(
        "✅ <b>Invite Link Saved!</b>\n\n" + render_admin_fsub_text(cfg),
        reply_markup=build_admin_fsub_keyboard(cfg),
    )


# ─── 12. Direct Chat Drop Support (Drop .zip / .session / StringSession Anytime) ─
@router.message(StateFilter(None), F.document)
async def msg_direct_drop_document(message: Message, state: FSMContext, bot: Bot) -> None:
    fname = (message.document.file_name or "").lower()
    if "backup" in fname and fname.endswith(".json"):
        await msg_backup_restore_file(message, state, bot)
        return
    if fname.endswith((".zip", ".session", ".json", ".txt")):
        await _handle_uploaded_session_or_zip(message, state, bot)


@router.message(StateFilter(None), F.text)
async def msg_direct_drop_text(message: Message, state: FSMContext) -> None:
    txt = (message.text or "").strip()
    if not txt or txt.startswith("/"):
        return

    # Quick #HEX_ID or Phone lookup
    if txt.startswith("#") or (txt.startswith("+") and len(txt) <= 16 and txt[1:].isdigit()):
        acc = await db.get_account(txt, owner_id=message.from_user.id)
        if acc:
            await db.update_user_settings(
                message.from_user.id, {"selected_account_id": str(acc["account_id"])}
            )
            await message.answer(
                render_single_account_text(acc),
                reply_markup=build_single_account_keyboard(acc),
            )
            return

    # Direct StringSession / 512-char Hex Key paste in chat
    if len(txt) >= 80:
        sess_str = convert_hex_or_string_to_telethon_session(txt)
        if sess_str:
            await msg_import_string(message, state)


# ─── Lightweight Heroku Health-Check HTTP Server (If $PORT is set) ───────────
async def start_heroku_health_server() -> Optional[web.AppRunner]:
    port_str = os.getenv("PORT", "").strip()
    if not port_str.isdigit():
        return None
    app = web.Application()
    app.router.add_get("/", lambda request: web.Response(text=f"{get_brand_name()} is running 24/7."))
    app.router.add_get("/health", lambda request: web.json_response({"ok": True, "bot": get_brand_name()}))
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", int(port_str))
    await site.start()
    logger.info("Heroku health server listening on port %s", port_str)
    return runner


# ─── Main Entrypoint ─────────────────────────────────────────────────────────
async def main() -> None:
    global DB_MODE_LABEL
    if ENCRYPTION_KEY == DEFAULT_ENCRYPTION_KEY_SENTINEL:
        logger.warning('SECURITY NOTICE: Using default ENCRYPTION_KEY. Set a unique ENCRYPTION_KEY in Config Vars!')
    if not BOT_TOKEN:
        raise RuntimeError("BOT_TOKEN environment variable is required. Set it in .env or Heroku Config Vars.")

    DB_MODE_LABEL = await db.connect()
    _boot_cfg = await db.get_bot_config()
    set_runtime_button_colors(bool(_boot_cfg.get("button_colors_enabled", True)))
    if isinstance(_boot_cfg.get("branding"), dict):
        set_runtime_brand(_boot_cfg["branding"])
    bot = Bot(
        token=BOT_TOKEN,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )
    dp = Dispatcher(storage=MemoryStorage())

    dp.message.middleware(FriendlyErrorBoundaryMiddleware())
    dp.callback_query.middleware(FriendlyErrorBoundaryMiddleware())
    dp.include_router(router)

    @dp.error()
    async def _global_error_handler(event: ErrorEvent) -> None:
        await notify_admin_error(
            bot,
            user_id=0,
            username="system",
            action_label="global_dispatcher",
            exc=event.exception,
        )

    async def _send_guard_alert(
        owner_id: int, html_text: str, reply_markup: Optional[Any] = None
    ) -> None:
        try:
            await bot.send_message(owner_id, html_text, reply_markup=reply_markup)
        except Exception:
            pass

    guard_engine.set_notifier(_send_guard_alert)
    started_guards = await guard_engine.start_all()
    logger.info("%s started! DB=%s | Guarded Accounts=%d", get_brand_name(), DB_MODE_LABEL, started_guards)

    runner = await start_heroku_health_server()
    try:
        await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())
    finally:
        await guard_engine.stop_all()
        if runner:
            await runner.cleanup()
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
