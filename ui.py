"""
Shield Guard — Clean, Customer-Friendly UI & Native Coloured Inline Buttons (`ui.py`)
- Uses Telegram's native coloured inline buttons (`style`: "primary" = Blue,
  "success" = Green, "danger" = Red).
- Dedicated `📱 Active Devices (View / Logout / Whitelist)` button on Home & Account screens.
- Short, simple, customer-friendly labels with zero technical jargon or bloat.
"""
import html
import time
from typing import List, Dict, Any, Optional
from aiogram.types import InlineKeyboardMarkup, InlineKeyboardButton

from config import (
    BUTTON_COLORS_ENABLED,
    get_brand,
    get_brand_name,
)
from device_profiles import WHITELIST_PRESETS

# Native Telegram Bot API 9.4+ Button Background Colours
COLOR_BLUE = "primary"
COLOR_GREEN = "success"
COLOR_RED = "danger"
_RUNTIME_BUTTON_COLORS = BUTTON_COLORS_ENABLED


def set_runtime_button_colors(enabled: bool) -> None:
    global _RUNTIME_BUTTON_COLORS
    _RUNTIME_BUTTON_COLORS = bool(enabled)


def cbtn(
    text: str,
    callback_data: Optional[str] = None,
    url: Optional[str] = None,
    color: str = COLOR_BLUE,
) -> InlineKeyboardButton:
    """
    Creates a native coloured Telegram InlineKeyboardButton (`style`: primary/success/danger).
    """
    kwargs: Dict[str, Any] = {"text": str(text)}
    if callback_data is not None:
        kwargs["callback_data"] = str(callback_data)[:64]
    if url is not None:
        kwargs["url"] = str(url)
    if _RUNTIME_BUTTON_COLORS and color in (COLOR_BLUE, COLOR_GREEN, COLOR_RED):
        try:
            return InlineKeyboardButton(**kwargs, style=color)
        except Exception:
            pass
    return InlineKeyboardButton(**kwargs)


# ─── 1. Home Dashboard (Clean, Simple & Distinct for Shield Guard) ───────────
def render_home_text(
    accounts: List[Dict[str, Any]],
    settings: Dict[str, Any],
    active_guards_count: int,
    db_mode: str,
) -> str:
    total = len(accounts)
    with_2fa = sum(1 for a in accounts if a.get("two_fa_password"))
    dead_cnt = sum(1 for a in accounts if a.get("health_status") == "dead")
    dead_line = f"  |  💀 <b>Dead:</b> <b>{dead_cnt}</b>" if dead_cnt > 0 else ""
    selected_id = settings.get("selected_account_id", "ALL")

    if selected_id == "ALL" or total == 0:
        scope_text = f"All Accounts ({total})"
    else:
        matched = next(
            (a for a in accounts if str(a["account_id"]) == str(selected_id) or str(a.get("hex_id")) == str(selected_id)),
            None,
        )
        if matched:
            scope_text = f"Single Account ({matched.get('country_flag', '📱')} {matched.get('phone')})"
        else:
            scope_text = f"All Accounts ({total})"

    gmails_count = len(settings.get("gmail_slots", []))
    wl_count = len(settings.get("global_whitelist", []))
    pre_2fa = settings.get("predefined_2fa") or "Not Set"
    proxies_cnt = len(settings.get("proxies", []))
    proxy_mode_str = f"🟢 Sticky Proxy ({proxies_cnt})" if (settings.get("proxy_enabled") and proxies_cnt > 0) else "⚡ Direct Mode (₹0)"

    return (
        f"🛡 <b>{html.escape(get_brand_name())} — Account Guard &amp; Session Manager</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"🎯 <b>Control Mode:</b> <code>{html.escape(scope_text)}</code>\n"
        f"📱 <b>Total Accounts:</b> <b>{total}</b>  |  🟢 <b>Guard On:</b> <b>{active_guards_count}</b>{dead_line}\n"
        f"🔑 <b>2FA Protected:</b> <b>{with_2fa}/{total}</b>  |  🔒 <b>Default 2FA:</b> <code>{html.escape(pre_2fa)}</code>\n"
        f"✅ <b>Safe Whitelist:</b> <b>{wl_count} device(s)</b>  |  📧 <b>Gmails:</b> <b>{gmails_count}/5</b>\n"
        f"🌐 <b>Network:</b> <code>{proxy_mode_str}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"💡 <i>Drop any <code>.zip</code> (<code>tdata</code>/<code>.session</code>), <code>.txt</code>, or paste <code>Hex:DC</code> / <code>String</code> right here anytime!</i>"
    )


def build_home_keyboard(
    accounts: List[Dict[str, Any]], settings: Dict[str, Any]
) -> InlineKeyboardMarkup:
    selected_id = settings.get("selected_account_id", "ALL")
    if selected_id == "ALL" or not accounts:
        mode_btn = cbtn(
            f"🌐 Mode: All Accounts ({len(accounts)}) — Tap to Pick 1",
            callback_data="menu:accounts",
            color=COLOR_GREEN,
        )
    else:
        matched = next(
            (a for a in accounts if str(a["account_id"]) == str(selected_id) or str(a.get("hex_id")) == str(selected_id)),
            None,
        )
        phone_label = matched.get("phone") if matched else selected_id
        mode_btn = cbtn(
            f"🎯 Mode: {phone_label} Only (Tap for All)",
            callback_data="scope:set_all",
            color=COLOR_GREEN,
        )

    rows = [
        [mode_btn],
        [
            cbtn("📱 Phone Login", callback_data="login:phone", color=COLOR_GREEN),
            cbtn("📥 Add Session / ZIP", callback_data="login:import", color=COLOR_BLUE),
        ],
        [
            cbtn(f"📂 My Accounts ({len(accounts)})", callback_data="menu:accounts", color=COLOR_GREEN),
            cbtn("⚡ Fetch OTP", callback_data="action:fetch_otp", color=COLOR_BLUE),
        ],
        [
            cbtn("📱 Active Devices (View / Logout / Whitelist)", callback_data="dev:hub", color=COLOR_GREEN),
        ],
        [
            cbtn("⏱ Login Window (70s / 5m)", callback_data="menu:login_window", color=COLOR_BLUE),
            cbtn("🛡 Safe Devices Whitelist", callback_data="menu:devices", color=COLOR_BLUE),
        ],
        [
            cbtn("🔑 2FA Password", callback_data="menu:2fa", color=COLOR_BLUE),
            cbtn("📧 Temp-Mail & Gmail", callback_data="menu:email", color=COLOR_BLUE),
        ],
        [
            cbtn("🌐 Proxy Manager", callback_data="menu:proxy", color=COLOR_BLUE),
            cbtn("📦 Export (.zip / String)", callback_data="menu:export", color=COLOR_GREEN),
        ],
        [
            cbtn("🩺 Session Health (12h/24h)", callback_data="health:menu", color=COLOR_BLUE),
            cbtn("☁️ Backup & Restore", callback_data="menu:backup", color=COLOR_GREEN),
        ],
    ]
    brand = get_brand()
    link_row = []
    if brand.get("channel_url"):
        link_row.append(cbtn(f"📢 {brand.get('channel') or 'Updates'}", url=brand["channel_url"], color=COLOR_RED))
    if brand.get("group_url"):
        link_row.append(cbtn(f"💬 {brand.get('group') or 'Group'}", url=brand["group_url"], color=COLOR_BLUE))
    if brand.get("support_url"):
        link_row.append(cbtn(f"👨‍💻 {brand.get('support') or 'Support'}", url=brand["support_url"], color=COLOR_GREEN))
    if link_row:
        rows.append(link_row)
    return InlineKeyboardMarkup(inline_keyboard=rows)


# ─── 2. Phone Login & Import Keyboards ───────────────────────────────────────
def build_cancel_keyboard(back_cb: str = "menu:home") -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [cbtn("✖️ Cancel & Back", callback_data=back_cb, color=COLOR_RED)]
        ]
    )


def build_otp_entry_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [cbtn("🔄 Resend OTP (SMS / Call)", callback_data="login:resend_otp", color=COLOR_GREEN)],
            [cbtn("✖️ Cancel Login", callback_data="login:cancel", color=COLOR_RED)],
        ]
    )


def build_import_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [cbtn("📱 Switch to Phone + OTP Login", callback_data="login:phone", color=COLOR_GREEN)],
            [cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)],
        ]
    )


# ─── 3. My Accounts & Single-Account vs All-Accounts Selector ────────────────
def render_accounts_list_text(
    accounts: List[Dict[str, Any]], settings: Dict[str, Any]
) -> str:
    if not accounts:
        return (
            "📂 <b>My Protected Accounts</b>\n\n"
            "You haven't added any Telegram accounts yet.\n"
            "Tap <b>📱 Phone Login</b> or <b>📥 Add Session / ZIP</b> below to get started!"
        )

    selected_id = settings.get("selected_account_id", "ALL")
    mode_str = "🌐 Managing ALL Accounts Together" if selected_id == "ALL" else f"🎯 Managing Single Account ({selected_id})"

    lines = [
        f"📂 <b>My Protected Accounts ({len(accounts)})</b>",
        f"🎯 <b>Current Control Mode:</b> <code>{html.escape(mode_str)}</code>\n",
        "<i>Tap any account below to open its Control Panel &amp; manage ONLY that single account:</i>\n",
    ]
    for idx, acc in enumerate(accounts[:15], 1):
        guard_icon = "🟢" if acc.get("guard_enabled", True) else "⏸"
        twofa_icon = "🔑" if acc.get("two_fa_password") else "🔓"
        yr = acc.get("creation_year", "Unknown")
        sel_mark = "🎯 " if str(acc["account_id"]) == str(selected_id) else ""
        lines.append(
            f"{idx}. {sel_mark}{acc.get('country_flag', '🌍')} <code>{acc.get('phone')}</code> "
            f"(<code>#{acc.get('hex_id', '')}</code>) • {guard_icon} {twofa_icon} • 📅 {yr}"
        )
    if len(accounts) > 15:
        lines.append(f"<i>...and {len(accounts) - 15} more accounts</i>")
    return "\n".join(lines)


def build_accounts_list_keyboard(
    accounts: List[Dict[str, Any]], settings: Dict[str, Any], page: int = 0
) -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = []
    if not accounts:
        rows.append([
            cbtn("📱 Phone Login", callback_data="login:phone", color=COLOR_GREEN),
            cbtn("📥 Add Session / ZIP", callback_data="login:import", color=COLOR_BLUE),
        ])
        rows.append([cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)])
        return InlineKeyboardMarkup(inline_keyboard=rows)

    selected_id = settings.get("selected_account_id", "ALL")
    rows.append([
        cbtn(
            "✅ Mode: All Accounts Together" if selected_id == "ALL" else "🌐 Switch to All Accounts Mode",
            callback_data="scope:set_all",
            color=COLOR_GREEN if selected_id == "ALL" else COLOR_BLUE,
        )
    ])

    per_page = 8
    start = page * per_page
    subset = accounts[start : start + per_page]
    for acc in subset:
        acc_id = str(acc["account_id"])
        is_sel = acc_id == str(selected_id)
        guard_badge = "🟢" if acc.get("guard_enabled", True) else "⏸"
        label = f"{'🎯 ' if is_sel else ''}{acc.get('country_flag', '📱')} {acc.get('phone')} (📅 {acc.get('creation_year', '2025')}) {guard_badge}"
        rows.append([
            cbtn(label, callback_data=f"acc:view:{acc_id}", color=COLOR_GREEN if is_sel else COLOR_BLUE)
        ])

    nav_row: List[InlineKeyboardButton] = []
    if page > 0:
        nav_row.append(cbtn("⬅️ Prev", callback_data=f"menu:accounts:{page - 1}", color=COLOR_BLUE))
    if start + per_page < len(accounts):
        nav_row.append(cbtn("Next ➡️", callback_data=f"menu:accounts:{page + 1}", color=COLOR_BLUE))
    if nav_row:
        rows.append(nav_row)

    rows.append([cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


# ─── 4. Single Account Control Panel ─────────────────────────────────────────
def render_single_account_text(acc: Dict[str, Any]) -> str:
    fp = acc.get("fingerprint") or {}
    guard_on = acc.get("guard_enabled", True)
    now = int(time.time())
    lw_until = int(acc.get("login_window_until") or 0)
    lw_status = f"🟢 Open ({lw_until - now}s left)" if lw_until > now else "🔒 Closed (Guard Active)"
    sched_at = int(acc.get("scheduled_24h_at") or 0)
    sched_str = (
        f"⏳ Auto-Kick/2FA Queued ({max(1, (sched_at - now) // 60)}m left)"
        if sched_at > now
        else "✅ Ready (No 24h Restriction)"
    )

    return (
        f"🎯 <b>Single Account Control Panel</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"📱 <b>Phone:</b> {acc.get('country_flag', '🌍')} <code>{acc.get('phone')}</code> (<code>#{acc.get('hex_id', '')}</code>)\n"
        f"👤 <b>Name:</b> {html.escape(acc.get('first_name', ''))} {html.escape(acc.get('last_name', ''))} "
        f"{'(@' + html.escape(acc['username']) + ')' if acc.get('username') else ''}\n"
        f"🆔 <b>User ID:</b> <code>{acc.get('user_id')}</code>  |  📅 <b>Created:</b> <b>{acc.get('creation_year', 'Unknown')}</b>\n"
        f"📲 <b>Preserved Device:</b> <code>{html.escape(str(fp.get('device_model', 'Official Client')))} ({html.escape(str(fp.get('system_version', '')))})</code>\n"
        f"🛡 <b>Real-Time Guard:</b> <b>{'🟢 ACTIVE (&lt;0.5s)' if guard_on else '🔴 PAUSED'}</b>\n"
        f"⏱ <b>Login Window:</b> {lw_status}\n"
        f"🔑 <b>2FA Password:</b> <code>{html.escape(acc.get('two_fa_password') or 'Not Set')}</code>\n"
        f"📧 <b>Linked Email:</b> <code>{html.escape(acc.get('linked_email') or 'Not Linked')}</code>\n"
        f"🕒 <b>24h Lockdown:</b> {sched_str}\n"
        f"📊 <b>Blocked OTPs:</b> <code>{acc.get('stats_blocked_otps', 0)}</code>  |  🥾 <b>Logged Out Intruders:</b> <code>{acc.get('stats_kicked_devices', 0)}</code>"
    )


def build_single_account_keyboard(acc: Dict[str, Any]) -> InlineKeyboardMarkup:
    acc_id = str(acc["account_id"])
    guard_on = acc.get("guard_enabled", True)
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn(
                    "🟢 24/7 Guard: ON (Tap to Pause)" if guard_on else "🔴 24/7 Guard: PAUSED (Tap to Turn ON)",
                    callback_data=f"acc:toggle_guard:{acc_id}",
                    color=COLOR_GREEN if guard_on else COLOR_RED,
                ),
            ],
            [
                cbtn("📱 Active Devices (View / Logout / Whitelist)", callback_data=f"dev:acc_active:{acc_id}", color=COLOR_GREEN),
            ],
            [
                cbtn("⚡ Fetch OTP", callback_data="action:fetch_otp", color=COLOR_BLUE),
                cbtn("⏱ 70s Login Window", callback_data=f"lw:acc_open:{acc_id}:70", color=COLOR_GREEN),
            ],
            [
                cbtn("🔑 2FA Password", callback_data="menu:2fa", color=COLOR_BLUE),
                cbtn("📧 Temp-Mail & Gmail", callback_data="menu:email", color=COLOR_BLUE),
            ],
            [
                cbtn("📦 Export .zip & String", callback_data="menu:export", color=COLOR_GREEN),
                cbtn("🗑 Remove Account", callback_data=f"acc:delete:{acc_id}", color=COLOR_RED),
            ],
            [
                cbtn("📂 Back to My Accounts", callback_data="menu:accounts", color=COLOR_BLUE),
                cbtn("🏠 Home", callback_data="menu:home", color=COLOR_BLUE),
            ],
        ]
    )


# ─── 5. Dedicated Active Devices Manager (View / Logout / Whitelist) ─────────
def build_active_devices_account_picker_keyboard(
    accounts: List[Dict[str, Any]]
) -> InlineKeyboardMarkup:
    """
    Shown when the user taps `📱 Active Devices` while in All-Accounts mode with 2+ accounts:
    lets them either kick all other devices across all accounts in 1 tap, or pick any account
    to inspect its active devices, logout individual sessions, or whitelist them.
    """
    rows: List[List[InlineKeyboardButton]] = [
        [
            cbtn("🥾 Logout All Other Devices (All Accounts)", callback_data="dev:kick_all", color=COLOR_RED),
        ]
    ]
    for acc in accounts[:15]:
        acc_id = str(acc["account_id"])
        rows.append([
            cbtn(
                f"📱 {acc.get('country_flag', '🌍')} {acc.get('phone')} (📅 {acc.get('creation_year', '2025')}) — View Devices",
                callback_data=f"dev:acc_active:{acc_id}",
                color=COLOR_BLUE,
            )
        ])
    rows.append([
        cbtn("🛡 Safe Devices Whitelist", callback_data="menu:devices", color=COLOR_GREEN),
        cbtn("🏠 Home", callback_data="menu:home", color=COLOR_BLUE),
    ])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def build_active_sessions_keyboard(
    acc_id: str, devices: List[Dict[str, Any]]
) -> InlineKeyboardMarkup:
    """
    Interactive per-device buttons for an account's Active Devices screen:
    - `🚪 Logout <Device>` (Red)
    - `✅ Whitelist <Device>` (Green — per-account)
    - `🌟 Global Safe` (Blue — across all accounts)
    - `🥾 Logout All Other Devices (Keep Only Bot)` (Red)
    """
    rows: List[List[InlineKeyboardButton]] = []
    for d in devices[:10]:
        if d.get("current"):
            continue
        h = d["hash"]
        name = (d.get("device_model") or "Device")[:16]
        wl = d.get("whitelisted", False)
        rows.append([
            cbtn(f"🚪 Logout {name}", callback_data=f"dev:kick1:{acc_id}:{h}", color=COLOR_RED),
            cbtn(
                f"✅ Safe ({name})" if wl else f"🛡 Whitelist {name}",
                callback_data=f"dev:wl1:{acc_id}:{h}",
                color=COLOR_GREEN if wl else COLOR_BLUE,
            ),
        ])
        if not wl:
            rows.append([
                cbtn(f"🌟 Always Whitelist {name} (All Accounts)", callback_data=f"dev:wl_global:{acc_id}:{h}", color=COLOR_GREEN),
            ])

    rows.append([
        cbtn("🥾 Logout All Other Devices (1-Tap)", callback_data=f"dev:acc_kick_all:{acc_id}", color=COLOR_RED),
    ])
    rows.append([
        cbtn("🔄 Refresh Devices", callback_data=f"dev:acc_active:{acc_id}", color=COLOR_GREEN),
        cbtn("🛡 Global Whitelist", callback_data="menu:devices", color=COLOR_BLUE),
    ])
    rows.append([
        cbtn("📂 Switch Account", callback_data="dev:pick_account", color=COLOR_BLUE),
        cbtn("🏠 Home", callback_data="menu:home", color=COLOR_BLUE),
    ])
    return InlineKeyboardMarkup(inline_keyboard=rows)


# ─── 6. Smart Login Window Menu ──────────────────────────────────────────────
def build_login_window_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn("🟢 Open 70s Login Window", callback_data="lw:open:70", color=COLOR_GREEN),
                cbtn("🕒 Open 5m Login Window", callback_data="lw:open:300", color=COLOR_BLUE),
            ],
            [
                cbtn("⚙️ Custom Time Window", callback_data="lw:custom", color=COLOR_BLUE),
                cbtn("🔒 Close Window Now", callback_data="lw:close", color=COLOR_RED),
            ],
            [
                cbtn("⚡ Fetch Latest OTP Now", callback_data="action:fetch_otp", color=COLOR_GREEN),
            ],
            [cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)],
        ]
    )


# ─── 7. Complete 2FA Password Control Menu ───────────────────────────────────
def build_2fa_menu_keyboard(auto_2fa_enabled: bool = False) -> InlineKeyboardMarkup:
    auto_btn = cbtn(
        "🟢 Auto-2FA After 24h: ON (Tap to Turn OFF)" if auto_2fa_enabled else "⚪ Auto-2FA After 24h: OFF (Tap to Turn ON)",
        callback_data="2fa:toggle_auto",
        color=COLOR_GREEN if auto_2fa_enabled else COLOR_BLUE,
    )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [auto_btn],
            [
                cbtn("⚡ 1-Tap Apply Predefined 2FA", callback_data="2fa:apply_predefined", color=COLOR_GREEN),
            ],
            [
                cbtn("✏️ Edit Predefined 2FA", callback_data="2fa:edit_predefined", color=COLOR_BLUE),
                cbtn("➕ Set New 2FA", callback_data="2fa:set_new", color=COLOR_BLUE),
            ],
            [
                cbtn("🔄 Change Existing 2FA", callback_data="2fa:change", color=COLOR_BLUE),
                cbtn("🔓 Remove (Turn Off) 2FA", callback_data="2fa:remove", color=COLOR_RED),
            ],
            [
                cbtn("♻️ Reset Forgotten 2FA (Auto Email)", callback_data="2fa:reset_forgotten", color=COLOR_RED),
            ],
            [cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)],
        ]
    )


# ─── 8. 1-Tap Temp-Mail & Gmail Auto-OTP Menu ────────────────────────────────
def build_email_menu_keyboard(gmail_slots: List[Dict[str, Any]]) -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = [
        [
            cbtn("⚡ 1-Tap Bind Free Temp-Mail", callback_data="email:bind_tempmail", color=COLOR_GREEN),
        ],
        [
            cbtn("📨 1-Tap Bind Gmail Alias", callback_data="email:bind_gmail", color=COLOR_GREEN),
            cbtn("🔍 Check Email OTP", callback_data="action:fetch_otp", color=COLOR_BLUE),
        ],
        [
            cbtn(f"➕ Connect Gmail ({len(gmail_slots)}/5 Connected)", callback_data="email:add_gmail", color=COLOR_BLUE),
        ],
    ]
    if gmail_slots:
        rows.append([
            cbtn("🗑 Remove a Connected Gmail", callback_data="email:clear_gmail", color=COLOR_RED),
        ])
    rows.append([cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


# ─── 9. Safe Devices (Global & Per-Account Whitelist) Menu ───────────────────
def build_devices_menu_keyboard(global_whitelist: List[str]) -> InlineKeyboardMarkup:
    rows: List[List[InlineKeyboardButton]] = [
        [
            cbtn("📱 View Active Devices & Logout / Whitelist", callback_data="dev:hub", color=COLOR_GREEN),
        ],
        [
            cbtn("🥾 Logout All Other Devices (1-Tap)", callback_data="dev:kick_all", color=COLOR_RED),
        ],
    ]
    preset_row_1: List[InlineKeyboardButton] = []
    preset_row_2: List[InlineKeyboardButton] = []
    for idx, (pkey, pinfo) in enumerate(WHITELIST_PRESETS.items()):
        tag = f"preset:{pkey}"
        enabled = tag in (global_whitelist or [])
        btn = cbtn(
            f"{'✅' if enabled else '➕'} {pinfo['label']}",
            callback_data=f"dev:toggle_preset:{pkey}",
            color=COLOR_GREEN if enabled else COLOR_BLUE,
        )
        if idx < 2:
            preset_row_1.append(btn)
        else:
            preset_row_2.append(btn)

    rows.append(preset_row_1)
    rows.append(preset_row_2)
    rows.append([
        cbtn("✍️ Add Custom Device Name", callback_data="dev:add_custom", color=COLOR_BLUE),
        cbtn("🧹 Clear Device Whitelist", callback_data="dev:clear_wl", color=COLOR_RED),
    ])
    rows.append([cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


# ─── 10. Export & Backup Keyboards ───────────────────────────────────────────
def build_export_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn("📦 Download .zip (.session + .json)", callback_data="export:zip", color=COLOR_GREEN),
            ],
            [
                cbtn("🔑 Get Session String & Hex Key", callback_data="export:string", color=COLOR_BLUE),
            ],
            [
                cbtn("✂️ 1-Device Clean Splitter (.zip)", callback_data="export:splitter", color=COLOR_GREEN),
            ],
            [cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)],
        ]
    )


def build_backup_menu_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn("📥 1-Tap Download Full Backup", callback_data="backup:download", color=COLOR_GREEN),
            ],
            [
                cbtn("📤 Restore from Backup File", callback_data="backup:restore_prompt", color=COLOR_BLUE),
            ],
            [cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)],
        ]
    )
# ─── 11. Optional Sticky Proxy Manager Keyboard ─────────────────────────────
def build_proxy_menu_keyboard(proxy_enabled: bool, proxies_count: int) -> InlineKeyboardMarkup:
    toggle_label = (
        "🟢 Sticky Proxy Mode: ON (Tap to Disable)"
        if proxy_enabled
        else "⚪ Sticky Proxy Mode: OFF — Direct ₹0 (Tap to Enable)"
    )
    rows = [
        [
            cbtn(toggle_label, callback_data="proxy:toggle", color=COLOR_GREEN if proxy_enabled else COLOR_BLUE),
        ],
        [
            cbtn(f"➕ Add Proxy ({proxies_count} Saved)", callback_data="proxy:add", color=COLOR_GREEN),
            cbtn("⚡ Test All Proxies", callback_data="proxy:test", color=COLOR_BLUE),
        ],
    ]
    if proxies_count > 0:
        rows.append([
            cbtn("🗑 Clear All Proxies (Use Direct ₹0)", callback_data="proxy:clear", color=COLOR_RED),
        ])
    rows.append([cbtn("⬅️ Back to Home", callback_data="menu:home", color=COLOR_BLUE)])
    return InlineKeyboardMarkup(inline_keyboard=rows)
# ─── 12. Admin Control Panel Keyboard ────────────────────────────────────────
def build_admin_panel_keyboard(cfg: Dict[str, Any]) -> InlineKeyboardMarkup:
    pub_on = bool(cfg.get("public_vault_mode", True))
    col_on = bool(cfg.get("button_colors_enabled", True))
    paused = int(cfg.get("global_guard_paused_until", 0)) > int(time.time())

    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn(
                    "🌐 Mode: PUBLIC Vault (Tap for Private)" if pub_on else "🔒 Mode: PRIVATE Admin-Only (Tap for Public)",
                    callback_data="adm:toggle_public",
                    color=COLOR_GREEN if pub_on else COLOR_RED,
                ),
            ],
            [
                cbtn(
                    "🎨 Button Colours: ON" if col_on else "🎨 Button Colours: OFF",
                    callback_data="adm:toggle_colors",
                    color=COLOR_GREEN if col_on else COLOR_BLUE,
                ),
                cbtn(
                    "▶️ Resume All Guards" if paused else "⏸ Pause All Guards (30m)",
                    callback_data="adm:resume_guard" if paused else "adm:pause_guard",
                    color=COLOR_GREEN if paused else COLOR_RED,
                ),
            ],
            [
                cbtn("📢 Broadcast to All Users", callback_data="adm:broadcast", color=COLOR_BLUE),
                cbtn("👥 Users & Stats", callback_data="adm:users", color=COLOR_BLUE),
            ],
            [
                cbtn("📋 Recent Error Logs", callback_data="adm:errors", color=COLOR_RED),
                cbtn("☁️ Master DB Backup", callback_data="backup:download", color=COLOR_GREEN),
            ],
            [
                cbtn("🏷 Branding Settings", callback_data="adm:branding", color=COLOR_BLUE),
                cbtn(
                    "📢 Force Join: ON" if cfg.get("force_join_enabled") else "📢 Force Join: OFF",
                    callback_data="adm:fsub",
                    color=COLOR_GREEN if cfg.get("force_join_enabled") else COLOR_BLUE,
                ),
            ],
            [
                cbtn("🔄 Restart All 24/7 Guards", callback_data="adm:restart_guards", color=COLOR_GREEN),
            ],
            [cbtn("🏠 Back to Home", callback_data="menu:home", color=COLOR_BLUE)],
        ]
    )


# ─── 13. White-Label Branding Control Panel ──────────────────────────────────
def render_branding_panel_text(brand: Dict[str, str]) -> str:
    b_name = html.escape(brand.get("bot_name") or "Shield Guard")
    ch = html.escape(brand.get("channel") or "Hidden")
    ch_url = html.escape(brand.get("channel_url") or "—")
    grp = html.escape(brand.get("group") or "Hidden")
    grp_url = html.escape(brand.get("group_url") or "—")
    sup = html.escape(brand.get("support") or "Hidden")
    sup_url = html.escape(brand.get("support_url") or "—")
    return (
        f"🏷 <b>White-Label Branding Settings</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"🤖 <b>Bot Name:</b> <code>{b_name}</code>\n"
        f"📢 <b>Updates Channel:</b> <code>{ch}</code> ({ch_url})\n"
        f"💬 <b>Support Group:</b> <code>{grp}</code> ({grp_url})\n"
        f"👨‍💻 <b>Support Contact:</b> <code>{sup}</code> ({sup_url})\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"<i>Changes apply instantly across Home, Alerts, Exports &amp; Broadcasts — no restart needed.</i>\n"
        f"<i>Send <code>off</code> for any link to hide that button.</i>"
    )


def build_branding_panel_keyboard(brand: Dict[str, str]) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn("✏️ Set Bot Name", callback_data="adm:brand_name", color=COLOR_GREEN),
                cbtn("📢 Set Channel", callback_data="adm:brand_channel", color=COLOR_BLUE),
            ],
            [
                cbtn("💬 Set Group", callback_data="adm:brand_group", color=COLOR_BLUE),
                cbtn("👨‍💻 Set Support", callback_data="adm:brand_support", color=COLOR_GREEN),
            ],
            [
                cbtn("🗑 Hide All Links", callback_data="adm:brand_clear_links", color=COLOR_RED),
                cbtn("♻️ Reset Defaults", callback_data="adm:brand_reset", color=COLOR_RED),
            ],
            [cbtn("⬅️ Back to Admin Panel", callback_data="adm:panel", color=COLOR_BLUE)],
        ]
    )


# ─── 14. Zero-Freeze Session Health Report Keyboard ──────────────────────────
def build_health_report_keyboard(dead_count: int, interval_hours: int) -> InlineKeyboardMarkup:
    rows = [
        [cbtn("🩺 Run Health Check Now", callback_data="health:run_now", color=COLOR_GREEN)],
        [
            cbtn(
                f"{'✅ ' if interval_hours == 12 else ''}⏱ Every 12h",
                callback_data="health:set:12",
                color=COLOR_GREEN if interval_hours == 12 else COLOR_BLUE,
            ),
            cbtn(
                f"{'✅ ' if interval_hours == 24 else ''}⏱ Every 24h",
                callback_data="health:set:24",
                color=COLOR_GREEN if interval_hours == 24 else COLOR_BLUE,
            ),
            cbtn(
                f"{'✅ ' if interval_hours == 0 else ''}🔕 OFF",
                callback_data="health:set:0",
                color=COLOR_RED if interval_hours == 0 else COLOR_BLUE,
            ),
        ],
    ]
    if dead_count > 0:
        rows.append([
            cbtn(f"🗑 Remove All Dead Sessions ({dead_count})", callback_data="health:clean_dead", color=COLOR_RED)
        ])
    rows.append([cbtn("🏠 Back to Home", callback_data="menu:home", color=COLOR_BLUE)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


# ─── 15. Force Join Gate & Admin Control UI ──────────────────────────────────
def render_force_join_gate_text(channel_label: str) -> str:
    b_name = html.escape(get_brand_name())
    ch = html.escape(channel_label or "our official channel")
    return (
        f"🔒 <b>Join Required — {b_name}</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"To use this bot, please join <b>{ch}</b> first and tap <b>✅ Joined — Verify</b> below."
    )


def build_force_join_gate_keyboard(join_url: str) -> InlineKeyboardMarkup:
    rows = []
    if join_url:
        rows.append([cbtn("📢 Join Channel", url=join_url, color=COLOR_BLUE)])
    rows.append([cbtn("✅ Joined — Verify", callback_data="fsub:verify", color=COLOR_GREEN)])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def render_admin_fsub_text(cfg: Dict[str, Any]) -> str:
    en = bool(cfg.get("force_join_enabled", False))
    ch = html.escape(str(cfg.get("force_join_channel") or "Not Set"))
    url = html.escape(str(cfg.get("force_join_url") or "Not Set"))
    status = "🟢 ENABLED" if en else "⚪ DISABLED"
    return (
        f"📢 <b>Force Join Settings</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"⚡ <b>Status:</b> <code>{status}</code>\n"
        f"📣 <b>Channel:</b> <code>{ch}</code>\n"
        f"🔗 <b>Join Link:</b> <code>{url}</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━\n"
        f"💡 <i>Add this bot as an <b>Admin</b> in your channel so it can verify members.</i>\n"
        f"<i>Quick commands: <code>/setforcejoin @YourChannel</code> | <code>/forcejoin on|off</code></i>"
    )


def build_admin_fsub_keyboard(cfg: Dict[str, Any]) -> InlineKeyboardMarkup:
    en = bool(cfg.get("force_join_enabled", False))
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                cbtn(
                    "🔴 Disable Force Join" if en else "🟢 Enable Force Join",
                    callback_data="adm:fsub_toggle",
                    color=COLOR_RED if en else COLOR_GREEN,
                ),
            ],
            [
                cbtn("✏️ Set Channel (@user / -100id)", callback_data="adm:fsub_set_ch", color=COLOR_BLUE),
            ],
            [
                cbtn("🔗 Set Custom Invite Link", callback_data="adm:fsub_set_url", color=COLOR_BLUE),
            ],
            [cbtn("⬅️ Back to Admin Panel", callback_data="adm:panel", color=COLOR_BLUE)],
        ]
    )
