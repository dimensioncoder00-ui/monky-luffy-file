# 🛡 Shield Guard — White-Label Telegram Account Guard & Session Manager Bot

A standalone, 100% white-label Telegram Account Guard & Session Manager Bot built with Python 3.11 (`aiogram` 3.x + `telethon` + `motor`), ready to host on **VPS (Ubuntu/Debian)** or **Heroku**.

All branding (Bot Name, Updates Channel, Support Group, Support Contact) can be changed **live inside Telegram via `/admin` or `/branding`** — no code edits or restarts required.

## ✨ Core Features

- **Zero-Freeze 12h / 24h Session Health Reports (`/health`):** Automatically tracks logged-out, revoked, banned, or duplicated sessions with exact reasons and sends a clean digest every 12h or 24h (configurable per user) with 1-tap dead-session cleanup, anti-freeze backoff, and zero reconnect storms.
- **Real-Time `<0.5s` Account Guard:** Persistent push listener monitors incoming `777000` login notifications, blocks unauthorized logins, kicks unknown devices immediately, sends full device/IP/country alerts with 1-tap Whitelist/Kick buttons, and auto-schedules 24-hour new-session kicks & 2FA lockdown.
- **Universal Session & Archive Import:** Direct-drop `.zip` (Telegram Desktop 64-bit `tdata`, Telethon/Pyrogram `.session` + `.json`, `.txt`), single `.session`, `.txt`, or direct chat paste of `Hex:DC`, `DC:Hex`, 512-char Hex, and Telethon/Pyrogram StringSessions.
- **Active Devices Manager:** Inspect active sessions on any account, kick individual devices, kick all other devices, or whitelist trusted devices per-account or globally.
- **Smart Login Window & Instant OTP:** Fetch OTP on demand or open a `70s / 5m / Custom` Login Window that pauses kicks, forwards incoming OTP + 2FA, and auto-whitelists your new login.
- **Complete 2FA & Email Suite:** 1-Tap Predefined 2FA, Set/Change/Remove/Reset 2FA, plus free Temp-Mail auto-binding and up to 5 Gmail IMAP slots for automatic OTP verification.
- **Optional Sticky Proxy Manager:** Works in Direct Mode out of the box or routes accounts through per-account sticky SOCKS5/HTTP proxies.
- **AES-256 Encrypted Storage:** Supports **MongoDB Atlas** (`MONGO_URI`) for cloud persistence on Heroku/VPS, with automatic **encrypted local JSON vault** fallback on VPS.
- **Live White-Label Admin Panel (`/admin`):** Customize Bot Name, Channel/Group/Support links, Button Colours ON/OFF, Public/Private Vault mode, User Ban/Allow, Broadcasts, Error Logs, and 1-Tap Master Backup.

---

## 🚀 Option 1: VPS Deployment (Ubuntu / Debian)

1. Upload and unzip the repository to your VPS (e.g. `/root/shield-guard-bot`):
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-pip
   cd /root/shield-guard-bot
   cp .env.example .env
   nano .env   # Set BOT_TOKEN, ADMIN_ID, ENCRYPTION_KEY (MONGO_URI is optional on VPS)
   ```
2. Quick test run (auto-creates `.venv` and installs requirements):
   ```bash
   chmod +x start_vps.sh
   ./start_vps.sh
   ```
3. **Run 24/7 with `systemd` (Recommended):**
   ```bash
   # Edit WorkingDirectory / ExecStart in shield_guard.service if you used a different path
   sudo cp shield_guard.service /etc/systemd/system/shield_guard.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now shield_guard
   sudo systemctl status shield_guard
   ```
   View live logs anytime with:
   ```bash
   journalctl -u shield_guard -f
   ```

---

## ☁️ Option 2: Heroku Deployment

1. Push this repository to a private GitHub repo and connect it to a Heroku app (or deploy via Heroku CLI).
2. Set Config Vars in **Settings → Reveal Config Vars**:
   - `BOT_TOKEN` — Token from `@BotFather`
   - `ADMIN_ID` — Your numeric Telegram User ID
   - `MONGO_URI` — Your MongoDB Atlas connection string (`mongodb+srv://...`, whitelist `0.0.0.0/0` in Atlas Network Access)
   - `ENCRYPTION_KEY` — Any strong unique 32+ character secret (do not change after adding accounts)
3. In **Resources**, turn **ON** the `worker` dyno (`worker: python main.py`, 1 dyno only).

---

## 👑 Admin & Live Branding Commands

Open the interactive panel with `/admin` or `/branding`, or use quick commands:

| Command | Action |
|---|---|
| `/admin` | Open full Admin Control Panel |
| `/branding` | Open Live White-Label Branding Panel |
| `/setbrand <Name>` | Change Bot Display Name instantly |
| `/setchannel <@ch\|link\|off>` | Set or hide Updates Channel button |
| `/setgroup <@grp\|link\|off>` | Set or hide Support Group button |
| `/setsupport <@user\|link\|off>` | Set or hide Support Contact button |
| `/resetbrand` | Reset branding back to defaults |
| `/setforcejoin <@ch\|-100id> [link]` | Set & enable Force Join channel gate |
| `/forcejoin on\|off` | Enable or disable Force Join verification |
| `/buttoncolors on\|off` | Toggle native coloured inline buttons |
| `/mode public\|private` | Switch between Public Vault and Private Admin-Only mode |
| `/ban <id>` / `/unban <id>` | Ban or unban a user |
| `/allow <id>` / `/disallow <id>` | Allow or remove a user in Private mode |
| `/broadcast <text>` | Broadcast announcement to all users |
| `/pauseguard <mins>` / `/resumeguard` | Pause or resume all 24/7 guard listeners |
| `/errors` | View recent technical error logs |
