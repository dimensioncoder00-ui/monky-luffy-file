"""
Shield Guard — 1-Tap Disposable Temp-Mail Engine (GrabMail.io + 7-Domain 1secmail + mail.tm)
& Multi-Gmail (1–5 Slots) SSL IMAP Auto-OTP Reader with Unique Casing/Dot/+Alias Variations.
"""
import asyncio
import email
import imaplib
import random
import re
import string
import time
from email.header import decode_header
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import quote
import aiohttp

BACKUP_DOMAINS_1SEC = [
    "1secmail.com",
    "1secmail.org",
    "1secmail.net",
    "wwjmp.com",
    "esiix.com",
    "xojxe.com",
    "yoggm.com",
]


def extract_telegram_code_from_text(subject: str, body: str) -> Optional[str]:
    """Extracts a 5 or 6 digit Telegram verification / recovery code from email subject or body."""
    combined = f"{subject or ''}\n{body or ''}"
    matches_6 = re.findall(r"\b(\d{6})\b", combined)
    for m in matches_6:
        return m
    matches_5 = re.findall(r"\b(\d{5})\b", combined)
    if matches_5:
        return matches_5[0]
    return None


# ─── 1. Free Disposable Temp-Mail Engine (GrabMail + mail.tm + 7-Domain 1secmail) ──
class TempMailEngine:
    """
    Generates free disposable emails prioritizing GrabMail (`grabmail.io` — high Telegram
    acceptance), `mail.tm`, and 7 `1secmail` domains, and polls for Telegram's 6-digit
    verification or recovery code automatically.
    """

    GRABMAIL_BASE = "https://grabmail.io/api/v1"
    MAIL_TM_BASE = "https://api.mail.tm"
    ONESEC_BASE = "https://www.1secmail.com/api/v1/"

    @classmethod
    async def create_temp_mailbox(cls, prefer_provider: str = "grabmail") -> Dict[str, Any]:
        rand_user = "sg" + "".join(random.choices(string.ascii_lowercase + string.digits, k=9))
        rand_pass = "Sg!" + "".join(random.choices(string.ascii_letters + string.digits, k=10))

        timeout = aiohttp.ClientTimeout(total=12)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            # 1. Try GrabMail.io first (Telegram accepts GrabMail domains reliably)
            if prefer_provider == "grabmail":
                try:
                    async with session.get(
                        f"{cls.GRABMAIL_BASE}/domains",
                        headers={"Accept": "application/json", "User-Agent": "ShieldGuard-TempMail/2.0"},
                    ) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            domains = [
                                str(d).strip().lower()
                                for d in (data.get("public") or data.get("domains") or [])
                                if isinstance(d, str) and d.strip()
                            ]
                            if domains:
                                domain = random.choice(domains)
                                return {
                                    "provider": "grabmail",
                                    "address": f"{rand_user}@{domain}",
                                    "domain": domain,
                                    "created_at": int(time.time()),
                                }
                except Exception:
                    pass

            # 2. Try mail.tm
            try:
                async with session.get(f"{cls.MAIL_TM_BASE}/domains") as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        domains = data.get("hydra:member") or []
                        if domains:
                            domain = domains[0]["domain"]
                            address = f"{rand_user}@{domain}"
                            async with session.post(
                                f"{cls.MAIL_TM_BASE}/accounts",
                                json={"address": address, "password": rand_pass},
                            ) as c_resp:
                                if c_resp.status in (200, 201):
                                    async with session.post(
                                        f"{cls.MAIL_TM_BASE}/token",
                                        json={"address": address, "password": rand_pass},
                                    ) as t_resp:
                                        if t_resp.status == 200:
                                            tok_data = await t_resp.json()
                                            return {
                                                "provider": "mail.tm",
                                                "address": address,
                                                "password": rand_pass,
                                                "token": tok_data.get("token", ""),
                                                "created_at": int(time.time()),
                                            }
            except Exception:
                pass

            # 3. Try 1secmail API domain list
            try:
                async with session.get(f"{cls.ONESEC_BASE}?action=getDomainList") as resp:
                    if resp.status == 200:
                        domains = await resp.json()
                        if isinstance(domains, list) and domains:
                            domain = random.choice(domains)
                            return {
                                "provider": "1secmail",
                                "address": f"{rand_user}@{domain}",
                                "login": rand_user,
                                "domain": domain,
                                "created_at": int(time.time()),
                            }
            except Exception:
                pass

        # 4. Offline 7-domain 1secmail fallback
        domain = random.choice(BACKUP_DOMAINS_1SEC)
        return {
            "provider": "1secmail",
            "address": f"{rand_user}@{domain}",
            "login": rand_user,
            "domain": domain,
            "created_at": int(time.time()),
        }

    @classmethod
    async def fetch_latest_code(
        cls, mailbox: Dict[str, Any], wait_seconds: int = 38
    ) -> Optional[str]:
        """Polls the disposable mailbox (GrabMail / mail.tm / 1secmail) for up to `wait_seconds`."""
        if not mailbox or not isinstance(mailbox, dict):
            return None

        provider = mailbox.get("provider", "grabmail")
        deadline = time.time() + max(5, wait_seconds)
        timeout = aiohttp.ClientTimeout(total=10)

        async with aiohttp.ClientSession(timeout=timeout) as session:
            while time.time() < deadline:
                try:
                    if provider == "grabmail":
                        addr_q = quote(str(mailbox["address"]), safe="")
                        async with session.get(
                            f"{cls.GRABMAIL_BASE}/mailbox?address={addr_q}&limit=10",
                            headers={"Accept": "application/json", "User-Agent": "ShieldGuard-TempMail/2.0"},
                        ) as resp:
                            if resp.status == 200:
                                inbox = await resp.json()
                                for msg in (inbox or {}).get("messages", []):
                                    subj = str(msg.get("subject") or "")
                                    code = extract_telegram_code_from_text(subj, "")
                                    if code:
                                        return code
                                    mid = quote(str(msg.get("id") or ""), safe="")
                                    if mid:
                                        async with session.get(
                                            f"{cls.GRABMAIL_BASE}/message/{mid}?mailbox={addr_q}",
                                            headers={"Accept": "application/json"},
                                        ) as d_resp:
                                            if d_resp.status == 200:
                                                det = await d_resp.json()
                                                body = f"{det.get('text', '')} {det.get('html', '')}"
                                                code = extract_telegram_code_from_text(subj, body)
                                                if code:
                                                    return code

                    elif provider == "mail.tm" and mailbox.get("token"):
                        headers = {"Authorization": f"Bearer {mailbox['token']}"}
                        async with session.get(
                            f"{cls.MAIL_TM_BASE}/messages", headers=headers
                        ) as resp:
                            if resp.status == 200:
                                data = await resp.json()
                                msgs = data.get("hydra:member") or []
                                for m in msgs:
                                    msg_id = m.get("id")
                                    subj = m.get("subject", "")
                                    intro = m.get("intro", "")
                                    code = extract_telegram_code_from_text(subj, intro)
                                    if code:
                                        return code
                                    if msg_id:
                                        async with session.get(
                                            f"{cls.MAIL_TM_BASE}/messages/{msg_id}",
                                            headers=headers,
                                        ) as d_resp:
                                            if d_resp.status == 200:
                                                full_msg = await d_resp.json()
                                                code = extract_telegram_code_from_text(
                                                    subj, str(full_msg.get("text", ""))
                                                )
                                                if code:
                                                    return code

                    elif provider == "1secmail":
                        login = mailbox.get("login") or mailbox["address"].split("@")[0]
                        domain = mailbox.get("domain") or mailbox["address"].split("@")[1]
                        url = f"{cls.ONESEC_BASE}?action=getMessages&login={login}&domain={domain}"
                        async with session.get(url) as resp:
                            if resp.status == 200:
                                msgs = await resp.json()
                                for m in msgs or []:
                                    mid = m.get("id")
                                    subj = m.get("subject", "")
                                    code = extract_telegram_code_from_text(subj, "")
                                    if code:
                                        return code
                                    read_url = f"{cls.ONESEC_BASE}?action=readMessage&login={login}&domain={domain}&id={mid}"
                                    async with session.get(read_url) as r_resp:
                                        if r_resp.status == 200:
                                            full = await r_resp.json()
                                            code = extract_telegram_code_from_text(
                                                subj,
                                                f"{full.get('textBody', '')} {full.get('htmlBody', '')} {full.get('body', '')}",
                                            )
                                            if code:
                                                return code
                except Exception:
                    pass

                await asyncio.sleep(3.0)

        return None


# ─── 2. Multi-Gmail (Up to 5 Slots) Alias & IMAP Auto-OTP Engine ─────────────
class GmailImapEngine:
    """
    Manages up to 5 Gmail accounts with App Passwords, generates unique casing/dot/+alias
    variations per Telegram account with priority rollover, and reads 6-digit Telegram OTPs over SSL IMAP.
    """

    IMAP_HOST = "imap.gmail.com"
    IMAP_PORT = 993

    @staticmethod
    def generate_unique_alias(base_email: str, used_aliases: List[str]) -> Optional[str]:
        """
        Generates a unique Gmail variation (casing/dot permutation or `+sg` tag)
        not yet in `used_aliases` so Telegram never flags duplicate addresses while all
        emails land in the same Gmail inbox!
        """
        if "@" not in base_email:
            return None
        local, domain = base_email.strip().split("@", 1)
        local_clean = local.split("+")[0]
        used_set = {a.lower() for a in (used_aliases or [])}
        used_exact = set(used_aliases or [])

        # 1. Offer clean base email if never used
        base_candidate = f"{local_clean}@{domain.lower()}"
        if base_candidate not in used_exact and base_candidate.lower() not in used_set:
            return base_candidate

        # 2. Offer Unique Casing & Dot Permutations
        for _ in range(30):
            chars = [
                (ch.upper() if ch.isalpha() and random.random() < 0.45 else ch.lower())
                for ch in local_clean
            ]
            varied = "".join(chars)
            if len(varied) >= 4 and "." not in varied and random.random() < 0.5:
                pos = random.randint(1, len(varied) - 2)
                varied = varied[:pos] + "." + varied[pos:]
            cand = f"{varied}@{domain.lower()}"
            if cand not in used_exact:
                return cand

        # 3. Fallback to +sg tag alias
        for _ in range(30):
            tag = "".join(random.choices(string.ascii_lowercase + string.digits, k=5))
            candidate = f"{local_clean}+sg{tag}@{domain.lower()}"
            if candidate.lower() not in used_set:
                return candidate

        return None

    @classmethod
    def _verify_imap_sync(cls, email_addr: str, app_password: str) -> Tuple[bool, str]:
        clean_pw = re.sub(r"\s+", "", app_password or "")
        try:
            mail = imaplib.IMAP4_SSL(cls.IMAP_HOST, cls.IMAP_PORT, timeout=12)
            mail.login(email_addr.strip(), clean_pw)
            mail.select("INBOX")
            mail.logout()
            return True, "Connected"
        except Exception as e:
            return False, str(e)

    @classmethod
    async def verify_gmail_credentials(cls, email_addr: str, app_password: str) -> Tuple[bool, str]:
        return await asyncio.to_thread(cls._verify_imap_sync, email_addr, app_password)

    @classmethod
    def _fetch_latest_telegram_otp_sync(
        cls, email_addr: str, app_password: str, target_alias: Optional[str] = None
    ) -> Optional[str]:
        clean_pw = re.sub(r"\s+", "", app_password or "")
        try:
            mail = imaplib.IMAP4_SSL(cls.IMAP_HOST, cls.IMAP_PORT, timeout=12)
            mail.login(email_addr.strip(), clean_pw)
            mail.select("INBOX")

            status, data = mail.search(None, '(FROM "telegram")')
            if status != "OK" or not data or not data[0]:
                status, data = mail.search(None, "ALL")
            if status != "OK" or not data or not data[0]:
                mail.logout()
                return None

            msg_ids = data[0].split()[-12:]
            for mid in reversed(msg_ids):
                res, msg_data = mail.fetch(mid, "(RFC822)")
                if res != "OK" or not msg_data:
                    continue
                for part in msg_data:
                    if not isinstance(part, tuple):
                        continue
                    msg = email.message_from_bytes(part[1])
                    raw_subj = msg.get("Subject", "")
                    decoded_parts = decode_header(raw_subj)
                    subj = ""
                    for text_part, enc in decoded_parts:
                        if isinstance(text_part, bytes):
                            subj += text_part.decode(enc or "utf-8", errors="ignore")
                        else:
                            subj += str(text_part)

                    from_hdr = str(msg.get("From", "")).lower()
                    if "telegram" not in from_hdr and "telegram" not in subj.lower() and "code" not in subj.lower():
                        continue

                    body = ""
                    if msg.is_multipart():
                        for sub in msg.walk():
                            ctype = sub.get_content_type()
                            if ctype in ("text/plain", "text/html"):
                                payload = sub.get_payload(decode=True)
                                if payload:
                                    body += payload.decode(errors="ignore") + "\n"
                    else:
                        payload = msg.get_payload(decode=True)
                        if payload:
                            body = payload.decode(errors="ignore")

                    code = extract_telegram_code_from_text(subj, body)
                    if code:
                        mail.logout()
                        return code

            mail.logout()
        except Exception:
            pass
        return None

    @classmethod
    async def poll_gmail_for_otp(
        cls,
        email_addr: str,
        app_password: str,
        target_alias: Optional[str] = None,
        wait_seconds: int = 38,
    ) -> Optional[str]:
        deadline = time.time() + max(5, wait_seconds)
        while time.time() < deadline:
            code = await asyncio.to_thread(
                cls._fetch_latest_telegram_otp_sync, email_addr, app_password, target_alias
            )
            if code:
                return code
            await asyncio.sleep(3.5)
        return None
