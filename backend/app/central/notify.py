"""2.17: tells people about the console's alerts: by e-mail, SMS or a webhook.

A message is a row in ``central_notifications``, written in the same commit as the alert, so a restart loses nothing.
``tick`` (every minute, and right after an alert) sends what is waiting; a failed message is tried again after 1, 5,
15 and 60 minutes and then every 3 hours, for a day. Passwords and tokens are in the encrypted secrets, never in the
configuration, the log of messages or the audit records.

SMS: every provider has its own HTTP interface, so the administrator gives the address (and body) with
``{to}``, ``{text}`` and ``{token}`` in it.
"""

from __future__ import annotations

import json
import logging
import re
import smtplib
import ssl
import threading
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy.orm import Session

from backend.app.central import profile
from backend.app.config import NotifyConfig, get_config_manager

log = logging.getLogger("kiosk_mav.central")

CHANNELS = ("email", "sms", "webhook")
LEVELS = {"info": 0, "warning": 1, "critical": 2}
SECRETS = {"smtp_password": "notify_smtp_password", "sms_token": "notify_sms_token", "webhook_secret": "notify_webhook_secret"}
RETRY_MINUTES = (1, 5, 15, 60, 180)
GIVE_UP = timedelta(hours=24)
KEEP = timedelta(days=90)
MAX_PER_PASS = 30
_sending = threading.Lock()

# what an alert says in a message, (Persian, English)
KIND_TEXT: dict[str, tuple[str, str]] = {
    "offline": ("ارتباط دستگاه با کنسول قطع است", "The device lost contact with the console"),
    "powered_off": ("دستگاه خاموش شده است", "The device was shut down"),
    "not_ready": ("دستگاه آماده کار نیست", "The device is not ready"),
    "profile_rejected": ("دستگاه تنظیمات کنسول را نپذیرفت", "The device refused the console's settings"),
    "stale_db": ("بانک ویروس قدیمی است", "The virus database is old"),
    "engine_problem": ("آنتی‌ویروس مشکل دارد", "An antivirus has a problem"),
    "not_compliant": ("تنظیمات دستگاه با گروه یکی نیست", "The device's settings differ from its group"),
    "emergency_open": ("دسترسی اضطراری دستگاه باز است", "Emergency access is open on the device"),
    "cert_expiring": ("گواهی دستگاه رو به پایان است", "The device certificate is about to end"),
    "kernel_usb": ("هسته سیستم‌عامل اصلاح امنیتی USB را ندارد", "The kernel lacks USB security fixes"),
    "support_waiting": ("یک درخواست پشتیبانی منتظر است", "A support request is waiting"),
    "hardening": ("یک بررسی امنیتی دستگاه رد شد", "A security check failed on the device"),
    "vulnerable": ("اصلاح آسیب‌پذیری برای دستگاه منتظر است", "Vulnerability fixes are waiting for the device"),
    "release_needed": ("نسخه تازه برنامه لازم است", "A newer version of the program is needed"),
    "vuln_feed": ("بانک آسیب‌پذیری قدیمی است", "The vulnerability database is old"),
    "vuln_feed_update": ("بانک آسیب‌پذیری تازه منتشر شده است", "A newer vulnerability database is published"),
    "drift_corrected": ("تنظیم تغییرکرده دستگاه برگردانده شد", "A changed setting was put back on the device"),
    "threats_blocked": ("فایل آلوده پیدا و متوقف شد", "Infected files were found and stopped"),
    "device_left": ("دستگاه از کنسول جدا شد", "The device left the console"),
    "console_disk": ("فضای دیسک کنسول رو به پایان است", "The console is running out of disk space"),
    "unexpected_shutdown": ("دستگاه ناگهانی خاموش شد", "The device went off unexpectedly"),
    "service_crash": ("سرویس برنامه روی دستگاه از کار افتاد", "The service crashed on the device"),
    "engine_licence": ("مجوز آنتی‌ویروس رو به پایان است", "An antivirus licence is about to end"),
    "audit_cut": ("بخشی از گزارش رویدادهای دستگاه کم شده یا دست خورده است", "The device's event log was cut or changed"),
    "engine_build_failed": ("ساخت زمان‌بندی‌شده آنتی‌ویروس ناموفق بود", "A scheduled antivirus build failed"),
    "backup_failed": ("پشتیبان‌گیری زمان‌بندی‌شده ناموفق بود", "A scheduled backup failed"),
    "rollout_stopped": ("ارتقای دستگاه‌ها متوقف شد", "The upgrade of the devices stopped"),
}
# parts of a device, as named in "problems" and "checks"
PART_TEXT: dict[str, tuple[str, str]] = {
    "database": ("پایگاه داده", "database"), "engines": ("آنتی‌ویروس‌ها", "antivirus engines"), "scratch_disk": ("فضای موقت بررسی", "scratch space"),
    "deep_validation": ("بررسی عمیق ویدیو", "deep video check"), "sandbox": ("جعبه شنی", "sandbox"), "privileged_helper": ("برنامه کمکی سیستم", "system helper"),
    "sysctl_file": ("فایل تنظیمات امنیتی هسته", "kernel hardening file"), "sysctl_live": ("تنظیمات امنیتی هسته", "kernel hardening settings"),
    "udev_media_rule": ("قانون udev برای حافظه‌ها", "udev drive rule"), "helpers_root_owned": ("ابزارهای سیستمی", "system tools"),
    "app_code_readonly": ("کد برنامه", "program code"), "no_v1_sudoers": ("sudo قدیمی", "old sudo grant"), "private_files": ("فایل‌های خصوصی", "private files"),
    "services": ("سرویس‌های امنیتی", "security services"), "usbguard": ("USBGuard", "USBGuard"), "kernel_usb_cves": ("وصله USB هسته", "kernel USB patch"),
    "reboot_pending": ("راه‌اندازی مجدد لازم است", "reboot pending"), "usb_deny_before_bind": ("فقط حافظه‌های تأییدشده", "approved media only"),
    "secure_boot": ("Secure Boot", "Secure Boot"), "apparmor": ("AppArmor", "AppArmor"), "ssh": ("SSH", "SSH"),
}
SEV_TEXT = {"critical": ("بحرانی", "Critical"), "warning": ("هشدار", "Warning"), "info": ("اطلاع", "Information")}


class NotifyError(Exception):
    """kind: not_set | dns | refused | timeout | tls | auth | rejected | other"""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind, self.message = kind, message


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def settings() -> NotifyConfig:
    return get_config_manager().config.notify


def active_channels(cfg: NotifyConfig) -> list[str]:
    return [c for c in CHANNELS if getattr(cfg, f"{c}_enabled") and not missing(cfg, c)]


def missing(cfg: NotifyConfig, channel: str) -> list[str]:
    """The fields a channel still needs before it can send."""
    need = {"email": ("smtp_host", "email_from", "email_to"), "sms": ("sms_url", "sms_to"), "webhook": ("webhook_url",)}
    return [f for f in need[channel] if not getattr(cfg, f)]


# ------------------------------------------------------------------------------------------------- what is said
def _one_line(s: Any, limit: int = 200) -> str:
    return re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", str(s)).strip()[:limit]


def compose(kind: str, severity: str, device: str, event: str, detail: dict[str, Any], lang: str) -> tuple[str, str]:
    """(subject, text). Details are kept short: names of engines, checks and counts; no user names or file names,
    because SMS and mail pass through other people's systems."""
    i = 0 if lang == "fa" else 1
    what = KIND_TEXT.get(kind, (kind, kind))[i]
    where = device or ("کنسول" if i == 0 else "Console")
    sev = SEV_TEXT.get(severity, SEV_TEXT["warning"])[i]
    if event == "resolved":
        head = f"{'برطرف شد' if i == 0 else 'Resolved'}: {what}"
    else:
        head = f"{sev}: {what}"
    extra: list[str] = []
    for key in ("engines", "problems", "checks", "settings"):
        vals = detail.get(key)
        if isinstance(vals, list) and vals:
            names = [str(v.get("name", "") if isinstance(v, dict) else v) for v in vals[:5]]
            if key == "settings":
                names = [x["fa" if i == 0 else "en"] for x in profile.labels(names)]
            elif key != "engines":
                names = [PART_TEXT.get(n, (n, n))[i] for n in names]
            extra.append(", ".join(_one_line(n, 60) for n in names))
    if detail.get("engine"):
        extra.append(_one_line(detail["engine"], 60))
    if detail.get("reason") == "restored":
        extra.append("علت: پشتیبان روی دستگاه بازیابی شده است" if i == 0 else "Reason: a backup was restored on the device")
    if isinstance(detail.get("count"), int):
        extra.append(f"تعداد: {detail['count']}" if i == 0 else f"Count: {detail['count']}")
    if isinstance(detail.get("days"), int):
        extra.append(f"روز مانده: {detail['days']}" if i == 0 else f"Days left: {detail['days']}")
    subject = _one_line(f"Kiosk-MAV | {_one_line(where, 80)} | {head}")
    return subject, "\n".join([head, ("دستگاه: " if i == 0 else "Device: ") + _one_line(where, 80), *extra])


# ------------------------------------------------------------------------------------------------- queue
def queue(db: Session, alert: Any, device: str, event: str = "opened") -> int:
    """Called by the monitor inside the alert's own transaction."""
    from backend.app.db import CentralNotification

    cfg = settings()
    if event == "resolved" and not cfg.send_resolved:
        return 0
    if LEVELS.get(alert.severity, 1) < LEVELS[cfg.min_severity] or alert.kind in cfg.muted_kinds:
        return 0
    channels = active_channels(cfg)
    if not channels:
        return 0
    detail = json.loads(alert.detail_json or "{}")
    subject, body = compose(alert.kind, alert.severity, device, event, detail, cfg.language)
    now = _now()
    for ch in channels:
        db.add(CentralNotification(channel=ch, kind=alert.kind, severity=alert.severity, event=event, device=device[:128],
                                   subject=subject, body=body, status="queued", created_at=now, next_try_at=now))
    db.info["kmav_notify"] = True
    return len(channels)


def _sms_values(cfg: NotifyConfig, to: str, text: str) -> dict[str, str]:
    return {"to": to, "text": text, "token": get_config_manager().get_secret(SECRETS["sms_token"])}


def _fill(template: str, vals: dict[str, str], enc: Any) -> str:
    return re.sub(r"\{(to|text|token)\}", lambda m: enc(vals[m.group(1)]), template)


def _hide(text: str) -> str:
    """No secret in an error message (a provider's address often holds the token)."""
    cm = get_config_manager()
    for name in SECRETS.values():
        s = cm.get_secret(name)
        if len(s) >= 4:
            text = text.replace(s, "***").replace(quote(s, safe=""), "***")
    return _one_line(text, 300)


def _net_error(exc: Exception) -> NotifyError:
    import socket

    seen: BaseException | None = exc
    kind = "other"
    while seen is not None:
        if isinstance(seen, smtplib.SMTPAuthenticationError):
            kind = "auth"
        elif isinstance(seen, ssl.SSLError):
            kind = "tls"
        elif isinstance(seen, socket.gaierror):
            kind = "dns"
        elif isinstance(seen, ConnectionRefusedError):
            kind = "refused"
        elif isinstance(seen, (TimeoutError, httpx.TimeoutException)):
            kind = "timeout"
        if kind != "other":
            break
        seen = seen.__cause__ or seen.__context__
    if kind == "other":
        low = str(exc).lower()
        if "certificate" in low or "ssl" in low:
            kind = "tls"
        elif "name or service" in low or "resolution" in low:
            kind = "dns"
        elif isinstance(exc, (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError)):
            kind = "rejected"
    return NotifyError(kind, _hide(f"{exc.__class__.__name__}: {exc}"))


def _tls(cfg: NotifyConfig) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=cfg.ca_file or None)


# who already got a message that is tried again for the others: nobody gets the same alert twice
_got: dict[int, set[str]] = {}


def _still_to(nid: int, people: list[str]) -> list[str]:
    return [p for p in people if p not in _got.get(nid, set())]


def _send_email(cfg: NotifyConfig, subject: str, body: str, nid: int = 0) -> None:
    people = _still_to(nid, cfg.email_to)
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = _one_line(subject), cfg.email_from, ", ".join(cfg.email_to)
    msg["Date"], msg["Message-ID"] = formatdate(localtime=True), make_msgid(domain="kiosk-mav.invalid")
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(body)
    server: smtplib.SMTP
    if cfg.smtp_security == "tls":
        server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=20, context=_tls(cfg))
    else:
        server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=20)
    with server:
        if cfg.smtp_security == "starttls":
            server.starttls(context=_tls(cfg))
        if cfg.smtp_user:
            server.login(cfg.smtp_user, get_config_manager().get_secret(SECRETS["smtp_password"]))
        refused = server.send_message(msg, to_addrs=people)
    if refused:
        if nid:
            _got.setdefault(nid, set()).update(p for p in people if p not in refused)
        raise NotifyError("rejected", _one_line("refused: " + ", ".join(refused)))


def _http(cfg: NotifyConfig, method: str, url: str, **kw: Any) -> None:
    with httpx.Client(timeout=20, verify=_tls(cfg), follow_redirects=False) as c:
        r = c.request(method, url, **kw)
    if r.status_code in (401, 403):
        raise NotifyError("auth", _hide(f"HTTP {r.status_code}: {r.text[:200]}"))
    if not 200 <= r.status_code < 300:
        raise NotifyError("rejected", _hide(f"HTTP {r.status_code}: {r.text[:200]}"))


def _send_sms(cfg: NotifyConfig, subject: str, body: str, nid: int = 0) -> None:
    """Every number is tried, also after one that failed; the first error is reported."""
    error: Exception | None = None
    for to in _still_to(nid, cfg.sms_to):
        try:
            _send_one_sms(cfg, to, body[:300])
        except (NotifyError, OSError, httpx.HTTPError) as exc:
            error = error or exc
        else:
            if nid:
                _got.setdefault(nid, set()).add(to)
    if error is not None:
        raise error


def _send_one_sms(cfg: NotifyConfig, to: str, text: str) -> None:
    vals = _sms_values(cfg, to, text)
    url = _fill(cfg.sms_url, vals, lambda s: quote(s, safe=""))
    if cfg.sms_method == "GET":
        _http(cfg, "GET", url)
    elif cfg.sms_body.lstrip().startswith(("{", "[")):
        data = _fill(cfg.sms_body, vals, lambda s: json.dumps(s, ensure_ascii=False)[1:-1])
        _http(cfg, "POST", url, content=data.encode("utf-8"), headers={"Content-Type": "application/json"})
    else:
        data = _fill(cfg.sms_body, vals, lambda s: quote(s, safe=""))
        _http(cfg, "POST", url, content=data.encode("ascii", "ignore"),
              headers={"Content-Type": "application/x-www-form-urlencoded"})


def _send_webhook(cfg: NotifyConfig, row: dict[str, Any]) -> None:
    import hashlib
    import hmac

    data = json.dumps({**row, "text": row["body"], "source": "kiosk-mav"}, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    secret = get_config_manager().get_secret(SECRETS["webhook_secret"])
    if secret:
        headers["X-Kiosk-MAV-Signature"] = "sha256=" + hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()
    _http(cfg, "POST", cfg.webhook_url, content=data, headers=headers)


def deliver(channel: str, row: dict[str, Any], cfg: NotifyConfig | None = None) -> None:
    cfg = cfg or settings()
    if missing(cfg, channel):
        raise NotifyError("not_set", "not configured: " + ", ".join(missing(cfg, channel)))
    try:
        if channel == "email":
            _send_email(cfg, row["subject"], row["body"], int(row.get("id") or 0))
        elif channel == "sms":
            _send_sms(cfg, row["subject"], row["body"], int(row.get("id") or 0))
        else:
            _send_webhook(cfg, row)
    except NotifyError:
        raise
    except (OSError, smtplib.SMTPException, httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        raise _net_error(exc) from exc


def tick() -> dict[str, int]:
    """Sends what is waiting. One pass at a time; no database lock is held while a server is being talked to."""
    from backend.app.db import CentralNotification, get_session_factory

    out = {"sent": 0, "failed": 0}
    if not _sending.acquire(blocking=False):
        return out
    try:
        with get_session_factory()() as db:
            now = _now()
            db.query(CentralNotification).filter(CentralNotification.created_at < now - KEEP).delete()
            db.commit()
            ids = [r[0] for r in db.query(CentralNotification.id).filter(
                CentralNotification.status == "queued", CentralNotification.next_try_at <= now)
                .order_by(CentralNotification.id).limit(MAX_PER_PASS).all()]
            for nid in ids:
                row = db.get(CentralNotification, nid)
                if row is None:
                    continue
                doc = {k: getattr(row, k) for k in ("id", "kind", "severity", "event", "device", "subject", "body")}
                doc["at"] = (_aware(row.created_at) or now).isoformat()
                channel = row.channel
                db.rollback()
                err: NotifyError | None = None
                try:
                    deliver(channel, doc)
                except NotifyError as exc:
                    err = exc
                row = db.get(CentralNotification, nid)
                if row is None:
                    continue
                row.tries += 1
                if err is None:
                    row.status, row.sent_at, row.error = "sent", _now(), ""
                    out["sent"] += 1
                else:
                    row.error = f"{err.kind}: {err.message}"[:500]
                    out["failed"] += 1
                    wait = RETRY_MINUTES[min(row.tries, len(RETRY_MINUTES)) - 1]
                    row.next_try_at = _now() + timedelta(minutes=wait)
                    if row.next_try_at - (_aware(row.created_at) or now) > GIVE_UP:
                        row.status = "failed"
                if row.status != "queued":
                    _got.pop(nid, None)
                if err is not None:
                    log.warning("alert message by %s not sent (%s)", channel, err.kind)
                db.commit()
    finally:
        _sending.release()
    return out


def kick() -> None:
    """Sends right away, in the background: an alert must not wait for the next minute, nor hold up a check-in."""
    threading.Thread(target=_quiet_tick, name="central-notify", daemon=True).start()


def _quiet_tick() -> None:
    try:
        tick()
    except Exception:
        log.exception("sending alert messages failed")


# ------------------------------------------------------------------------------------------------- settings
def view() -> dict[str, Any]:
    cm = get_config_manager()
    cfg = cm.config.notify
    return {**cfg.model_dump(), "has_secret": {k: bool(cm.get_secret(v)) for k, v in SECRETS.items()},
            "missing": {c: missing(cfg, c) for c in CHANNELS}, "active": active_channels(cfg), "kinds": sorted(KIND_TEXT)}


def url_ok(u: str) -> bool:
    p = urlsplit(u)
    return p.scheme in ("https", "http") and bool(p.hostname) and not any(c.isspace() for c in u)


def host_of(value: str) -> str:
    return (urlsplit(value).netloc if "://" in value else value).lower()


def recent(db: Session, limit: int = 50) -> list[dict[str, Any]]:
    from backend.app.db import CentralNotification

    def iso(d: datetime | None) -> str | None:
        a = _aware(d)
        return a.isoformat() if a else None

    return [{"id": r.id, "channel": r.channel, "kind": r.kind, "severity": r.severity, "event": r.event, "device": r.device,
             "subject": r.subject, "status": r.status, "tries": r.tries, "error": r.error, "created_at": iso(r.created_at),
             "sent_at": iso(r.sent_at), "next_try_at": iso(r.next_try_at) if r.status == "queued" else None}
            for r in db.query(CentralNotification).order_by(CentralNotification.id.desc()).limit(limit).all()]
