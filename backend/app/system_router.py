"""System & network console API (2.3) – admin panel > System & network.

Every call needs an administrator (live role, admin network, mandatory 2FA when configured) and every action is
written to the tamper-evident audit log (and the SIEM). Changing the network is allowed at the kiosk's own
screen; from another computer only when ``system_console.allow_remote_network_changes`` is on. The admin
terminal is off unless root ran ``kiosk-mav-ctl admin-shell on``, only works at the kiosk's own screen, needs
the admin's password again, and opens a Linux *login prompt* (the OS asks for a Linux account), never a shell
of the web service.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
import re
import secrets
import struct
import tempfile
import termios
import threading
import time
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app import sysdiag
from backend.app.audit import record_audit
from backend.app.auth.security import (
    CurrentUser,
    client_ip,
    ip_in_networks,
    is_local_kiosk_client,
    require_admin,
)
from backend.app.config import get_config_manager, is_dev_mode
from backend.app.db import TransferSession, get_db

router = APIRouter(prefix="/api/admin/system", tags=["system"])

_tickets: dict[str, dict[str, Any]] = {}
_shell: dict[str, Any] = {}
_lock = threading.Lock()


class NetworkChange(BaseModel):
    iface: str = Field(..., max_length=15)
    mode: Literal["dhcp", "static"]
    address: str = Field(default="", max_length=64)
    prefix: str = Field(default="", max_length=15)  # "24" or "255.255.255.0"
    gateway: str = Field(default="", max_length=64)
    dns: list[str] = Field(default_factory=list, max_length=3)
    # 2.17: IPv6 ("keep": as it is)
    mode6: Literal["keep", "auto", "static", "off"] = "keep"
    address6: str = Field(default="", max_length=64)
    prefix6: int | None = Field(default=None, ge=0, le=128)
    gateway6: str = Field(default="", max_length=64)


class WifiJoin(BaseModel):
    iface: str = Field(..., max_length=15)
    ssid: str = Field(..., min_length=1, max_length=32)
    password: str = Field(default="", max_length=63)


class HostSettings(BaseModel):
    hostname: str | None = Field(default=None, max_length=63)
    timezone: str | None = Field(default=None, max_length=64)
    ntp: str | None = Field(default=None, max_length=500)  # "auto", "off" or servers separated by commas
    clock: str | None = Field(default=None, max_length=19)  # local time, only while network time is off


class TlsNames(BaseModel):
    names: list[str] = Field(default_factory=list, max_length=20)


class TlsUpload(BaseModel):
    pem: str = Field(..., min_length=30, max_length=200_000)  # certificate, chain and (optional) private key


class HostRequest(BaseModel):
    host: str = Field(..., max_length=253)
    count: int = Field(default=4, ge=1, le=10)


class PowerRequest(BaseModel):
    action: Literal["reboot", "poweroff"]
    force: bool = False


class ExportRequest(BaseModel):
    target: Literal["secure", "download"] = "secure"
    reachability: bool = True


class ConsoleSettings(BaseModel):
    network_rollback_seconds: int = Field(default=90, ge=30, le=600)
    allow_remote_network_changes: bool = False
    allow_power_actions: bool = True
    extra_targets: list[str] = Field(default_factory=list, max_length=30)
    shell_idle_minutes: int = Field(default=10, ge=1, le=60)
    shell_max_minutes: int = Field(default=60, ge=5, le=480)


class Reauth(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)
    otp: str | None = Field(default=None, max_length=20)  # a code of the app, or a recovery code


# ------------------------------------------------------------------------------------------------ helpers
def shell_enabled() -> bool:
    return Path(os.environ.get("KIOSK_MAV_SHELL_FLAG", "/etc/kiosk-mav/allow-admin-shell")).exists()


def _helper(op: str, args: list[str] | None = None, timeout: float = 60, stdin: str | None = None):
    from backend.app import privileged

    try:
        return privileged.run_privileged(op, args or [], timeout=timeout, stdin=stdin)
    except privileged.HelperUnavailable as exc:
        raise HTTPException(status_code=424, detail="برنامه کمکی سیستم (kiosk-mav-helperd) روی این دستگاه در دسترس نیست.") from exc


def _helper_error(res, default: str) -> str:
    return ((res.stderr or res.stdout or "").replace("kiosk-mav-netctl: ", "").strip()[:400]) or default


def _active_transfers(db: Session) -> int:
    return db.query(TransferSession).filter(TransferSession.status.in_(["queued", "running"])).count()


# ------------------------------------------------------------------------------------------------ health
@router.get("/health")
def api_health(_admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    h = sysdiag.system_health()
    h["active_transfers"] = _active_transfers(db)
    return h


# ----------------------------------------------------------------------------------------------- network
@router.get("/network")
def api_network(request: Request, _admin: CurrentUser = Depends(require_admin)):
    st = sysdiag.network_status()
    local = is_local_kiosk_client(request)
    st["local"] = local
    st["can_change"] = local or st["allow_remote_changes"]
    return st


def _network_from_here(request: Request) -> None:
    if not is_local_kiosk_client(request) and not get_config_manager().config.system_console.allow_remote_network_changes:
        raise HTTPException(status_code=403, detail="تغییر شبکه از رایانه دیگر خاموش است؛ این کار را روی صفحه خود کیوسک انجام دهید "
                                                    "(یا در «سیستم و شبکه › قواعد ایمنی» اجازه‌اش را بدهید).")


@router.post("/network/apply")
def api_network_apply(payload: NetworkChange, request: Request, admin: CurrentUser = Depends(require_admin)):
    cfg = get_config_manager().config.system_console
    ip = client_ip(request)
    _network_from_here(request)
    try:
        prefix: int | None = None
        if payload.mode == "static":
            p = payload.prefix.strip()
            prefix = int(p) if p.isdigit() else sysdiag.mask_to_prefix(p)
        change = sysdiag.validate_network_change(payload.iface, payload.mode, payload.address, prefix, payload.gateway, payload.dns)
        change.update(sysdiag.validate_v6_change(payload.mode6, payload.address6, payload.prefix6, payload.gateway6))
    except (sysdiag.DiagError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    before = next((i for i in sysdiag.network_status()["interfaces"] if i["name"] == change["iface"]), None)
    if before is None:
        raise HTTPException(status_code=400, detail=f"کارت شبکه {change['iface']} روی این دستگاه نیست.")
    res = _helper("net.apply", [change["iface"], change["mode"], change["cidr"] or "-", change["gateway"] or "-",
                                ",".join(change["dns"]) or "-", str(cfg.network_rollback_seconds),
                                change["mode6"], change["cidr6"] or "-", change["gateway6"] or "-"], timeout=240)
    details = {"iface": change["iface"], "new": {k: change[k] for k in ("mode", "cidr", "gateway", "dns", "mode6", "cidr6", "gateway6")},
               "old": {"ipv4": before.get("ipv4"), "gateway": before.get("gateway"), "configured": before.get("configured")},
               "rollback_seconds": cfg.network_rollback_seconds, "from_kiosk_screen": is_local_kiosk_client(request)}
    if not res.ok:
        msg = _helper_error(res, "تنظیمات شبکه اعمال نشد؛ تنظیمات قبلی برگردانده شد.")
        record_audit(action="system.network_change_failed", actor=admin.username, severity="WARNING", source_ip=ip,
                     resource_type="network", resource_id=change["iface"], details={**details, "error": msg})
        raise HTTPException(status_code=400, detail=msg)
    try:
        out = json.loads(res.stdout or "{}")
    except ValueError:
        out = {}
    record_audit(action="system.network_changed", actor=admin.username, severity="WARNING", source_ip=ip,
                 resource_type="network", resource_id=change["iface"], details=details)
    return {"ok": True, "deadline": out.get("deadline"), "backend": out.get("backend"), "seconds": cfg.network_rollback_seconds}


@router.post("/network/confirm")
def api_network_confirm(request: Request, admin: CurrentUser = Depends(require_admin)):
    res = _helper("net.confirm", timeout=30)
    if not res.ok:
        raise HTTPException(status_code=409, detail="هیچ تغییری منتظر تأیید نیست (شاید وقتش تمام شده و خودش برگشته است).")
    record_audit(action="system.network_kept", actor=admin.username, severity="WARNING", source_ip=client_ip(request),
                 resource_type="network", details={})
    _helper("tls.refresh", timeout=120)  # 2.17: a self-signed certificate follows the new address
    return {"ok": True}


@router.post("/network/rollback")
def api_network_rollback(request: Request, admin: CurrentUser = Depends(require_admin)):
    res = _helper("net.rollback", timeout=240)
    if not res.ok:
        raise HTTPException(status_code=400, detail=_helper_error(res, "تنظیمات قبلی برگردانده نشد."))
    try:
        done = bool(json.loads(res.stdout or "{}").get("rolled_back"))
    except ValueError:
        done = False
    record_audit(action="system.network_rolled_back", actor=admin.username, severity="WARNING", source_ip=client_ip(request),
                 resource_type="network", details={"rolled_back": done, "reason": "manual"})
    return {"ok": True, "rolled_back": done}


@router.get("/network/wifi")
def api_wifi_scan(iface: str, _admin: CurrentUser = Depends(require_admin)):
    """2.17: Wi-Fi networks in range of this computer."""
    res = _helper("net.wifi-scan", [iface], timeout=60)
    if not res.ok:
        msg = _helper_error(res, "فهرست شبکه‌های Wi-Fi خوانده نشد.")
        raise HTTPException(status_code=400, detail=_coded(msg))
    return {"networks": json.loads(res.stdout or "[]")}


@router.post("/network/wifi")
def api_wifi_join(payload: WifiJoin, request: Request, admin: CurrentUser = Depends(require_admin)):
    """2.17: joins a Wi-Fi network; undone by itself like every network change unless it is kept."""
    _network_from_here(request)
    if len(payload.ssid.encode()) > 32:
        raise HTTPException(status_code=400, detail=_coded("BAD_SSID: the name is too long"))
    cfg = get_config_manager().config.system_console
    res = _helper("net.wifi", [payload.iface, payload.ssid.encode().hex(), str(cfg.network_rollback_seconds)], timeout=240, stdin=payload.password)
    msg = "" if res.ok else _helper_error(res, "اتصال به Wi-Fi برقرار نشد.")
    record_audit(action="system.network_changed" if res.ok else "system.network_change_failed", actor=admin.username, severity="WARNING",
                 source_ip=client_ip(request), resource_type="network", resource_id=payload.iface,
                 details={"wifi": payload.ssid, **({"error": msg} if msg else {})})
    if not res.ok:
        raise HTTPException(status_code=400, detail=_coded(msg))
    out = json.loads(res.stdout or "{}")
    return {"ok": True, "deadline": out.get("deadline"), "seconds": cfg.network_rollback_seconds}


# ---------------------------------------------------------------------- 2.17: name, clock, HTTPS certificate
def _coded(msg: str) -> Any:
    """"CODE: text" of the root tools becomes {"code", "message"}, so the page can say it in the person's language."""
    code, sep, rest = msg.replace("kiosk-mav-host: ", "").replace("kiosk-mav-netctl: ", "").partition(": ")
    return {"code": code, "message": rest} if sep and re.fullmatch(r"[A-Z][A-Z_]{2,30}", code) else msg


_tls_cache: dict[str, Any] = {"at": 0.0, "tls": {}}


def certificate_status() -> dict[str, Any]:
    """The HTTPS certificate of this computer, asked from root at most every ten minutes; {} without the helper."""
    if time.monotonic() - _tls_cache["at"] > 600 or not _tls_cache["at"]:
        from backend.app import privileged

        tls: dict[str, Any] = {}
        if privileged.helper_daemon_available():
            try:
                res = privileged.run_privileged("host.status", [], timeout=20)
                tls = (json.loads(res.stdout or "{}").get("tls") or {}) if res.ok else {}
            except (privileged.HelperUnavailable, ValueError):
                pass
        _tls_cache.update(at=time.monotonic(), tls=tls)
    return dict(_tls_cache["tls"])


def _host(op: str, args: list[str] | None = None, timeout: float = 120) -> str:
    res = _helper(op, args, timeout=timeout)
    if not res.ok:
        raise HTTPException(status_code=400, detail=_coded(_helper_error(res, "انجام نشد.")))
    return str(res.stdout or "")


@router.get("/host")
def api_host(_admin: CurrentUser = Depends(require_admin)):
    from zoneinfo import available_timezones

    return {**json.loads(_host("host.status") or "{}"), "zones": sorted(z for z in available_timezones() if "/" in z and not z.startswith("Etc/")) + ["UTC"]}


@router.put("/host")
def api_put_host(payload: HostSettings, request: Request, admin: CurrentUser = Depends(require_admin)):
    vals = payload.model_dump(exclude_none=True)
    done: dict[str, str] = {}
    try:
        for key in ("timezone", "ntp", "clock", "hostname"):  # the clock only after network time was switched off
            if key in vals:
                _host(f"host.{key}", [vals[key].strip().replace(" ", "") if key == "ntp" else vals[key].strip()])
                done[key] = vals[key]
    finally:
        if done:
            record_audit(action="system.host_changed", actor=admin.username, severity="WARNING", source_ip=client_ip(request),
                         resource_type="system", details=done)
    if "timezone" in done:
        time.tzset()
    return api_host(admin)


@router.post("/tls/self-signed")
def api_tls_self(payload: TlsNames, request: Request, admin: CurrentUser = Depends(require_admin)):
    names = ",".join(n.strip() for n in payload.names if n.strip())
    _host("tls.self-signed", [names] if names else [])
    record_audit(action="system.certificate_changed", actor=admin.username, severity="WARNING", source_ip=client_ip(request),
                 resource_type="tls", details={"kind": "self_signed", "names": names})
    return api_host(admin)


@router.post("/tls/csr")
def api_tls_csr(payload: TlsNames, request: Request, admin: CurrentUser = Depends(require_admin)):
    names = ",".join(n.strip() for n in payload.names if n.strip())
    if not names:
        raise HTTPException(status_code=400, detail=_coded("BAD_NAME: give the name people open in the browser"))
    csr = _host("tls.csr", [names])
    record_audit(action="system.certificate_requested", actor=admin.username, source_ip=client_ip(request), resource_type="tls",
                 details={"names": names})
    return {"csr": csr}


@router.post("/tls/install")
def api_tls_install(payload: TlsUpload, request: Request, admin: CurrentUser = Depends(require_admin)):
    d = Path(get_config_manager().config.paths.data_dir) / "tls-in"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = d / f"{secrets.token_hex(12)}.pem"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload.pem)
        _host("tls.install", [str(path)])
    finally:
        path.unlink(missing_ok=True)
    out = api_host(admin)
    record_audit(action="system.certificate_changed", actor=admin.username, severity="WARNING", source_ip=client_ip(request),
                 resource_type="tls", details={"kind": "uploaded", **{k: (out.get("tls") or {}).get(k) for k in ("issuer", "names", "not_after")}})
    return out


# -------------------------------------------------------------------------------------------- tools
@router.post("/ping")
def api_ping(payload: HostRequest, request: Request, admin: CurrentUser = Depends(require_admin)):
    try:
        r = sysdiag.ping(payload.host, payload.count)
    except sysdiag.DiagError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(action="system.ping", actor=admin.username, source_ip=client_ip(request), resource_type="network",
                 resource_id=r["host"], details={"ok": r["ok"], "received": r["received"], "sent": r["sent"]})
    return r


@router.post("/traceroute")
def api_trace(payload: HostRequest, request: Request, admin: CurrentUser = Depends(require_admin)):
    try:
        r = sysdiag.trace(payload.host)
    except sysdiag.DiagError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(action="system.traceroute", actor=admin.username, source_ip=client_ip(request), resource_type="network",
                 resource_id=r["host"], details={"ok": r["ok"]})
    return r


@router.post("/reachability")
def api_reachability(request: Request, admin: CurrentUser = Depends(require_admin)):
    r = sysdiag.reachability()
    bad = [x["name"] for x in r["results"] if not x["ok"]]
    record_audit(action="system.reachability_checked", actor=admin.username, source_ip=client_ip(request),
                 severity="WARNING" if bad else "INFO", resource_type="network",
                 details={"checked": len(r["results"]), "failed": bad[:30], "gateway_ok": (r["gateway"] or {}).get("ok")})
    return r


# --------------------------------------------------------------------------------------------- settings
@router.get("/settings")
def api_settings(_admin: CurrentUser = Depends(require_admin)):
    return {**get_config_manager().config.system_console.model_dump(), "shell_enabled": shell_enabled()}


@router.put("/settings")
def api_save_settings(payload: ConsoleSettings, request: Request, admin: CurrentUser = Depends(require_admin)):
    targets: list[str] = []
    for raw in payload.extra_targets:
        t = raw.strip()
        if not t:
            continue
        parsed = sysdiag._target_from(t)
        if parsed is None or (parsed["scheme"] != "file" and (not parsed["host"] or not 0 < parsed["port"] < 65536)):
            raise HTTPException(status_code=400, detail=f"مقصد «{t}» درست نیست؛ مثال: ksc.example.local:13000 یا https://mirror.example.local/")
        try:
            sysdiag.valid_host(parsed["host"]) if parsed["host"] else None
        except sysdiag.DiagError as exc:
            raise HTTPException(status_code=400, detail=f"«{t}»: {exc}")
        if t not in targets:
            targets.append(t[:300])
    values = {**payload.model_dump(), "extra_targets": targets}
    get_config_manager().update_section("system_console", values)
    record_audit(action="admin.system_console_settings_updated", actor=admin.username, source_ip=client_ip(request),
                 resource_type="config", resource_id="system_console", details=values)
    return {"ok": True, **values}


# ------------------------------------------------------------------------------------------------ power
@router.post("/power")
def api_power(payload: PowerRequest, request: Request, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    cfg = get_config_manager().config.system_console
    if not cfg.allow_power_actions:
        raise HTTPException(status_code=403, detail="خاموش کردن و راه‌اندازی مجدد از پنل مدیریت اجازه داده نشده (سیستم و شبکه › قواعد ایمنی).")
    active = _active_transfers(db)
    if active and not payload.force:
        raise HTTPException(status_code=409, detail={"code": "TRANSFERS_RUNNING", "active": active,
                                                     "message": f"{active} انتقال در جریان است؛ اگر ادامه دهید، آن انتقال‌ها قطع و پاک‌سازی می‌شوند."})
    record_audit(action=f"system.{payload.action}", actor=admin.username, severity="WARNING", source_ip=client_ip(request),
                 resource_type="system", details={"active_transfers": active, "forced": bool(payload.force and active),
                                                  "from_kiosk_screen": is_local_kiosk_client(request)})
    res = _helper("sys.power", [payload.action], timeout=30)
    if not res.ok:
        raise HTTPException(status_code=500, detail=_helper_error(res, "دستور اجرا نشد."))
    return {"ok": True, "action": payload.action, "in_seconds": 4}


# --------------------------------------------------------------------------------------- diagnostic export
@router.get("/export")
def api_export_info(admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    from backend.app.storage import secure

    return {"secure": secure.user_view(db, admin.username, admin.provider), "username": admin.username}


def _export_secure(username: str, provider: str, name: str, data: bytes, summary: dict[str, Any]) -> str:
    from backend.app.storage import secure

    driver = secure.build_secure_driver(username, provider)  # SecureStorageError when not assigned / not plugged in
    cfg = get_config_manager().config
    sha = hashlib.sha256(data).hexdigest()
    fd, tmp = tempfile.mkstemp(prefix="diag_", suffix=".tar.gz", dir=cfg.paths.scratch_dir)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        driver.begin_session(f"diag-{secrets.token_hex(4)}", f"Diagnostics/{name[:-7]}")
        try:
            driver.upload_file(Path(tmp), name, sha)
            manifest = json.dumps({"type": "kiosk-mav-diagnostics", "file": name, "sha256": sha, "size": len(data), **summary},
                                  ensure_ascii=False, indent=2).encode("utf-8")
            return driver.commit_session(manifest, {"SHA256SUMS": f"{sha}  {name}\n".encode()})
        except Exception:
            driver.abort_session()
            raise
    finally:
        driver.close()
        Path(tmp).unlink(missing_ok=True)


@router.post("/export")
def api_export(payload: ExportRequest, request: Request, admin: CurrentUser = Depends(require_admin)):
    from backend.app.storage.secure import SecureStorageError

    name, data, summary = sysdiag.build_bundle(admin.username, include_reachability=payload.reachability)
    sha = hashlib.sha256(data).hexdigest()
    details = {"file": name, "size": len(data), "sha256": sha, "target": payload.target}
    if payload.target == "download":
        record_audit(action="system.diagnostics_exported", actor=admin.username, severity="WARNING",
                     source_ip=client_ip(request), resource_type="system", details=details)
        return Response(data, media_type="application/gzip",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Content-SHA256": sha})
    try:
        where = _export_secure(admin.username, admin.provider, name, data, summary)
    except SecureStorageError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except OSError as exc:
        record_audit(action="system.diagnostics_export_failed", actor=admin.username, severity="WARNING",
                     source_ip=client_ip(request), resource_type="system", details={**details, "error": str(exc)[:300]})
        raise HTTPException(status_code=500, detail=f"نوشتن روی حافظه امن ممکن نشد: {exc}")
    record_audit(action="system.diagnostics_exported", actor=admin.username, severity="WARNING", source_ip=client_ip(request),
                 resource_type="system", details={**details, "where": where})
    return {"ok": True, "file": name, "size": len(data), "sha256": sha, "where": where}


# ------------------------------------------------------------------------------------------ admin terminal
def _reauth(db: Session, user: CurrentUser, payload: Reauth, ip: str) -> None:
    from backend.app.auth import throttle, totp
    from backend.app.auth.ldap_auth import LdapUnavailable, authenticate_ldap
    from backend.app.auth.local_auth import authenticate_local

    if throttle.locked_until(db, user.username, ip) is not None:
        raise HTTPException(status_code=429, detail="به‌خاطر چند تلاش ناموفق، چند دقیقه صبر کنید.")
    ok = False
    if user.provider == "local":
        u, row = authenticate_local(db, user.username, payload.password)
        ok = u is not None
        if ok and row is not None and row.totp_enabled:
            ok = bool(payload.otp) and totp.verify(row, payload.otp or "")
            db.commit()
    elif user.provider == "ldap":
        try:
            ok = authenticate_ldap(user.username, payload.password) is not None
        except LdapUnavailable as exc:
            raise HTTPException(status_code=424, detail="سرور حساب‌های سازمان جواب نمی‌دهد؛ رمز بررسی نشد.") from exc
        acc = totp.account_for(db, "ldap", user.username)
        if ok and acc is not None and acc.totp_enabled:
            ok = bool(payload.otp) and totp.verify(acc, payload.otp or "")
            db.commit()
    else:
        raise HTTPException(status_code=400, detail="این کار به حساب محلی یا Active Directory نیاز دارد (با حساب SSO نمی‌شود رمز را دوباره تأیید کرد).")
    if not ok:
        throttle.register_failure(db, user.username, ip)
        record_audit(action="system.shell_reauth_failed", actor=user.username, severity="WARNING", source_ip=ip,
                     resource_type="system", details={})
        raise HTTPException(status_code=401, detail="رمز (یا کد دومرحله‌ای) درست نیست.")


@router.get("/shell")
def api_shell_status(request: Request, admin: CurrentUser = Depends(require_admin)):
    cfg = get_config_manager().config.system_console
    with _lock:
        active = bool(_shell)
    return {"enabled": shell_enabled(), "local": is_local_kiosk_client(request), "active": active,
            "idle_minutes": cfg.shell_idle_minutes, "max_minutes": cfg.shell_max_minutes,
            "provider": admin.provider, "can_reauth": admin.provider in ("local", "ldap")}


@router.post("/shell/ticket")
def api_shell_ticket(payload: Reauth, request: Request, admin: CurrentUser = Depends(require_admin), db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not shell_enabled():
        raise HTTPException(status_code=409, detail={"code": "SHELL_OFF", "message":
                            "ترمینال مدیر خاموش است. فقط کسی که روی خود کیوسک دسترسی root دارد می‌تواند آن را روشن کند: "
                            "sudo kiosk-mav-ctl admin-shell on"})
    if not is_local_kiosk_client(request):
        raise HTTPException(status_code=403, detail="ترمینال فقط روی صفحه خود کیوسک باز می‌شود، نه از رایانه دیگر (برای کار از راه دور از SSH سازمان استفاده کنید).")
    _reauth(db, admin, payload, ip)
    ticket = secrets.token_urlsafe(24)
    now = time.time()
    with _lock:
        for k in [k for k, v in _tickets.items() if v["expires"] < now]:
            del _tickets[k]
        _tickets[ticket] = {"username": admin.username, "session_id": admin.session_id, "expires": now + 60}
    record_audit(action="system.shell_reauth_ok", actor=admin.username, source_ip=ip, resource_type="system", details={})
    return {"ticket": ticket, "expires_in": 60}


def _ws_local_admin(websocket: WebSocket) -> CurrentUser | None:
    """The admin behind this socket, only at the kiosk's own screen (loopback) and with the session's live role."""
    from backend.app.auth.security import SESSION_COOKIE, resolve_session
    from backend.app.db import RoleProfile, get_session_factory

    ip = websocket.client.host if websocket.client else ""
    if not (ip_in_networks(ip, ["127.0.0.0/8", "::1/128"]) or (is_dev_mode() and ip in ("testclient", ""))):
        return None
    origin = websocket.headers.get("origin")
    if origin:
        from urllib.parse import urlsplit

        if urlsplit(origin).netloc.lower() != websocket.headers.get("host", "").lower():
            return None
    token = websocket.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    db = get_session_factory()()
    try:
        row = resolve_session(db, token)
        if row is None:
            return None
        rp = db.query(RoleProfile).filter(RoleProfile.name == row.role).first()
        if not (rp and rp.is_admin):
            return None
        user = CurrentUser(username=row.username, display_name=row.display_name or row.username, email=row.email,
                           role=row.role, provider=row.provider, is_admin=True, session_id=row.id,
                           mfa_verified=bool(row.mfa_verified))
    finally:
        db.close()
    if get_config_manager().config.auth.require_totp_for_admins and not user.mfa_verified:
        return None
    return user


def _take_ticket(ticket: str, user: CurrentUser) -> bool:
    with _lock:
        t = _tickets.pop(ticket or "", None)
    return bool(t and t["expires"] >= time.time() and t["username"] == user.username and t["session_id"] == user.session_id)


@router.websocket("/shell/ws")
async def ws_shell(websocket: WebSocket):
    user = _ws_local_admin(websocket)
    if user is None or not shell_enabled() or not _take_ticket(websocket.query_params.get("ticket", ""), user):
        await websocket.close(code=4401)
        return
    with _lock:
        if _shell:
            busy = True
        else:
            busy = False
            _shell.update(user=user.username, started=time.time())
    if busy:
        await websocket.close(code=4409)
        return
    from backend.app import privileged

    try:
        rows = max(5, min(int(websocket.query_params.get("rows", "30")), 200))
        cols = max(20, min(int(websocket.query_params.get("cols", "100")), 400))
        engine = websocket.query_params.get("engine") or None  # 2.10.1: a shell inside one engine container
        if engine is not None and not re.match(r"^[a-z0-9][a-z0-9-]{1,39}$", engine):
            raise ValueError("invalid engine")
        fd, login_pid = privileged.open_console(rows, cols, engine=engine) if engine else privileged.open_console(rows, cols)
    except Exception as exc:  # helper missing, flag removed, a terminal already open ...
        with _lock:
            _shell.clear()
        await websocket.accept()
        await websocket.send_text(json.dumps({"t": "error", "m": str(exc)[:300]}))
        await websocket.close(code=4503)
        return
    await websocket.accept()
    cfg = get_config_manager().config.system_console
    started = time.time()
    last_input = [started]
    reason = ["closed"]
    record_audit(action="system.shell_opened", actor=user.username, severity="WARNING", source_ip="127.0.0.1",
                 resource_type="system", resource_id=str(login_pid), details={"rows": rows, "cols": cols, "engine": engine})
    os.set_blocking(fd, False)
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[bytes | None] = asyncio.Queue()

    def readable() -> None:
        try:
            data = os.read(fd, 65536)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        queue.put_nowait(data or None)
        if not data:
            loop.remove_reader(fd)

    loop.add_reader(fd, readable)

    async def to_browser() -> None:
        while True:
            data = await queue.get()
            if data is None:
                reason[0] = "logout"
                return
            await websocket.send_bytes(data)

    async def to_pty() -> None:
        while True:
            msg = await websocket.receive()
            if msg.get("type") == "websocket.disconnect":
                reason[0] = "browser closed"
                return
            try:
                doc = json.loads(msg.get("text") or "{}")
            except ValueError:
                continue
            if doc.get("t") == "i":
                last_input[0] = time.time()
                data = str(doc.get("d", ""))[:8192].encode("utf-8")
                while data:
                    try:
                        n = os.write(fd, data)
                        data = data[n:]
                    except BlockingIOError:
                        await asyncio.sleep(0.01)
                    except OSError:
                        return
            elif doc.get("t") == "r":
                r, c = int(doc.get("r", rows)), int(doc.get("c", cols))
                if 5 <= r <= 200 and 20 <= c <= 400:
                    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))

    async def watchdog() -> None:
        while True:
            await asyncio.sleep(5)
            now = time.time()
            if now - last_input[0] > cfg.shell_idle_minutes * 60:
                reason[0] = "idle"
                return
            if now - started > cfg.shell_max_minutes * 60:
                reason[0] = "time limit"
                return
            if not shell_enabled():
                reason[0] = "turned off by root"
                return

    tasks = [asyncio.create_task(f()) for f in (to_browser, to_pty, watchdog)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        try:
            loop.remove_reader(fd)
        except Exception:
            pass
        os.close(fd)  # the login and its shell get SIGHUP
        with _lock:
            _shell.clear()
        record_audit(action="system.shell_closed", actor=user.username, severity="WARNING", source_ip="127.0.0.1",
                     resource_type="system", resource_id=str(login_pid),
                     details={"reason": reason[0], "seconds": int(time.time() - started)})
        try:
            await websocket.send_text(json.dumps({"t": "closed", "reason": reason[0]}))
            await websocket.close()
        except Exception:
            pass
