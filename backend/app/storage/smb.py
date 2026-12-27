"""SMB 3.x Storage Driver (Windows File Server / Synology / TrueNAS / Samba) with Atomic Staging.

v2 (C3/C4): implemented natively on the ``smbprotocol`` library instead of shelling out to the
``smbclient`` CLI. The v1 driver built ``-c 'put "<usb file name>" ...'`` command strings, and smbclient
splits those on ``;`` – a file named ``a;!sh -c ...;.jpg`` on the USB stick was command injection.
There is now no command string at all, every path component is validated, the negotiated dialect is
checked against the configured minimum, signing is always required and every uploaded file is read
back from the server and SHA-256 verified before it is accepted.
"""

from __future__ import annotations

import hashlib
import io
import re
import secrets
import time
import uuid
from pathlib import Path
from typing import Any

from backend.app.config import get_config_manager
from backend.app.storage.base import BaseStorageDriver, TransferCancelledError, part_name, receipt_files

_DIALECT_FLOOR = {"SMB2": 0x0202, "SMB3": 0x0300, "SMB3_02": 0x0302, "SMB3_11": 0x0311}
_BAD_COMPONENT = re.compile(r'[\x00-\x1f\x7f\\/:*?"<>|]')
_CHUNK = 4 * 1024 * 1024


def _validate_component(part: str) -> str:
    if not part or part in (".", "..") or _BAD_COMPONENT.search(part) or part != part.rstrip(" ."):
        raise ValueError(f"Unsafe SMB path component: {part!r}")
    if len(part.encode("utf-16-le")) > 510:
        raise ValueError("SMB path component too long")
    return part


class _ReadBackError(OSError):
    """The bytes on the server are not the bytes that were sent: never repeated silently."""


class SmbStorageDriver(BaseStorageDriver):
    def __init__(self, name: str, config: dict[str, Any]):
        super().__init__(name, config)
        self._cache: dict[str, Any] = {}
        self._session = None
        self._client_guid = uuid.uuid4()

    # ------------------------------------------------------------------ helpers
    def _resolve_password(self) -> str:
        secret_key = self.config.get("password_secret_ref", "")
        if secret_key:
            val = get_config_manager().get_secret(secret_key)
            if val:
                return val
        return str(self.config.get("password", ""))

    def _host(self) -> str:
        host = str(self.config.get("host", "")).strip()
        if not host or not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", host):
            raise ValueError("SMB host is required (hostname or IP)")
        return host

    def _share(self) -> str:
        share = str(self.config.get("share", "")).strip().strip("/\\")
        if not share:
            raise ValueError("SMB share is required")
        return _validate_component(share)

    def _parts(self, rel: str) -> list[str]:
        return [_validate_component(p) for p in rel.replace("\\", "/").split("/") if p]

    def _unc(self, rel: str = "") -> str:
        base = self._parts(str(self.config.get("base_subpath", "")))
        parts = base + self._parts(rel)
        return "\\\\" + "\\".join([self._host(), self._share()] + parts)

    def _display(self, unc: str) -> str:
        return "//" + unc.lstrip("\\").replace("\\", "/")

    def _connect(self):
        if self._session is not None:
            return self._session
        import smbclient

        username = str(self.config.get("username", "")).strip()
        domain = str(self.config.get("domain", "")).strip()
        if domain and username and "\\" not in username and "@" not in username:
            username = f"{domain}\\{username}"
        session = smbclient.register_session(
            self._host(),
            username=username or None,
            password=self._resolve_password() or None,
            port=int(self.config.get("port", 445)),
            encrypt=bool(self.config.get("encrypt", True)),
            require_signing=True,
            connection_timeout=int(self.config.get("connection_timeout", 30)),
            connection_cache=self._cache,
            auth_protocol=str(self.config.get("auth_protocol", "negotiate")),
        )
        floor = _DIALECT_FLOOR.get(str(self.config.get("min_protocol", "SMB3")).upper(), 0x0300)
        dialect = int(session.connection.dialect)
        if dialect < floor:
            smbclient.delete_session(self._host(), port=int(self.config.get("port", 445)), connection_cache=self._cache)
            raise OSError(f"Server negotiated SMB dialect 0x{dialect:04x}, below required minimum 0x{floor:04x}")
        self._session = session
        return session

    def _kw(self) -> dict[str, Any]:
        self._connect()
        return {"connection_cache": self._cache}

    def close(self) -> None:
        if self._session is None:
            return
        try:
            import smbclient

            smbclient.reset_connection_cache(connection_cache=self._cache)
        except Exception:
            pass
        self._session = None

    def _with_retry(self, fn, attempts: int = 3):
        """2.17: a dropped connection (server restarted, cable, Wi-Fi) is opened again and the step repeated, as the
        SFTP driver always did. Errors the server itself reports (no space, no permission) are not repeated."""
        from smbprotocol.exceptions import SMBConnectionClosed, SMBResponseException

        last: Exception | None = None
        for attempt in range(attempts):
            try:
                return fn()
            except (TransferCancelledError, ValueError, SMBResponseException):
                raise
            except (SMBConnectionClosed, OSError) as exc:
                # smbclient's file errors are OSErrors with the server's status: the connection is fine
                if getattr(exc, "ntstatus", None) is not None or isinstance(exc, _ReadBackError):
                    raise
                last = exc
                self.close()
                time.sleep(min(2 ** attempt, 8))
        raise OSError(f"SMB operation failed after {attempts} attempts: {last}")

    def free_bytes(self) -> int | None:
        try:
            from smbclient import shutil as smb_shutil

            return int(smb_shutil.disk_usage(self._unc(), **self._kw()).free)
        except Exception:
            return None

    def _makedirs(self, rel: str) -> None:
        import smbclient

        smbclient.makedirs(self._unc(rel), exist_ok=True, **self._kw())

    def _write_and_verify(self, unc: str, src: io.BufferedReader | io.BytesIO, expected_sha256: str, cancel_event=None) -> str:
        import smbclient

        h = hashlib.sha256()
        with smbclient.open_file(unc, mode="wb", **self._kw()) as dst:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise TransferCancelledError("Transfer cancelled during SMB upload")
                buf = src.read(_CHUNK)
                if not buf:
                    break
                dst.write(buf)
                h.update(buf)
        sent = h.hexdigest()
        if expected_sha256 and sent != expected_sha256:
            raise _ReadBackError("Local source changed while uploading (SHA-256 mismatch before read-back)")
        # C4: real end-to-end check: read the bytes back from the server.
        rb = hashlib.sha256()
        with smbclient.open_file(unc, mode="rb", **self._kw()) as back:
            while True:
                buf = back.read(_CHUNK)
                if not buf:
                    break
                rb.update(buf)
        stored = rb.hexdigest()
        if stored != (expected_sha256 or sent):
            raise _ReadBackError(f"SMB read-back SHA-256 mismatch: expected {expected_sha256 or sent}, server has {stored}")
        return stored

    def _remove_quiet(self, unc: str) -> None:
        try:
            import smbclient

            smbclient.remove(unc, **self._kw())
        except Exception:
            pass

    # ------------------------------------------------------------------ API
    def test_connection(self) -> dict[str, Any]:
        try:
            self._makedirs("")
            probe = self._unc(f".kiosk_mav_probe_{secrets.token_hex(6)}.tmp")
            payload = b"Kiosk-MAV SMB3 write verification\n"
            expected = hashlib.sha256(payload).hexdigest()
            try:
                self._write_and_verify(probe, io.BytesIO(payload), expected)
            finally:
                self._remove_quiet(probe)
            dialect = int(self._session.connection.dialect) if self._session else 0
            enc = "encrypted" if self.config.get("encrypt", True) else "signed"
            return {
                "ok": True,
                "message": f"SMB share {self._display(self._unc())} verified (dialect 0x{dialect:04x}, {enc}, read-back SHA-256 OK)",
            }
        except ImportError:
            return {"ok": False, "message": "Python package 'smbprotocol' is not installed"}
        except Exception as exc:
            return {"ok": False, "message": f"SMB error: {exc}"}
        finally:
            self.close()

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        self.transfer_id = transfer_id
        self.final_rel_path = "/".join(self._parts(final_rel_path))
        self.inflight_rel_path = f".inflight_{_validate_component(transfer_id)}"
        self._with_retry(lambda: self._makedirs(self.inflight_rel_path))
        return self._display(self._unc(self.final_rel_path))

    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        import smbclient

        if cancel_event is not None and cancel_event.is_set():
            raise TransferCancelledError("Transfer cancelled before SMB upload")
        parts = self._parts(rel_file_path)
        if not parts:
            raise ValueError("Empty destination file name")
        final_unc = self._unc("/".join([self.inflight_rel_path] + parts))
        part_unc = self._unc(f"{self.inflight_rel_path}/{part_name()}")

        def _do() -> str:
            self._makedirs("/".join([self.inflight_rel_path] + parts[:-1]))
            with local_path.open("rb") as src:
                self._write_and_verify(part_unc, src, expected_sha256, cancel_event)
            st = local_path.stat()
            try:
                smbclient.utime(part_unc, times=(st.st_atime, st.st_mtime), **self._kw())
            except Exception:
                pass  # timestamps are best effort on some NAS firmwares
            smbclient.replace(part_unc, final_unc, **self._kw())
            return self._display(final_unc)

        try:
            return self._with_retry(_do)
        except BaseException:
            self._remove_quiet(part_unc)
            raise

    def commit_session(self, manifest_bytes: bytes | None, extra_files: dict[str, bytes] | None = None) -> str:
        import smbclient

        for name, data in receipt_files(manifest_bytes, extra_files).items():
            target = self._unc(f"{self.inflight_rel_path}/{name}")
            self._write_and_verify(target, io.BytesIO(data), hashlib.sha256(data).hexdigest())
        final_parts = self._parts(self.final_rel_path)
        if len(final_parts) > 1:
            self._makedirs("/".join(final_parts[:-1]))
        final_unc = self._unc(self.final_rel_path)
        try:
            smbclient.stat(final_unc, **self._kw())
            final_unc = f"{final_unc}_{secrets.token_hex(3)}"
        except OSError:
            pass
        smbclient.rename(self._unc(self.inflight_rel_path), final_unc, **self._kw())
        self.close()
        return self._display(final_unc)

    def abort_session(self) -> None:
        if not self.inflight_rel_path:
            return
        try:
            from smbclient import shutil as smb_shutil

            smb_shutil.rmtree(self._unc(self.inflight_rel_path), ignore_errors=True, **self._kw())
        except Exception:
            pass
        finally:
            self.close()
