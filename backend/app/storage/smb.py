"""SMBv3 Storage Driver (Windows File Server / Synology / TrueNAS / Samba) with Atomic Staging."""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from backend.app.config import get_config_manager
from backend.app.storage.base import BaseStorageDriver


class SmbStorageDriver(BaseStorageDriver):
    """Connects to Windows Server / NAS SMBv3 shares using smbclient (no root required)
    with credentials passed via an ephemeral 0600 auth file.
    """

    def _resolve_password(self) -> str:
        secret_key = self.config.get("password_secret_ref", "")
        if secret_key:
            val = get_config_manager().get_secret(secret_key)
            if val:
                return val
        return str(self.config.get("password", ""))

    def _service_unc(self) -> str:
        host = str(self.config.get("host", "")).strip()
        share = str(self.config.get("share", "")).strip().strip("/\\")
        if not host or not share:
            raise ValueError("SMB host and share are required")
        return f"//{host}/{share}"

    def _base_subpath(self) -> str:
        return str(self.config.get("base_subpath", "")).strip().strip("/\\")

    def _make_auth_file(self) -> Path:
        username = str(self.config.get("username", "")).strip()
        password = self._resolve_password()
        domain = str(self.config.get("domain", "")).strip()
        fd, path = tempfile.mkstemp(prefix="kiosk_smb_auth_")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"username = {username}\n")
            handle.write(f"password = {password}\n")
            if domain:
                handle.write(f"domain = {domain}\n")
        return Path(path)

    def _run_smb(self, commands: str, timeout: int = 300) -> subprocess.CompletedProcess:
        smbclient = shutil.which("smbclient")
        if not smbclient:
            raise FileNotFoundError("smbclient is not installed (install smbclient / cifs-utils)")
        auth_file = self._make_auth_file()
        try:
            min_proto = str(self.config.get("min_protocol", "SMB3"))
            cmd = [
                smbclient,
                self._service_unc(),
                "-A", str(auth_file),
                "-m", min_proto,
                "-c", commands,
            ]
            if self.config.get("encrypt", True):
                cmd.insert(2, "-e")
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=False)
        finally:
            auth_file.unlink(missing_ok=True)

    def _mkdir_p_commands(self, rel_path: str) -> list[str]:
        parts = [p for p in rel_path.replace("\\", "/").split("/") if p and p not in (".", "..")]
        cmds: list[str] = []
        acc: list[str] = []
        for p in parts:
            acc.append(p)
            full = "\\".join(acc)
            cmds.append(f'mkdir "{full}"')
        return cmds

    def _full_smb_path(self, rel: str) -> str:
        base = self._base_subpath()
        parts = [p for p in f"{base}/{rel}".replace("\\", "/").split("/") if p and p not in (".", "..")]
        return "\\".join(parts)

    def test_connection(self) -> dict[str, Any]:
        try:
            probe_name = f".kiosk_mav_probe_{secrets.token_hex(6)}.tmp"
            payload = b"Kiosk-MAV SMBv3 write verification\n"
            expected = hashlib.sha256(payload).hexdigest()

            fd1, local_up = tempfile.mkstemp(prefix="smb_up_")
            fd2, local_down = tempfile.mkstemp(prefix="smb_down_")
            os.close(fd2)
            try:
                with os.fdopen(fd1, "wb") as f:
                    f.write(payload)
                remote_dir = self._full_smb_path("")
                remote_file = self._full_smb_path(probe_name)
                cmds = self._mkdir_p_commands(remote_dir) + [
                    f'put "{local_up}" "{remote_file}"',
                    f'get "{remote_file}" "{local_down}"',
                    f'del "{remote_file}"',
                ]
                proc = self._run_smb("; ".join(cmds), timeout=30)
                if proc.returncode != 0:
                    err = (proc.stderr or proc.stdout or "").strip()
                    return {"ok": False, "message": f"SMB test failed: {err[:300]}"}
                actual = hashlib.sha256(Path(local_down).read_bytes()).hexdigest()
                if actual != expected:
                    return {"ok": False, "message": "SMB read-back SHA-256 verification failed"}
                return {
                    "ok": True,
                    "message": f"SMBv3 share {self._service_unc()} verified (read/write + SHA-256 OK)",
                }
            finally:
                Path(local_up).unlink(missing_ok=True)
                Path(local_down).unlink(missing_ok=True)
        except Exception as exc:
            return {"ok": False, "message": f"SMB error: {exc}"}

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        self.transfer_id = transfer_id
        self.final_rel_path = final_rel_path.strip("/")
        self.inflight_rel_path = f".inflight_{transfer_id}"
        inflight_smb = self._full_smb_path(self.inflight_rel_path)
        cmds = self._mkdir_p_commands(inflight_smb)
        proc = self._run_smb("; ".join(cmds), timeout=60)
        if proc.returncode != 0:
            raise IOError(f"SMB begin_session failed: {(proc.stderr or proc.stdout)[:300]}")
        return f"{self._service_unc()}/{self._full_smb_path(self.final_rel_path).replace(chr(92), '/')}"

    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        if cancel_event is not None and cancel_event.is_set():
            from backend.app.storage.base import TransferCancelledError
            raise TransferCancelledError("Transfer cancelled before SMB upload")
        clean_rel = "/".join(p for p in rel_file_path.replace("\\", "/").split("/") if p and p not in (".", ".."))
        remote_full = self._full_smb_path(f"{self.inflight_rel_path}/{clean_rel}")
        remote_parent = "\\".join(remote_full.split("\\")[:-1])
        cmds = self._mkdir_p_commands(remote_parent) + [f'put "{local_path}" "{remote_full}"']
        # Scale timeout generously for huge video files (minimum 300s, +1s per 5MB)
        size_mb = local_path.stat().st_size / (1024 * 1024)
        timeout = max(300, int(size_mb / 5) + 300)
        proc = self._run_smb("; ".join(cmds), timeout=timeout)
        if proc.returncode != 0:
            raise IOError(f"SMB upload failed for {rel_file_path}: {(proc.stderr or proc.stdout)[:300]}")
        return f"{self._service_unc()}/{remote_full.replace(chr(92), '/')}"

    def commit_session(self, manifest_bytes: bytes) -> str:
        fd, tmp_manifest = tempfile.mkstemp(prefix="kiosk_manifest_")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(manifest_bytes)
            inflight_smb = self._full_smb_path(self.inflight_rel_path)
            manifest_smb = f"{inflight_smb}\\_SCAN_MANIFEST.json"
            final_smb = self._full_smb_path(self.final_rel_path)
            final_parent = "\\".join(final_smb.split("\\")[:-1])
            cmds = (
                self._mkdir_p_commands(final_parent)
                + [
                    f'put "{tmp_manifest}" "{manifest_smb}"',
                    f'rename "{inflight_smb}" "{final_smb}"',
                ]
            )
            proc = self._run_smb("; ".join(cmds), timeout=120)
            if proc.returncode != 0:
                raise IOError(f"SMB commit_session failed: {(proc.stderr or proc.stdout)[:300]}")
            return f"{self._service_unc()}/{final_smb.replace(chr(92), '/')}"
        finally:
            Path(tmp_manifest).unlink(missing_ok=True)

    def abort_session(self) -> None:
        if not self.inflight_rel_path:
            return
        inflight_smb = self._full_smb_path(self.inflight_rel_path)
        try:
            self._run_smb(f'deltree "{inflight_smb}"', timeout=120)
        except Exception:
            pass
