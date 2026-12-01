"""SFTP / SSH Storage Driver (Linux NAS / TrueNAS / Archive Server) with Atomic Staging & Rollback."""

from __future__ import annotations

import hashlib
import posixpath
import secrets
import stat
from pathlib import Path
from typing import Any

import paramiko

from backend.app.config import get_config_manager
from backend.app.storage.base import BaseStorageDriver, TransferCancelledError


class SftpStorageDriver(BaseStorageDriver):
    """Bit-exact SFTP storage driver supporting SSH keys, password auth, and atomic rename/rollback."""

    def _resolve_secret(self, key_field: str, plain_field: str) -> str:
        ref = self.config.get(key_field, "")
        if ref:
            val = get_config_manager().get_secret(ref)
            if val:
                return val
        return str(self.config.get(plain_field, ""))

    def _connect(self) -> tuple[paramiko.SSHClient, paramiko.SFTPClient]:
        host = str(self.config.get("host", "")).strip()
        port = int(self.config.get("port", 22))
        username = str(self.config.get("username", "")).strip()
        key_path = str(self.config.get("private_key_path", "")).strip()
        password = self._resolve_secret("password_secret_ref", "password")

        if not host or not username:
            raise ValueError("SFTP host and username are required")

        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        connect_kwargs: dict[str, Any] = {
            "hostname": host,
            "port": port,
            "username": username,
            "timeout": 20,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if key_path:
            connect_kwargs["key_filename"] = key_path
        if password:
            connect_kwargs["password"] = password

        ssh.connect(**connect_kwargs)
        sftp = ssh.open_sftp()
        return ssh, sftp

    def _base_path(self) -> str:
        return str(self.config.get("base_path", "/archive/staging")).rstrip("/") or "/"

    def _mkdir_p(self, sftp: paramiko.SFTPClient, remote_dir: str) -> None:
        parts = [p for p in remote_dir.split("/") if p]
        cur = "/" if remote_dir.startswith("/") else ""
        for p in parts:
            cur = posixpath.join(cur, p)
            try:
                sftp.stat(cur)
            except FileNotFoundError:
                sftp.mkdir(cur)

    def _rmtree(self, sftp: paramiko.SFTPClient, remote_dir: str) -> None:
        try:
            entries = sftp.listdir_attr(remote_dir)
        except FileNotFoundError:
            return
        for entry in entries:
            child = posixpath.join(remote_dir, entry.filename)
            if stat.S_ISDIR(entry.st_mode):
                self._rmtree(sftp, child)
            else:
                sftp.remove(child)
        sftp.rmdir(remote_dir)

    def test_connection(self) -> dict[str, Any]:
        ssh = sftp = None
        try:
            ssh, sftp = self._connect()
            base = self._base_path()
            self._mkdir_p(sftp, base)
            probe = posixpath.join(base, f".kiosk_mav_probe_{secrets.token_hex(6)}.tmp")
            payload = b"Kiosk-MAV SFTP write verification\n"
            expected = hashlib.sha256(payload).hexdigest()
            with sftp.open(probe, "wb") as f:
                f.write(payload)
            with sftp.open(probe, "rb") as f:
                actual = hashlib.sha256(f.read()).hexdigest()
            sftp.remove(probe)
            if actual != expected:
                return {"ok": False, "message": "SFTP read-back SHA-256 verification failed"}
            return {
                "ok": True,
                "message": f"SFTP {self.config.get('host')}:{base} verified (read/write + SHA-256 OK)",
            }
        except Exception as exc:
            return {"ok": False, "message": f"SFTP connection failed: {exc}"}
        finally:
            if sftp:
                sftp.close()
            if ssh:
                ssh.close()

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        self.transfer_id = transfer_id
        self.final_rel_path = final_rel_path.strip("/")
        self.inflight_rel_path = f".inflight_{transfer_id}"
        ssh, sftp = self._connect()
        try:
            inflight_dir = posixpath.join(self._base_path(), self.inflight_rel_path)
            self._mkdir_p(sftp, inflight_dir)
            return posixpath.join(self._base_path(), self.final_rel_path)
        finally:
            sftp.close()
            ssh.close()

    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        clean_rel = "/".join(p for p in rel_file_path.replace("\\", "/").split("/") if p and p not in (".", ".."))
        remote_target = posixpath.join(self._base_path(), self.inflight_rel_path, clean_rel)
        remote_part = remote_target + ".kpart"
        ssh, sftp = self._connect()
        try:
            self._mkdir_p(sftp, posixpath.dirname(remote_target))
            h = hashlib.sha256()
            with local_path.open("rb") as src, sftp.open(remote_part, "wb") as dst:
                dst.set_pipelined(True)
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        dst.close()
                        try:
                            sftp.remove(remote_part)
                        except Exception:
                            pass
                        raise TransferCancelledError("Transfer cancelled during SFTP upload")
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
                    h.update(chunk)
            if expected_sha256 and h.hexdigest() != expected_sha256:
                sftp.remove(remote_part)
                raise IOError(f"SFTP transfer checksum mismatch for {rel_file_path}")
            st = local_path.stat()
            sftp.utime(remote_part, (st.st_atime, st.st_mtime))
            sftp.posix_rename(remote_part, remote_target)
            return remote_target
        finally:
            sftp.close()
            ssh.close()

    def commit_session(self, manifest_bytes: bytes) -> str:
        ssh, sftp = self._connect()
        try:
            inflight_dir = posixpath.join(self._base_path(), self.inflight_rel_path)
            manifest_path = posixpath.join(inflight_dir, "_SCAN_MANIFEST.json")
            with sftp.open(manifest_path, "wb") as f:
                f.write(manifest_bytes)
            final_dir = posixpath.join(self._base_path(), self.final_rel_path)
            self._mkdir_p(sftp, posixpath.dirname(final_dir))
            sftp.posix_rename(inflight_dir, final_dir)
            return final_dir
        finally:
            sftp.close()
            ssh.close()

    def abort_session(self) -> None:
        if not self.inflight_rel_path:
            return
        ssh = sftp = None
        try:
            ssh, sftp = self._connect()
            inflight_dir = posixpath.join(self._base_path(), self.inflight_rel_path)
            self._rmtree(sftp, inflight_dir)
        except Exception:
            pass
        finally:
            if sftp:
                sftp.close()
            if ssh:
                ssh.close()
