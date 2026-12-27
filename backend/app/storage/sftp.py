"""SFTP / SSH Storage Driver (Linux NAS / TrueNAS / Archive Server) with Atomic Staging & Rollback.

v2:
* C5 – the server host key is pinned (``host_key_fingerprint`` = ``SHA256:<base64>``). Unknown or changed
  keys are rejected; v1 used AutoAddPolicy, i.e. any machine-in-the-middle was trusted.
  The connection test reports the presented fingerprint so the administrator can pin it.
* C4 – every uploaded file is read back from the server and its SHA-256 compared with the hash taken
  while reading the USB stick (v1 hashed the bytes it was *sending*, which proves nothing).
* I12 – one SSH connection per transfer session (not per file), with a bounded reconnect-and-retry.
"""

from __future__ import annotations

import base64
import hashlib
import posixpath
import secrets
import stat
import time
from pathlib import Path
from typing import Any

import paramiko

from backend.app.config import get_config_manager
from backend.app.storage.base import BaseStorageDriver, TransferCancelledError, part_name, receipt_files

_CHUNK = 1024 * 1024


def key_fingerprint(key: paramiko.PKey) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")


class HostKeyMismatch(paramiko.SSHException):
    def __init__(self, presented: str, key_type: str, expected: str):
        self.presented = presented
        self.key_type = key_type
        super().__init__(
            f"SSH host key not trusted: server presented {key_type} {presented}"
            + (f" but {expected} is pinned" if expected else " and no host_key_fingerprint is pinned")
        )


class _PinnedFingerprintPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected: str):
        self.expected = expected.strip().rstrip("=")

    def missing_host_key(self, client, hostname, key):
        presented = key_fingerprint(key)
        if self.expected and secrets.compare_digest(presented, self.expected):
            return
        raise HostKeyMismatch(presented, key.get_name(), self.expected)


class SftpStorageDriver(BaseStorageDriver):
    def __init__(self, name: str, config: dict[str, Any]):
        super().__init__(name, config)
        self._ssh: paramiko.SSHClient | None = None
        self._sftp: paramiko.SFTPClient | None = None

    def _resolve_secret(self, key_field: str, plain_field: str) -> str:
        ref = self.config.get(key_field, "")
        if ref:
            val = get_config_manager().get_secret(ref)
            if val:
                return val
        return str(self.config.get(plain_field, ""))

    def _open(self) -> paramiko.SFTPClient:
        if self._sftp is not None and self._ssh is not None:
            transport = self._ssh.get_transport()
            if transport is not None and transport.is_active():
                return self._sftp
            self.close()

        host = str(self.config.get("host", "")).strip()
        port = int(self.config.get("port", 22))
        username = str(self.config.get("username", "")).strip()
        key_path = str(self.config.get("private_key_path", "")).strip()
        password = self._resolve_secret("password_secret_ref", "password")
        if not host or not username:
            raise ValueError("SFTP host and username are required")

        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(_PinnedFingerprintPolicy(str(self.config.get("host_key_fingerprint", ""))))
        kwargs: dict[str, Any] = {
            "hostname": host,
            "port": port,
            "username": username,
            "timeout": 20,
            "banner_timeout": 20,
            "auth_timeout": 20,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if key_path:
            kwargs["key_filename"] = key_path
            passphrase = self._resolve_secret("key_passphrase_secret_ref", "key_passphrase")
            if passphrase:
                kwargs["passphrase"] = passphrase
        if password:
            kwargs["password"] = password
        ssh.connect(**kwargs)
        transport = ssh.get_transport()
        if transport is not None:
            transport.set_keepalive(30)
        self._ssh = ssh
        self._sftp = ssh.open_sftp()
        return self._sftp

    def close(self) -> None:
        for obj in (self._sftp, self._ssh):
            try:
                if obj is not None:
                    obj.close()
            except Exception:
                pass
        self._sftp = None
        self._ssh = None

    def _with_retry(self, fn, attempts: int = 3):
        last: Exception | None = None
        for attempt in range(attempts):
            try:
                return fn(self._open())
            except (TransferCancelledError, HostKeyMismatch, ValueError):
                raise
            except (paramiko.SSHException, EOFError, OSError) as exc:
                last = exc
                self.close()
                time.sleep(min(2 ** attempt, 8))
        raise OSError(f"SFTP operation failed after {attempts} attempts: {last}")

    def _base_path(self) -> str:
        return str(self.config.get("base_path", "/archive/staging")).rstrip("/") or "/"

    @staticmethod
    def _clean_rel(rel: str) -> str:
        parts = [p for p in rel.replace("\\", "/").split("/") if p]
        for p in parts:
            if p in (".", "..") or "\x00" in p:
                raise ValueError(f"Unsafe SFTP path component: {p!r}")
        return "/".join(parts)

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
            if stat.S_ISDIR(entry.st_mode or 0):
                self._rmtree(sftp, child)
            else:
                sftp.remove(child)
        sftp.rmdir(remote_dir)

    @staticmethod
    def _remote_sha256(sftp: paramiko.SFTPClient, path: str) -> str:
        h = hashlib.sha256()
        with sftp.open(path, "rb") as f:
            f.prefetch()
            while True:
                buf = f.read(_CHUNK)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()

    def test_connection(self) -> dict[str, Any]:
        try:
            sftp = self._open()
            base = self._base_path()
            self._mkdir_p(sftp, base)
            probe = posixpath.join(base, f".kiosk_mav_probe_{secrets.token_hex(6)}.tmp")
            payload = b"Kiosk-MAV SFTP write verification\n"
            with sftp.open(probe, "wb") as f:
                f.write(payload)
            actual = self._remote_sha256(sftp, probe)
            sftp.remove(probe)
            if actual != hashlib.sha256(payload).hexdigest():
                return {"ok": False, "message": "SFTP read-back SHA-256 verification failed"}
            return {"ok": True, "message": f"SFTP {self.config.get('host')}:{base} verified (pinned host key, read-back SHA-256 OK)"}
        except HostKeyMismatch as exc:
            return {
                "ok": False,
                "message": str(exc),
                "presented_host_key_fingerprint": exc.presented,
                "presented_host_key_type": exc.key_type,
                "action": "Verify this fingerprint out-of-band with the server owner, then save it as host_key_fingerprint",
            }
        except Exception as exc:
            return {"ok": False, "message": f"SFTP connection failed: {exc}"}
        finally:
            self.close()

    def begin_session(self, transfer_id: str, final_rel_path: str) -> str:
        self.transfer_id = transfer_id
        self.final_rel_path = self._clean_rel(final_rel_path)
        self.inflight_rel_path = f".inflight_{self._clean_rel(transfer_id)}"
        inflight_dir = posixpath.join(self._base_path(), self.inflight_rel_path)
        self._with_retry(lambda sftp: self._mkdir_p(sftp, inflight_dir))
        return posixpath.join(self._base_path(), self.final_rel_path)

    def free_bytes(self) -> int | None:
        """OpenSSH's statvfs extension (paramiko has no public call for it); other servers simply do not answer."""
        try:
            kind, msg = self._open()._request(200, "statvfs@openssh.com", self._base_path())  # type: ignore[attr-defined]
            if kind != 201:
                return None
            _bsize, frsize, _blocks, _bfree, bavail = (msg.get_int64() for _ in range(5))
            return frsize * bavail
        except Exception:
            return None

    def upload_file(self, local_path: Path, rel_file_path: str, expected_sha256: str = "", cancel_event=None) -> str:
        clean_rel = self._clean_rel(rel_file_path)
        remote_target = posixpath.join(self._base_path(), self.inflight_rel_path, clean_rel)
        remote_part = posixpath.join(self._base_path(), self.inflight_rel_path, part_name())

        def _do(sftp: paramiko.SFTPClient) -> str:
            self._mkdir_p(sftp, posixpath.dirname(remote_target))
            h = hashlib.sha256()
            try:
                with local_path.open("rb") as src, sftp.open(remote_part, "wb") as dst:
                    dst.set_pipelined(True)
                    while True:
                        if cancel_event is not None and cancel_event.is_set():
                            raise TransferCancelledError("Transfer cancelled during SFTP upload")
                        chunk = src.read(_CHUNK)
                        if not chunk:
                            break
                        dst.write(chunk)
                        h.update(chunk)
                if expected_sha256 and h.hexdigest() != expected_sha256:
                    raise OSError(f"Scratch copy changed before upload for {rel_file_path}")
                stored = self._remote_sha256(sftp, remote_part)
                if stored != (expected_sha256 or h.hexdigest()):
                    raise OSError(f"SFTP read-back SHA-256 mismatch for {rel_file_path}: server has {stored}")
                st = local_path.stat()
                sftp.utime(remote_part, (st.st_atime, st.st_mtime))
                sftp.posix_rename(remote_part, remote_target)
                return remote_target
            except BaseException:
                try:
                    sftp.remove(remote_part)
                except Exception:
                    pass
                raise

        return self._with_retry(_do)

    def commit_session(self, manifest_bytes: bytes | None, extra_files: dict[str, bytes] | None = None) -> str:
        inflight_dir = posixpath.join(self._base_path(), self.inflight_rel_path)
        final_dir = posixpath.join(self._base_path(), self.final_rel_path)

        def _do(sftp: paramiko.SFTPClient) -> str:
            for name, data in receipt_files(manifest_bytes, extra_files).items():
                path = posixpath.join(inflight_dir, name)
                with sftp.open(path, "wb") as f:
                    f.write(data)
                if self._remote_sha256(sftp, path) != hashlib.sha256(data).hexdigest():
                    raise OSError(f"SFTP read-back mismatch for {name}")
            self._mkdir_p(sftp, posixpath.dirname(final_dir))
            target = final_dir
            try:
                sftp.stat(target)
                target = f"{final_dir}_{secrets.token_hex(3)}"
            except FileNotFoundError:
                pass
            sftp.posix_rename(inflight_dir, target)
            return target

        try:
            return self._with_retry(_do)
        finally:
            self.close()

    def abort_session(self) -> None:
        if not self.inflight_rel_path:
            return
        inflight_dir = posixpath.join(self._base_path(), self.inflight_rel_path)
        try:
            self._with_retry(lambda sftp: self._rmtree(sftp, inflight_dir), attempts=2)
        except Exception:
            pass
        finally:
            self.close()
