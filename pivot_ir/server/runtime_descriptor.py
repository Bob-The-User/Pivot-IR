"""Single-instance daemon lock and `0600` `daemon.json` runtime descriptor helpers."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
import uuid
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from pivot_ir.core.config import ensure_private_dir
from pivot_ir.core.errors import DaemonError, SecretStoreError
from pivot_ir.core.models import StrictModel, UtcDateTime

DESCRIPTOR_FILENAME: Final[str] = "daemon.json"
LOCK_FILENAME: Final[str] = "daemon.lock"


def _fsync_dir(dir_path: Path) -> None:
    try:
        dir_fd = os.open(dir_path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


class DaemonDescriptor(StrictModel):
    """Runtime descriptor written to `<runtime_dir>/daemon.json` (`0600`)."""

    pid: int
    host: str
    port: int
    token: str
    cases_dir: str
    started_at: UtcDateTime
    version: str


def _verify_runtime_dir(runtime_dir: Path) -> Path:
    try:
        return ensure_private_dir(runtime_dir)
    except SecretStoreError as exc:
        raise DaemonError(str(exc)) from exc


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError as exc:
        raise DaemonError(
            f"Daemon descriptor PID {pid} belongs to another user or is inaccessible."
        ) from exc
    return True


def read_verified_descriptor(runtime_dir: Path) -> DaemonDescriptor | None:
    """Safely read and validate `<runtime_dir>/daemon.json`, returning `None` if absent/stale."""
    expanded = runtime_dir.expanduser()
    if not expanded.exists() and not expanded.is_symlink():
        return None
    verified_dir = _verify_runtime_dir(expanded)

    daemon_path = verified_dir / DESCRIPTOR_FILENAME
    if not daemon_path.exists() and not daemon_path.is_symlink():
        return None

    try:
        st = os.lstat(daemon_path)
    except OSError as exc:
        raise DaemonError(f"Cannot inspect daemon descriptor {daemon_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise DaemonError(f"Daemon descriptor cannot be a symlink: {daemon_path}")
    if not stat.S_ISREG(st.st_mode):
        raise DaemonError(f"Daemon descriptor is not a regular file: {daemon_path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise DaemonError(
            f"Daemon descriptor {daemon_path} owned by UID {st.st_uid}, expected {os.getuid()}."
        )
    if (st.st_mode & 0o077) != 0:
        mode_oct = oct(stat.S_IMODE(st.st_mode))
        raise DaemonError(
            f"Daemon descriptor {daemon_path} has insecure permissions {mode_oct}; expected 0o600."
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(daemon_path, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as exc:
        raise DaemonError(f"Failed reading daemon descriptor {daemon_path}: {exc}") from exc

    try:
        parsed = json.loads(raw)
        desc = DaemonDescriptor.model_validate(parsed)
    except (json.JSONDecodeError, ValidationError) as exc:
        raise DaemonError(f"Malformed daemon descriptor {daemon_path}: {exc}") from exc

    if not _is_pid_alive(desc.pid):
        return None
    return desc


class DaemonRuntimeLock:
    """Exclusive non-blocking `flock` lock and atomic `0600` descriptor manager."""

    def __init__(self, runtime_dir: Path) -> None:
        self._runtime_dir = runtime_dir.expanduser()
        self._verified_dir: Path | None = None
        self._lock_fd: int | None = None
        self._descriptor_written = False

    @property
    def descriptor_path(self) -> Path:
        """Return the path to `daemon.json` inside the runtime directory."""
        base = self._verified_dir or self._runtime_dir
        return base / DESCRIPTOR_FILENAME

    def acquire(self) -> Path:
        """Ensure `0700` runtime dir and acquire exclusive non-blocking `daemon.lock`."""
        verified = _verify_runtime_dir(self._runtime_dir)
        lock_path = verified / LOCK_FILENAME
        if lock_path.is_symlink():
            raise DaemonError(f"Daemon lock file cannot be a symlink: {lock_path}")

        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise DaemonError(f"Failed opening daemon lock {lock_path}: {exc}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise DaemonError(f"Daemon lock is not a regular file: {lock_path}")
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise DaemonError(
                    f"Daemon lock {lock_path} owned by UID {st.st_uid}, expected {os.getuid()}."
                )
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if exc.errno in {errno.EACCES, errno.EAGAIN}:
                raise DaemonError(
                    f"Another Pivot-IR daemon is already running for runtime dir {verified}."
                ) from exc
            raise DaemonError(f"Failed locking {lock_path}: {exc}") from exc
        except Exception:
            os.close(fd)
            raise

        self._verified_dir = verified
        self._lock_fd = fd
        return verified

    def write_descriptor(self, descriptor: DaemonDescriptor) -> Path:
        """Atomically write `daemon.json` with strict `0600` owner-only permissions."""
        if self._lock_fd is None or self._verified_dir is None:
            raise DaemonError("DaemonRuntimeLock.acquire() must be called before write_descriptor.")

        target = self._verified_dir / DESCRIPTOR_FILENAME
        if target.is_symlink():
            raise DaemonError(f"Refusing to overwrite symlink daemon descriptor: {target}")

        payload = (descriptor.model_dump_json(indent=2) + "\n").encode("utf-8")
        tmp_path = self._verified_dir / f".{DESCRIPTOR_FILENAME}.tmp.{uuid.uuid4().hex}"
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
            _fsync_dir(self._verified_dir)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

        self._descriptor_written = True
        return target

    def release(self) -> None:
        """Remove `daemon.json` (if written by this instance) and release `daemon.lock`."""
        if self._descriptor_written and self._verified_dir is not None:
            desc_path = self._verified_dir / DESCRIPTOR_FILENAME
            try:
                if desc_path.exists() and not desc_path.is_symlink():
                    desc_path.unlink()
                    _fsync_dir(self._verified_dir)
            except OSError:
                pass
            self._descriptor_written = False

        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None
