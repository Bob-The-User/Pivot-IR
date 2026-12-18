"""Isolated credential storage (`keyring` + Argon2id/AES-GCM vault) and TTY/FD secret input."""

from __future__ import annotations

import base64
import getpass
import json
import os
import re
import stat
import sys
import uuid
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Final

import keyring
import keyring.backends.fail
import keyring.backends.null
import keyring.errors
from argon2.exceptions import HashingError
from argon2.low_level import ARGON2_VERSION, Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pivot_ir.core.config import GlobalConfig, ensure_private_dir
from pivot_ir.core.errors import SecretStoreError, VaultDecryptionError, VaultLockedError
from pivot_ir.core.protocols import SecretStore

_SECRET_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_KEYRING_SERVICE: Final[str] = "pivot-ir"
_KEYRING_INDEX_KEY: Final[str] = "__pivot_ir_index__"
_VAULT_AAD: Final[bytes] = b"pivot-ir-vault-v1"
_ARGON2_TIME_COST: Final[int] = 3
_ARGON2_MEMORY_COST: Final[int] = 65536
_ARGON2_PARALLELISM: Final[int] = 4
_ARGON2_HASH_LEN: Final[int] = 32

_BACKEND_REGISTRY: dict[str, Callable[[GlobalConfig], SecretStore]] = {}


def validate_secret_name(name: str) -> str:
    """Validate a secret name against strict identifier rules."""
    if name == _KEYRING_INDEX_KEY or not _SECRET_NAME_RE.fullmatch(name):
        raise SecretStoreError(
            f"Invalid secret name {name!r}; expected [A-Za-z0-9][A-Za-z0-9._-]{{0,127}}."
        )
    return name


def register_secret_backend(
    name: str,
    factory: Callable[[GlobalConfig], SecretStore],
) -> None:
    """Register a custom named `SecretStore` backend factory."""
    clean = name.strip().lower()
    if not clean:
        raise SecretStoreError("Secret backend name cannot be empty.")
    _BACKEND_REGISTRY[clean] = factory


def _read_all_from_fd(fd: int) -> bytes:
    if fd < 0:
        raise SecretStoreError(f"File descriptor must be >= 0, got {fd}.")
    chunks: list[bytes] = []
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError as exc:
        raise SecretStoreError(f"Failed reading from file descriptor {fd}: {exc}") from exc
    return b"".join(chunks)


def resolve_vault_passphrase(*, confirm: bool = False) -> bytes:
    """Resolve the vault passphrase strictly via `PIVOT_VAULT_PASSPHRASE_FD` or TTY prompt."""
    fd_raw = os.environ.get("PIVOT_VAULT_PASSPHRASE_FD")
    if fd_raw is not None and fd_raw != "":
        try:
            fd = int(fd_raw)
        except ValueError as exc:
            raise SecretStoreError(
                f"Invalid PIVOT_VAULT_PASSPHRASE_FD value: {fd_raw!r}"
            ) from exc
        raw_bytes = _read_all_from_fd(fd).rstrip(b"\r\n")
        if not raw_bytes:
            raise VaultLockedError("Vault passphrase read from PIVOT_VAULT_PASSPHRASE_FD is empty.")
        return raw_bytes

    if sys.stdin.isatty():
        first = getpass.getpass("Pivot-IR vault passphrase: ")
        if not first:
            raise VaultLockedError("Vault passphrase cannot be empty.")
        if confirm:
            second = getpass.getpass("Confirm Pivot-IR vault passphrase: ")
            if first != second:
                raise SecretStoreError("Vault passphrases do not match.")
        return first.encode("utf-8")

    raise VaultLockedError(
        "Vault is locked in non-interactive mode; provide passphrase via PIVOT_VAULT_PASSPHRASE_FD."
    )


def read_secret_value(*, value_fd: int | None = None, prompt: str = "Secret value: ") -> str:
    """Read a secret value from `--value-fd`, piped stdin, or interactive TTY prompt."""
    if value_fd is not None:
        raw_bytes = _read_all_from_fd(value_fd)
        try:
            val = raw_bytes.decode("utf-8").rstrip("\r\n")
        except UnicodeDecodeError as exc:
            raise SecretStoreError(f"Secret value from FD {value_fd} is not valid UTF-8.") from exc
        if not val:
            raise SecretStoreError("Secret value cannot be empty.")
        return val

    if not sys.stdin.isatty():
        val = sys.stdin.read().rstrip("\r\n")
        if not val:
            raise SecretStoreError("Secret value from stdin cannot be empty.")
        return val

    val = getpass.getpass(prompt)
    if not val:
        raise SecretStoreError("Secret value cannot be empty.")
    return val


def redact_secrets(text: str, secret_values: Iterable[str]) -> str:
    """Replace any non-empty secret values present in `text` with `[REDACTED]`."""
    result = text
    for secret in sorted({s for s in secret_values if s}, key=len, reverse=True):
        result = result.replace(secret, "[REDACTED]")
    return result


class KeyringSecretStore:
    """OS Keyring implementation of `SecretStore`."""

    def __init__(self, service_name: str = _KEYRING_SERVICE) -> None:
        self._service_name = service_name
        self._ensure_available()

    @property
    def backend_name(self) -> str:
        """Return `'keyring'`."""
        return "keyring"

    def _ensure_available(self) -> None:
        try:
            backend = keyring.get_keyring()
        except keyring.errors.KeyringError as exc:
            raise SecretStoreError(f"OS keyring unavailable: {exc}") from exc
        if isinstance(backend, (keyring.backends.fail.Keyring, keyring.backends.null.Keyring)):
            raise SecretStoreError("No functional OS keyring backend is configured.")

    def _load_index(self) -> list[str]:
        try:
            raw = keyring.get_password(self._service_name, _KEYRING_INDEX_KEY)
        except keyring.errors.KeyringError as exc:
            raise SecretStoreError(f"Keyring index read failed: {exc}") from exc
        if not raw:
            return []
        try:
            names = json.loads(raw)
        except json.JSONDecodeError:
            return []
        return sorted({str(n) for n in names}) if isinstance(names, list) else []

    def _save_index(self, names: list[str]) -> None:
        try:
            keyring.set_password(
                self._service_name,
                _KEYRING_INDEX_KEY,
                json.dumps(sorted(set(names))),
            )
        except keyring.errors.KeyringError as exc:
            raise SecretStoreError(f"Keyring index write failed: {exc}") from exc

    def set_secret(self, name: str, value: str) -> None:
        clean = validate_secret_name(name)
        if not value:
            raise SecretStoreError("Secret value cannot be empty.")
        try:
            keyring.set_password(self._service_name, clean, value)
        except keyring.errors.KeyringError as exc:
            raise SecretStoreError(f"Failed storing secret in OS keyring: {exc}") from exc
        names = self._load_index()
        if clean not in names:
            names.append(clean)
            self._save_index(names)

    def get_secret(self, name: str) -> str | None:
        clean = validate_secret_name(name)
        try:
            return keyring.get_password(self._service_name, clean)
        except keyring.errors.KeyringError as exc:
            raise SecretStoreError(f"Failed reading secret from OS keyring: {exc}") from exc

    def delete_secret(self, name: str) -> bool:
        clean = validate_secret_name(name)
        existed = True
        try:
            keyring.delete_password(self._service_name, clean)
        except keyring.errors.PasswordDeleteError:
            existed = False
        except keyring.errors.KeyringError as exc:
            raise SecretStoreError(f"Failed deleting secret from OS keyring: {exc}") from exc
        names = self._load_index()
        if clean in names:
            names = [n for n in names if n != clean]
            self._save_index(names)
        return existed

    def list_secrets(self) -> list[str]:
        return self._load_index()


class EncryptedVaultSecretStore:
    """Argon2id + AES-256-GCM local encrypted vault implementation of `SecretStore`."""

    def __init__(self, vault_path: Path) -> None:
        self._vault_path = vault_path.expanduser()
        self._cached_passphrase: bytes | None = None

    @property
    def backend_name(self) -> str:
        """Return `'vault'`."""
        return "vault"

    @property
    def vault_path(self) -> Path:
        """Return the resolved path to `vault.enc`."""
        return self._vault_path

    def _get_passphrase(self, *, confirm: bool = False) -> bytes:
        if self._cached_passphrase is None:
            self._cached_passphrase = resolve_vault_passphrase(confirm=confirm)
        return self._cached_passphrase

    def _derive_key(
        self,
        passphrase: bytes,
        salt: bytes,
        *,
        time_cost: int = _ARGON2_TIME_COST,
        memory_cost: int = _ARGON2_MEMORY_COST,
        parallelism: int = _ARGON2_PARALLELISM,
        hash_len: int = _ARGON2_HASH_LEN,
    ) -> bytes:
        return hash_secret_raw(
            secret=passphrase,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
            type=Type.ID,
            version=ARGON2_VERSION,
        )

    def _verify_existing_vault_perms(self) -> None:
        st = os.lstat(self._vault_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SecretStoreError(
                f"Vault path must be a regular non-symlink file: {self._vault_path}"
            )
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise SecretStoreError(f"Vault file owned by unexpected UID {st.st_uid}.")
        if (st.st_mode & 0o077) != 0:
            raise SecretStoreError(
                f"Vault file {self._vault_path} has insecure permissions "
                f"{oct(stat.S_IMODE(st.st_mode))}; expected 0o600."
            )

    def _load(self) -> tuple[dict[str, str], bytes]:
        if not self._vault_path.exists() and not self._vault_path.is_symlink():
            return {}, os.urandom(16)

        ensure_private_dir(self._vault_path.parent)
        self._verify_existing_vault_perms()

        try:
            envelope = json.loads(self._vault_path.read_text(encoding="utf-8"))
            if not isinstance(envelope, dict):
                raise VaultDecryptionError("Malformed vault envelope: expected JSON object.")
            if type(envelope.get("version")) is not int or envelope.get("version") != 1:
                raise VaultDecryptionError(
                    f"Unsupported vault version: {envelope.get('version')!r}"
                )
            if envelope.get("kdf") != "argon2id":
                raise VaultDecryptionError(f"Unsupported vault KDF: {envelope.get('kdf')!r}")
            kdf_params = envelope.get("kdf_params")
            if not isinstance(kdf_params, dict):
                raise VaultDecryptionError(
                    "Malformed vault envelope: kdf_params must be an object."
                )

            salt = base64.b64decode(str(envelope["salt_b64"]), validate=True)
            nonce = base64.b64decode(str(envelope["nonce_b64"]), validate=True)
            ciphertext = base64.b64decode(str(envelope["ciphertext_b64"]), validate=True)

            raw_time = kdf_params.get("time_cost", _ARGON2_TIME_COST)
            raw_mem = kdf_params.get("memory_cost", _ARGON2_MEMORY_COST)
            raw_par = kdf_params.get("parallelism", _ARGON2_PARALLELISM)
            raw_hlen = kdf_params.get("hash_len", _ARGON2_HASH_LEN)
            if (
                type(raw_time) is not int
                or type(raw_mem) is not int
                or type(raw_par) is not int
                or type(raw_hlen) is not int
            ):
                raise VaultDecryptionError("Malformed vault kdf_params types.")

            time_cost = raw_time
            memory_cost = raw_mem
            parallelism = raw_par
            hash_len = raw_hlen

            if not (16 <= len(salt) <= 64):
                raise VaultDecryptionError(f"Invalid vault salt length: {len(salt)}.")
            if len(nonce) != 12:
                raise VaultDecryptionError(f"Invalid vault nonce length: {len(nonce)}.")
            if hash_len != 32:
                raise VaultDecryptionError(f"Invalid vault hash_len: {hash_len}.")
            if not (1 <= time_cost <= 20):
                raise VaultDecryptionError(f"Vault time_cost out of bounds: {time_cost}.")
            if not (8192 <= memory_cost <= 1_048_576):
                raise VaultDecryptionError(f"Vault memory_cost out of bounds: {memory_cost}.")
            if not (1 <= parallelism <= 16):
                raise VaultDecryptionError(f"Vault parallelism out of bounds: {parallelism}.")
        except VaultDecryptionError:
            raise
        except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise VaultDecryptionError(f"Malformed vault envelope: {exc}") from exc

        passphrase = self._get_passphrase(confirm=False)
        try:
            key = self._derive_key(
                passphrase,
                salt,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
                hash_len=hash_len,
            )
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, _VAULT_AAD)
            data = json.loads(plaintext.decode("utf-8"))
        except (
            HashingError,
            InvalidTag,
            ValueError,
            UnicodeDecodeError,
            json.JSONDecodeError,
        ) as exc:
            raise VaultDecryptionError(
                "Failed to decrypt vault (wrong passphrase or tampered data)."
            ) from exc

        if not isinstance(data, dict):
            raise VaultDecryptionError("Decrypted vault payload is not a JSON object.")
        return {str(k): str(v) for k, v in data.items()}, salt

    def _save(self, secrets_map: dict[str, str], salt: bytes) -> None:
        parent = ensure_private_dir(self._vault_path.parent)
        passphrase = self._get_passphrase(confirm=not self._vault_path.exists())
        key = self._derive_key(passphrase, salt)
        nonce = os.urandom(12)
        plaintext = json.dumps(secrets_map, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, _VAULT_AAD)

        envelope = {
            "version": 1,
            "kdf": "argon2id",
            "kdf_params": {
                "time_cost": _ARGON2_TIME_COST,
                "memory_cost": _ARGON2_MEMORY_COST,
                "parallelism": _ARGON2_PARALLELISM,
                "hash_len": _ARGON2_HASH_LEN,
            },
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        }

        tmp_path = parent / f".{self._vault_path.name}.tmp.{uuid.uuid4().hex}"
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(envelope, indent=2) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self._vault_path)
            os.chmod(self._vault_path, 0o600)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def set_secret(self, name: str, value: str) -> None:
        clean = validate_secret_name(name)
        if not value:
            raise SecretStoreError("Secret value cannot be empty.")
        if self._vault_path.exists() or self._vault_path.is_symlink():
            secrets_map, salt = self._load()
        else:
            self._get_passphrase(confirm=True)
            secrets_map, salt = {}, os.urandom(16)
        secrets_map[clean] = value
        self._save(secrets_map, salt)

    def get_secret(self, name: str) -> str | None:
        clean = validate_secret_name(name)
        if not self._vault_path.exists() and not self._vault_path.is_symlink():
            return None
        secrets_map, _ = self._load()
        return secrets_map.get(clean)

    def delete_secret(self, name: str) -> bool:
        clean = validate_secret_name(name)
        if not self._vault_path.exists() and not self._vault_path.is_symlink():
            return False
        secrets_map, salt = self._load()
        if clean not in secrets_map:
            return False
        del secrets_map[clean]
        self._save(secrets_map, salt)
        return True

    def list_secrets(self) -> list[str]:
        if not self._vault_path.exists() and not self._vault_path.is_symlink():
            return []
        secrets_map, _ = self._load()
        return sorted(secrets_map.keys())


def get_secret_store(config: GlobalConfig, *, vault_only: bool = False) -> SecretStore:
    """Resolve the active `SecretStore` backend from `GlobalConfig` and named registry."""
    if vault_only or config.secrets.backend == "vault":
        return EncryptedVaultSecretStore(config.resolved_vault_path())

    backend_name = config.secrets.backend.lower()
    if backend_name in _BACKEND_REGISTRY:
        return _BACKEND_REGISTRY[backend_name](config)

    if backend_name == "keyring":
        return KeyringSecretStore()

    # backend_name == "auto"
    try:
        return KeyringSecretStore()
    except SecretStoreError:
        return EncryptedVaultSecretStore(config.resolved_vault_path())
