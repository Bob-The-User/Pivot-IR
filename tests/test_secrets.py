"""Tests for EncryptedVaultSecretStore, KeyringSecretStore, FD unlock, and redaction."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import keyring.backends.fail
import pytest

from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import SecretStoreError, VaultDecryptionError, VaultLockedError
from pivot_ir.core.secrets import (
    EncryptedVaultSecretStore,
    KeyringSecretStore,
    get_secret_store,
    read_secret_value,
    redact_secrets,
    register_secret_backend,
    validate_secret_name,
)
from tests.conftest import make_pipe_fd


def test_encrypted_vault_fd_unlock_nonces_and_tampering(
    tmp_config: GlobalConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test single-read FD unlock across consecutive writes, unique nonces, and tamper checks."""
    vault_path = tmp_config.resolved_vault_path()

    # Headless without PIVOT_VAULT_PASSPHRASE_FD raises VaultLockedError on creation
    store_locked = EncryptedVaultSecretStore(vault_path)
    with pytest.raises(VaultLockedError):
        store_locked.set_secret("VT_API_KEY", "secret-1")

    # Unlock via single-read os.pipe() across two consecutive set_secret calls on same instance
    fd1 = make_pipe_fd(b"strong-passphrase\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd1))
    try:
        store = EncryptedVaultSecretStore(vault_path)
        store.set_secret("VT_API_KEY", "vt-secret-value")
        env1 = json.loads(vault_path.read_text(encoding="utf-8"))
        # Second write on existing vault reuses cached passphrase without EOF error
        store.set_secret("ABUSEIPDB_KEY", "abuse-secret-value")
        env2 = json.loads(vault_path.read_text(encoding="utf-8"))
    finally:
        os.close(fd1)

    assert env1["nonce_b64"] != env2["nonce_b64"]
    assert (os.lstat(vault_path).st_mode & 0o777) == 0o600

    # Fresh instance with fresh pipe reads back both secrets & deletes cleanly
    fd2 = make_pipe_fd(b"strong-passphrase\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd2))
    try:
        store2 = EncryptedVaultSecretStore(vault_path)
        assert store2.list_secrets() == ["ABUSEIPDB_KEY", "VT_API_KEY"]
        assert store2.get_secret("VT_API_KEY") == "vt-secret-value"
        assert store2.delete_secret("VT_API_KEY") is True
        assert store2.delete_secret("MISSING_KEY") is False
        assert store2.list_secrets() == ["ABUSEIPDB_KEY"]
    finally:
        os.close(fd2)

    # Wrong passphrase raises VaultDecryptionError
    fd_wrong = make_pipe_fd(b"wrong-passphrase\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd_wrong))
    try:
        with pytest.raises(VaultDecryptionError):
            EncryptedVaultSecretStore(vault_path).get_secret("ABUSEIPDB_KEY")
    finally:
        os.close(fd_wrong)

    # Flipped ciphertext byte raises VaultDecryptionError even with correct passphrase
    tampered = json.loads(vault_path.read_text(encoding="utf-8"))
    raw_ct = bytearray(base64.b64decode(tampered["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    tampered["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    vault_path.write_text(json.dumps(tampered), encoding="utf-8")

    fd3 = make_pipe_fd(b"strong-passphrase\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd3))
    try:
        with pytest.raises(VaultDecryptionError):
            EncryptedVaultSecretStore(vault_path).get_secret("ABUSEIPDB_KEY")
    finally:
        os.close(fd3)

    # Insecure 0644 permissions rejected
    os.chmod(vault_path, 0o644)
    fd4 = make_pipe_fd(b"strong-passphrase\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd4))
    try:
        with pytest.raises(SecretStoreError, match="insecure permissions"):
            EncryptedVaultSecretStore(vault_path).list_secrets()
    finally:
        os.close(fd4)


def test_secret_name_validation_redaction_and_keyring_fallback(
    tmp_config: GlobalConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate secret names, redaction, value-fd helper, and auto keyring fallback."""
    assert validate_secret_name("OPENAI_API_KEY") == "OPENAI_API_KEY"
    for bad in ("__pivot_ir_index__", "../evil", "has space", ".dotstart", ""):
        with pytest.raises(SecretStoreError):
            validate_secret_name(bad)

    fd = make_pipe_fd(b"my-api-token\n")
    try:
        assert read_secret_value(value_fd=fd) == "my-api-token"
    finally:
        os.close(fd)

    redacted = redact_secrets("Auth: Bearer tok123 and tok12345", ["tok123", "tok12345"])
    assert "tok123" not in redacted
    assert redacted == "Auth: Bearer [REDACTED] and [REDACTED]"

    # Force keyring unavailable -> auto backend falls back to vault
    monkeypatch.setattr("keyring.get_keyring", lambda: keyring.backends.fail.Keyring())
    with pytest.raises(SecretStoreError):
        KeyringSecretStore()

    auto_cfg = tmp_config.model_copy(
        update={"secrets": tmp_config.secrets.model_copy(update={"backend": "auto"})}
    )
    resolved = get_secret_store(auto_cfg)
    assert resolved.backend_name == "vault"


def test_register_custom_secret_backend(tmp_path: Path, tmp_config: GlobalConfig) -> None:
    """Verify named secret backend registry seam."""
    custom_vault = EncryptedVaultSecretStore(tmp_path / "custom.enc")
    register_secret_backend("custom_test", lambda _cfg: custom_vault)
    assert custom_vault.backend_name == "vault"


def test_vault_rejects_malicious_kdf_bounds_and_version(
    tmp_config: GlobalConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify FIND-P1-06 rejects extreme Argon2id params, bad nonce length, and bad version."""
    vault_path = tmp_config.resolved_vault_path()
    fd1 = make_pipe_fd(b"vault-pass\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd1))
    try:
        store = EncryptedVaultSecretStore(vault_path)
        store.set_secret("K", "val")
    finally:
        os.close(fd1)

    base_env = json.loads(vault_path.read_text(encoding="utf-8"))

    # Excessive memory_cost must raise VaultDecryptionError without allocating 999GB
    bad_mem = dict(base_env)
    bad_mem["kdf_params"] = {**base_env["kdf_params"], "memory_cost": 999_999_999}
    vault_path.write_text(json.dumps(bad_mem), encoding="utf-8")
    fd2 = make_pipe_fd(b"vault-pass\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd2))
    try:
        with pytest.raises(VaultDecryptionError, match="memory_cost"):
            EncryptedVaultSecretStore(vault_path).get_secret("K")
    finally:
        os.close(fd2)

    # Short nonce (len=8)
    bad_nonce = dict(base_env)
    bad_nonce["nonce_b64"] = base64.b64encode(b"12345678").decode("ascii")
    vault_path.write_text(json.dumps(bad_nonce), encoding="utf-8")
    fd3 = make_pipe_fd(b"vault-pass\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd3))
    try:
        with pytest.raises(VaultDecryptionError, match="nonce"):
            EncryptedVaultSecretStore(vault_path).get_secret("K")
    finally:
        os.close(fd3)

    # Unsupported version=2
    bad_ver = dict(base_env)
    bad_ver["version"] = 2
    vault_path.write_text(json.dumps(bad_ver), encoding="utf-8")
    fd4 = make_pipe_fd(b"vault-pass\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd4))
    try:
        with pytest.raises(VaultDecryptionError, match="version"):
            EncryptedVaultSecretStore(vault_path).get_secret("K")
    finally:
        os.close(fd4)
