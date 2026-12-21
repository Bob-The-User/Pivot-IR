"""Offline, SHA-256-pinned MITRE ATT&CK Enterprise STIX 2.1 lookup index."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import os
import re
import secrets
import stat
import uuid
from pathlib import Path
from typing import Any, Final

import httpx
from pydantic import Field

from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import MitreDataError
from pivot_ir.core.models import StrictModel
from pivot_ir.core.net import (
    IPResolver,
    build_ssrf_guarded_client,
    fetch_with_validated_redirects,
)

_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_SNAPSHOT_FILENAME: Final[str] = "mitre_attack_enterprise.stix.json"
_SHA_FILENAME: Final[str] = "mitre_attack_enterprise.sha256"
_MAX_SNAPSHOT_BYTES: Final[int] = 64 * 1024 * 1024


class MitreTechnique(StrictModel):
    """Normalized MITRE ATT&CK Enterprise tactic, technique, or sub-technique entry."""

    attack_id: str
    name: str
    kind: str = "technique"
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    description: str = ""
    stix_id: str = ""
    url: str = ""


def _streaming_sha256(path: Path, *, max_bytes: int = _MAX_SNAPSHOT_BYTES) -> str:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise MitreDataError(f"Cannot inspect MITRE snapshot file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise MitreDataError(f"Symlinked MITRE snapshot file is prohibited: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise MitreDataError(f"MITRE snapshot must be a regular file: {path}")
    if st.st_size > max_bytes:
        raise MitreDataError(f"MITRE snapshot exceeds maximum size ({max_bytes} bytes): {path}")
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def _parse_sha256_file(path: Path) -> str:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise MitreDataError(f"Cannot inspect MITRE SHA-256 pin file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise MitreDataError(f"MITRE SHA-256 pin file must be a regular non-symlink file: {path}")
    raw = path.read_text(encoding="utf-8").strip().split()[0].lower()
    if not _SHA256_RE.fullmatch(raw):
        raise MitreDataError(f"Invalid SHA-256 digest in {path}: {raw!r}")
    return raw


def _bundled_paths() -> tuple[Path, Path]:
    data_root = importlib.resources.files("pivot_ir.data")
    stix_res = data_root.joinpath(_SNAPSHOT_FILENAME)
    sha_res = data_root.joinpath(_SHA_FILENAME)
    return Path(str(stix_res)), Path(str(sha_res))


def _extract_attack_ref(obj: dict[str, Any]) -> tuple[str, str]:
    ext_refs = obj.get("external_references")
    if isinstance(ext_refs, list):
        for ref in ext_refs:
            if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                ext_id = str(ref.get("external_id") or "").strip().upper()
                url = str(ref.get("url") or "").strip()
                if ext_id:
                    return ext_id, url
    return "", ""


def _parse_stix_entries(bundle: dict[str, Any]) -> tuple[dict[str, MitreTechnique], dict[str, str]]:
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise MitreDataError("MITRE snapshot is not a valid STIX 2.1 bundle.")

    entries: dict[str, MitreTechnique] = {}
    tactic_shortname_to_id: dict[str, str] = {}

    for obj in bundle["objects"]:
        if not isinstance(obj, dict):
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue
        obj_type = obj.get("type")
        if obj_type == "x-mitre-tactic":
            attack_id, url = _extract_attack_ref(obj)
            shortname = str(obj.get("x_mitre_shortname") or "").strip().lower()
            name = str(obj.get("name") or "").strip()
            if attack_id and name:
                if shortname:
                    tactic_shortname_to_id[shortname] = attack_id
                entries[attack_id] = MitreTechnique(
                    attack_id=attack_id,
                    name=name,
                    kind="tactic",
                    tactics=[shortname] if shortname else [],
                    platforms=[],
                    description=str(obj.get("description") or "").strip(),
                    stix_id=str(obj.get("id") or ""),
                    url=url,
                )

    for obj in bundle["objects"]:
        if not isinstance(obj, dict):
            continue
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue
        if obj.get("type") != "attack-pattern":
            continue
        attack_id, url = _extract_attack_ref(obj)
        name = str(obj.get("name") or "").strip()
        if not attack_id or not name:
            continue
        tactics: list[str] = []
        kill_chain = obj.get("kill_chain_phases")
        if isinstance(kill_chain, list):
            for phase in kill_chain:
                if isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack":
                    pn = str(phase.get("phase_name") or "").strip().lower()
                    if pn:
                        tactics.append(pn)
        platforms_raw = obj.get("x_mitre_platforms")
        platforms = (
            [str(p).strip() for p in platforms_raw if str(p).strip()]
            if isinstance(platforms_raw, list)
            else []
        )
        kind = "subtechnique" if "." in attack_id else "technique"
        entries[attack_id] = MitreTechnique(
            attack_id=attack_id,
            name=name,
            kind=kind,
            tactics=tactics,
            platforms=platforms,
            description=str(obj.get("description") or "").strip(),
            stix_id=str(obj.get("id") or ""),
            url=url,
        )

    if not entries:
        raise MitreDataError("MITRE STIX bundle contained zero tactics or techniques.")
    return entries, tactic_shortname_to_id


class MitreAttackIndex:
    """In-memory offline index over a SHA-256-verified MITRE ATT&CK STIX 2.1 bundle."""

    def __init__(
        self,
        entries: dict[str, MitreTechnique],
        tactic_shortname_to_id: dict[str, str],
        *,
        sha256: str,
        source_path: Path,
    ) -> None:
        self._entries = entries
        self._tactic_shortname_to_id = tactic_shortname_to_id
        self.sha256 = sha256
        self.source_path = source_path

    def __len__(self) -> int:
        return len(self._entries)

    @classmethod
    def load(
        cls,
        config: GlobalConfig | None = None,
        *,
        stix_path: Path | None = None,
        expected_sha256: str | None = None,
    ) -> MitreAttackIndex:
        """Load and SHA-256-verify the bundled or synced offline MITRE ATT&CK snapshot."""
        if stix_path is not None:
            target_path = stix_path.expanduser()
            if expected_sha256 is not None:
                pinned = expected_sha256.strip().lower()
            else:
                pin_path = target_path.with_suffix(".sha256")
                if not pin_path.exists():
                    pin_path = target_path.parent / _SHA_FILENAME
                pinned = _parse_sha256_file(pin_path)
        else:
            override_dir = (config.data_dir / "mitre") if config is not None else None
            override_stix = override_dir / _SNAPSHOT_FILENAME if override_dir else None
            override_sha = override_dir / _SHA_FILENAME if override_dir else None
            if (
                override_stix is not None
                and override_sha is not None
                and (override_stix.exists() or override_stix.is_symlink())
            ):
                target_path = override_stix
                pinned = (
                    expected_sha256.strip().lower()
                    if expected_sha256 is not None
                    else _parse_sha256_file(override_sha)
                )
            else:
                target_path, sha_path = _bundled_paths()
                pinned = (
                    expected_sha256.strip().lower()
                    if expected_sha256 is not None
                    else _parse_sha256_file(sha_path)
                )

        if not _SHA256_RE.fullmatch(pinned):
            raise MitreDataError(f"Invalid expected SHA-256 digest: {pinned!r}")

        actual_sha = _streaming_sha256(target_path)
        if not secrets.compare_digest(actual_sha, pinned):
            raise MitreDataError(
                f"MITRE ATT&CK snapshot SHA-256 mismatch for {target_path}: "
                f"expected {pinned}, got {actual_sha}."
            )

        try:
            bundle = json.loads(target_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MitreDataError(f"Failed parsing MITRE STIX JSON {target_path}: {exc}") from exc
        if not isinstance(bundle, dict):
            raise MitreDataError(f"MITRE STIX snapshot must be a JSON object: {target_path}")

        entries, tactic_map = _parse_stix_entries(bundle)
        return cls(entries, tactic_map, sha256=actual_sha, source_path=target_path)

    def get(self, attack_id: str) -> MitreTechnique | None:
        """Return exact tactic or technique by ATT&CK ID (e.g., `T1059.001` or `TA0002`)."""
        return self._entries.get(attack_id.strip().upper())

    def search(
        self,
        query: str = "",
        *,
        tactic: str | None = None,
        platform: str | None = None,
        limit: int = 20,
    ) -> list[MitreTechnique]:
        """Offline lookup by ATT&CK ID, keyword, tactic ID/shortname, or platform."""
        if limit < 1:
            return []
        q = query.strip().lower()
        tactic_filter = tactic.strip().lower() if tactic else ""
        platform_filter = platform.strip().lower() if platform else ""

        matches: list[tuple[int, MitreTechnique]] = []
        for entry in self._entries.values():
            if tactic_filter:
                entry_tactic_ids = {
                    self._tactic_shortname_to_id.get(t, "").lower() for t in entry.tactics
                }
                if (
                    tactic_filter not in entry.tactics
                    and tactic_filter not in entry_tactic_ids
                    and tactic_filter != entry.attack_id.lower()
                ):
                    continue
            if platform_filter:
                if not any(platform_filter in p.lower() for p in entry.platforms):
                    continue

            score = 0
            if not q:
                score = 1
            elif entry.attack_id.lower() == q:
                score = 100
            elif entry.attack_id.lower().startswith(q):
                score = 80
            elif q in entry.name.lower():
                score = 60
            elif any(q == t or q in t for t in entry.tactics):
                score = 40
            elif q in entry.description.lower():
                score = 20
            else:
                continue
            matches.append((score, entry))

        matches.sort(key=lambda pair: (-pair[0], pair[1].attack_id))
        return [entry for _score, entry in matches[:limit]]


def sync_mitre_snapshot(
    config: GlobalConfig,
    *,
    source_file: Path | None = None,
    url: str | None = None,
    expected_sha256: str,
    transport: httpx.BaseTransport | None = None,
    resolver: IPResolver | None = None,
) -> tuple[Path, str]:
    """Install a SHA-256-verified MITRE ATT&CK STIX 2.1 snapshot into `<data_dir>/mitre/`."""
    if (source_file is None) == (url is None):
        raise MitreDataError("Provide exactly one of 'source_file' or 'url'.")
    pinned = expected_sha256.strip().lower()
    if not _SHA256_RE.fullmatch(pinned):
        raise MitreDataError(f"Invalid expected SHA-256 digest: {expected_sha256!r}")

    if source_file is not None:
        src = source_file.expanduser()
        actual_sha = _streaming_sha256(src)
        if not secrets.compare_digest(actual_sha, pinned):
            raise MitreDataError(
                f"MITRE source file SHA-256 mismatch: expected {pinned}, got {actual_sha}."
            )
        raw_bytes = src.read_bytes()
    elif url is not None:
        client = build_ssrf_guarded_client(
            allow_local=False,
            timeout_seconds=60.0,
            transport=transport,
            resolver=resolver,
            error_cls=MitreDataError,
        )
        try:
            resp, raw_bytes = fetch_with_validated_redirects(
                client,
                "GET",
                url,
                max_redirects=3,
                max_bytes=_MAX_SNAPSHOT_BYTES,
                headers={"Accept": "application/json"},
                resolver=resolver,
                allow_local=False,
                error_cls=MitreDataError,
            )
        finally:
            client.close()
        if resp.status_code >= 400:
            raise MitreDataError(f"Failed downloading MITRE snapshot: HTTP {resp.status_code}")
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if not secrets.compare_digest(actual_sha, pinned):
            raise MitreDataError(
                f"Downloaded MITRE snapshot SHA-256 mismatch: expected {pinned}, got {actual_sha}."
            )

    try:
        bundle = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MitreDataError(f"MITRE snapshot is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(bundle, dict):
        raise MitreDataError("MITRE snapshot must be a JSON object.")
    _parse_stix_entries(bundle)

    dest_dir = config.data_dir.expanduser() / "mitre"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_stix = dest_dir / _SNAPSHOT_FILENAME
    dest_sha = dest_dir / _SHA_FILENAME

    tmp_stix = dest_dir / f".{_SNAPSHOT_FILENAME}.tmp.{uuid.uuid4().hex}"
    tmp_sha = dest_dir / f".{_SHA_FILENAME}.tmp.{uuid.uuid4().hex}"
    try:
        tmp_stix.write_bytes(raw_bytes)
        tmp_sha.write_text(f"{actual_sha}\n", encoding="utf-8")
        os.replace(tmp_stix, dest_stix)
        os.replace(tmp_sha, dest_sha)
    except Exception:
        tmp_stix.unlink(missing_ok=True)
        tmp_sha.unlink(missing_ok=True)
        raise
    return dest_stix, actual_sha
