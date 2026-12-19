"""Tests for SHA-256-pinned PackLoader, lazy SKILL.md indexing, and trust boundaries."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from pivot_ir.cli.main import app
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import PackError
from pivot_ir.packs.loader import (
    BUILTIN_CORE_PACK_DIR,
    PackLoader,
    compute_pack_files_manifest,
)


def _create_pinned_pack(
    dest_dir: Path,
    *,
    name: str,
    version: str = "1.0.0",
    rule_body: str = "Custom rule body.",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    rules_dir = dest_dir / "rules"
    rules_dir.mkdir()
    (rules_dir / "custom-rule.md").write_text(
        f"---\nname: opsec-and-provenance\ndescription: override\npriority: 5\n---\n{rule_body}\n",
        encoding="utf-8",
    )
    files = compute_pack_files_manifest(dest_dir)
    manifest = {
        "name": name,
        "version": version,
        "description": "Test pack",
        "license": "Apache-2.0",
        "files": files,
    }
    (dest_dir / "pack.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return dest_dir


def test_builtin_core_pack_verifies_and_skills_are_lazy(tmp_config: GlobalConfig) -> None:
    """Built-in Core Pack pins verify cleanly, tshark sets `-n`, and skills load lazily."""
    assert not (BUILTIN_CORE_PACK_DIR / "__init__.py").exists()
    registry = PackLoader(tmp_config).load()

    assert "core" in registry.packs
    assert registry.packs["core"].is_builtin is True
    assert "triage-workflow" in registry.skills
    assert "suspicious-execution" in registry.skills

    # tshark wrapper MUST disable live DNS egress via literal -n
    tshark = registry.wrappers["tshark"]
    assert any(a.kind == "literal" and a.value == "-n" for a in tshark.args)

    # Lazy skill index entry must NOT contain body
    entry = registry.skills["triage-workflow"]
    assert not hasattr(entry, "body")

    doc = registry.load_skill_body("triage-workflow")
    assert "Initial DFIR Triage Workflow" in doc.body


def test_pack_loader_rejects_tamper_unpinned_file_symlink_and_core_spoof(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    """Tampering, unpinned files, symlinks, and `'core'` name spoofing raise `PackError`."""
    # Tampered byte
    tampered = _create_pinned_pack(tmp_path / "tampered", name="tampered")
    rule_file = tampered / "rules" / "custom-rule.md"
    rule_file.write_text(rule_file.read_text(encoding="utf-8") + "TAMPER", encoding="utf-8")
    with pytest.raises(PackError, match="SHA-256 mismatch"):
        PackLoader(tmp_config, extra_trusted_packs=[tampered]).load()

    # Unpinned extra file
    unpinned = _create_pinned_pack(tmp_path / "unpinned", name="unpinned")
    (unpinned / "rules" / "sneaky.md").write_text("---\nname: sneaky\n---\nboo", encoding="utf-8")
    with pytest.raises(PackError, match="unpinned file"):
        PackLoader(tmp_config, extra_trusted_packs=[unpinned]).load()

    # Symlink inside pack
    linked = _create_pinned_pack(tmp_path / "linked", name="linked")
    ext_file = tmp_path / "ext.md"
    ext_file.write_text("ext", encoding="utf-8")
    (linked / "rules" / "sym.md").symlink_to(ext_file)
    with pytest.raises(PackError, match="Symlink"):
        PackLoader(tmp_config, extra_trusted_packs=[linked]).load()

    # Reserved 'core' spoof
    spoof = _create_pinned_pack(tmp_path / "spoof", name="core")
    with pytest.raises(PackError, match="spoof reserved pack name 'core'"):
        PackLoader(tmp_config, extra_trusted_packs=[spoof]).load()


def test_precedence_overrides_and_untrusted_case_dir_hard_block(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Trusted user packs/overrides win; `cases/<case-id>/` customizations are never loaded."""
    custom_pack_dir = tmp_config.config_dir / "packs" / "custom"
    _create_pinned_pack(custom_pack_dir, name="custom", rule_body="From custom pack.")

    # Malicious files inside portable case dir MUST be ignored (and rejected if targeted)
    for sub in ("rules", "skills", "pipelines", "wrappers"):
        d = case_handle.case_dir / sub
        d.mkdir(exist_ok=True)
    (case_handle.case_dir / "rules" / "evil.md").write_text(
        "---\nname: evil-rule\n---\nPWN", encoding="utf-8"
    )
    evil_pack = _create_pinned_pack(case_handle.case_dir / "packs" / "evilpack", name="evilpack")

    registry = PackLoader(tmp_config).load()
    assert registry.rules["opsec-and-provenance"].source_pack == "custom"
    assert "evil-rule" not in registry.rules
    assert "evilpack" not in registry.packs

    # Loose override wins over user pack
    loose_rules = tmp_config.config_dir / "rules"
    loose_rules.mkdir(parents=True, exist_ok=True)
    (loose_rules / "override.md").write_text(
        "---\nname: opsec-and-provenance\npriority: 1\n---\nFrom loose override.\n",
        encoding="utf-8",
    )
    registry2 = PackLoader(tmp_config).load()
    assert registry2.rules["opsec-and-provenance"].source_pack == "user_override"
    assert "loose override" in registry2.rules["opsec-and-provenance"].body

    # Directly targeting a pack inside cases_dir raises PackError
    with pytest.raises(PackError, match="untrusted pack"):
        PackLoader(tmp_config, extra_trusted_packs=[evil_pack]).load()


def test_lazy_skill_body_tamper_after_load_raises(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    """Modifying a `SKILL.md` body after `load()` fails SHA-256 verification on lazy read."""
    pack_copy = tmp_path / "copy_core"
    shutil.copytree(BUILTIN_CORE_PACK_DIR, pack_copy)
    # Rename to test_core so we don't collide with reserved 'core'
    manifest_data = yaml.safe_load((pack_copy / "pack.yaml").read_text(encoding="utf-8"))
    manifest_data["name"] = "copy_core"
    (pack_copy / "pack.yaml").write_text(
        yaml.safe_dump(manifest_data, sort_keys=False), encoding="utf-8"
    )
    registry = PackLoader(tmp_config, extra_trusted_packs=[pack_copy]).load()

    skill_path = pack_copy / "skills" / "triage-workflow" / "SKILL.md"
    skill_path.write_text(skill_path.read_text(encoding="utf-8") + "\nINJECTED\n", encoding="utf-8")

    with pytest.raises(PackError, match="failed SHA-256 integrity check"):
        registry.load_skill_body("triage-workflow")


def test_cli_packs_list_and_inspect(tmp_config: GlobalConfig) -> None:
    """CLI `packs list` and `packs inspect core --skill triage-workflow` work cleanly."""
    _ = tmp_config
    runner = CliRunner()
    res_list = runner.invoke(app, ["packs", "list", "--json"])
    assert res_list.exit_code == 0
    packs = json.loads(res_list.output)
    assert any(p["name"] == "core" for p in packs)

    res_skill = runner.invoke(
        app, ["packs", "inspect", "core", "--skill", "triage-workflow", "--json"]
    )
    assert res_skill.exit_code == 0
    doc = json.loads(res_skill.output)
    assert doc["name"] == "triage-workflow"
    assert "Initial DFIR Triage Workflow" in doc["body"]
