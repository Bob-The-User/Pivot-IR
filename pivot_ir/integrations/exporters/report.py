"""Cited Incident Response report compiler (Markdown + XSS-safe self-contained HTML)."""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlsplit

from pydantic import Field

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.canonicalize import defang
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import CitationIntegrityError, ExportError, MitreDataError
from pivot_ir.core.models import (
    Artifact,
    CitationTargetType,
    EffectiveEvent,
    Entity,
    Finding,
    FindingCitation,
    FindingStatus,
    NoteReport,
    NoteReportKind,
    StrictModel,
    format_utc_iso,
    utc_now,
)
from pivot_ir.integrations.exporters import atomic_write_bytes, resolve_export_path
from pivot_ir.integrations.mitre import MitreAttackIndex

REPORT_CSP_POLICY: Final[str] = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'"
)
_DEFANG_KINDS: Final[frozenset[str]] = frozenset({"ipv4", "ipv6", "domain", "url", "email"})
_ANCHOR_RE: Final[re.Pattern[str]] = re.compile(r"^#[A-Za-z0-9_-]+$")
_CTRL_OR_UNSAFE_HREF_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x20\x7f\"'<>]")
_ENTITY_SCHEME_RE: Final[re.Pattern[str]] = re.compile(r"&#[xX]?[0-9a-fA-F]+;|&[A-Za-z]+;")
_MD_LINK_RE: Final[re.Pattern[str]] = re.compile(r"\[([^\[\]\n]{1,512})\]\(([^\s()\n]{1,2048})\)")


class ReportExportResult(StrictModel):
    """Structured result returned by `export_report()`."""

    case_id: str
    format: Literal["md", "html"]
    output_path: str
    relpath: str | None = None
    note_report_id: str | None = None
    findings_count: int = 0
    citations_count: int = 0
    broken_finding_ids: list[str] = Field(default_factory=list)
    defanged: bool = True
    audit_head_seq: int = 0
    audit_head_hash: str = ""
    size_bytes: int = 0


def _is_safe_href(raw_href: str) -> bool:
    if not raw_href or _CTRL_OR_UNSAFE_HREF_RE.search(raw_href) is not None:
        return False
    # Block HTML-entity scheme smuggling (e.g. &#106;avascript:alert(1)) before escaping.
    colon_idx = raw_href.find(":")
    if colon_idx != -1:
        prefix = raw_href[:colon_idx]
        if _ENTITY_SCHEME_RE.search(prefix) is not None:
            return False
    if _ANCHOR_RE.fullmatch(raw_href):
        return True
    try:
        parts = urlsplit(raw_href)
    except ValueError:
        return False
    scheme = parts.scheme.lower()
    if scheme in {"http", "https"}:
        return bool(parts.netloc)
    if scheme == "mailto":
        return bool(parts.path)
    return False


def _render_inline_safe(raw_text: str) -> str:
    """Parse safe Markdown links on raw text, validate schemes, and escape everything."""
    out: list[str] = []
    cursor = 0
    for match in _MD_LINK_RE.finditer(raw_text):
        out.append(html.escape(raw_text[cursor : match.start()], quote=True))
        label = match.group(1)
        href = match.group(2)
        if _is_safe_href(href):
            out.append(
                f'<a href="{html.escape(href, quote=True)}" rel="noopener noreferrer">'
                f"{html.escape(label, quote=True)}</a>"
            )
        else:
            out.append(html.escape(match.group(0), quote=True))
        cursor = match.end()
    out.append(html.escape(raw_text[cursor:], quote=True))
    return "".join(out)


def _escape_md_inline(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _format_ioc(entity: Entity, *, defang_iocs: bool) -> str:
    if defang_iocs and entity.kind in _DEFANG_KINDS:
        return defang(entity.kind, entity.canonical_value)
    return entity.canonical_value


def _collect_citation_bundle(
    handle: CaseHandle,
) -> tuple[
    list[Finding],
    dict[str, list[FindingCitation]],
    dict[str, EffectiveEvent],
    dict[str, Artifact],
    list[str],
]:
    findings = handle.repo.list_findings(handle.case.id)
    artifacts_by_id = {a.id: a for a in handle.repo.list_artifacts(handle.case.id)}
    citations_by_finding: dict[str, list[FindingCitation]] = {}
    event_ids: list[str] = []

    for finding in findings:
        cits = handle.repo.list_finding_citations(finding.id)
        citations_by_finding[finding.id] = cits
        for cit in cits:
            if cit.target_type == CitationTargetType.EVENT:
                event_ids.append(cit.target_id)

    events_by_id = handle.timeline.get_effective_events_by_ids(handle.case.id, event_ids)

    broken_ids: list[str] = []
    for finding in findings:
        cits = citations_by_finding[finding.id]
        missing_any = False
        verified_count = 0
        for cit in cits:
            if cit.target_type == CitationTargetType.EVENT:
                if cit.target_id in events_by_id:
                    verified_count += 1
                else:
                    missing_any = True
            else:
                if cit.target_id in artifacts_by_id:
                    verified_count += 1
                else:
                    missing_any = True
        if (
            finding.status == FindingStatus.CITATION_BROKEN
            or missing_any
            or (finding.status == FindingStatus.CONFIRMED and verified_count == 0)
        ):
            broken_ids.append(finding.id)

    return findings, citations_by_finding, events_by_id, artifacts_by_id, broken_ids


def render_report_markdown(
    *,
    title: str,
    handle: CaseHandle,
    findings: list[Finding],
    citations_by_finding: dict[str, list[FindingCitation]],
    events_by_id: dict[str, EffectiveEvent],
    artifacts_by_id: dict[str, Artifact],
    entities: list[Entity],
    broken_ids: list[str],
    audit_head_seq: int,
    audit_head_hash: str,
    defang_iocs: bool,
    mitre_index: MitreAttackIndex | None,
) -> str:
    """Render deterministic cited Incident Response report as Markdown."""
    generated = format_utc_iso(utc_now())
    broken_set = set(broken_ids)
    lines: list[str] = [
        f"# {_escape_md_inline(title)}",
        "",
        f"- **Case ID:** `{handle.case.id}`",
        f"- **Case Name:** {_escape_md_inline(handle.case.name)}",
        f"- **TLP Level:** `TLP:{handle.case.tlp_level.value}`",
        f"- **Offline Only:** `{handle.case.offline_only}`",
        f"- **Generated (UTC):** `{generated}`",
        f"- **Audit Chain Anchor:** seq `{audit_head_seq}` / `{audit_head_hash}`",
        f"- **IOC Defanging:** `{'enabled' if defang_iocs else 'raw'}`",
        "",
    ]

    if broken_ids:
        lines.extend(
            [
                f"> **[WARNING: CITATION BROKEN]** {len(broken_ids)} finding(s) have broken or "
                f"unverified citations: {', '.join(f'`{fid}`' for fid in broken_ids)}",
                "",
            ]
        )

    lines.extend(["## Executive Summary", ""])
    confirmed_cnt = sum(1 for f in findings if f.status == FindingStatus.CONFIRMED)
    lines.append(
        f"This report documents {len(findings)} investigation finding(s) "
        f"({confirmed_cnt} confirmed), {len(artifacts_by_id)} archived artifact(s), "
        f"and {len(entities)} canonical observable(s)."
    )
    lines.append("")

    # Findings & Verified Citations
    lines.extend(["## Findings & Evidence", ""])
    evt_labels: dict[str, str] = {}
    art_labels: dict[str, str] = {}
    ledger_rows: list[tuple[str, str, str, str]] = []

    if not findings:
        lines.append("_No findings recorded._")
        lines.append("")
    else:
        for finding in findings:
            warn_tag = " [WARNING: CITATION BROKEN]" if finding.id in broken_set else ""
            lines.append(
                f"### {finding.id}: {_escape_md_inline(finding.title)}{warn_tag}"
            )
            lines.append(
                f"- **Status:** `{finding.status.value}` | "
                f"**Confidence:** `{finding.confidence:.2f}` | "
                f"**Author:** `{finding.created_by}`"
            )
            if finding.mitre_techniques:
                lines.append(
                    "- **MITRE ATT&CK:** "
                    + ", ".join(f"`{t}`" for t in finding.mitre_techniques)
                )
            lines.append("")
            if finding.summary:
                lines.append(_escape_md_inline(finding.summary))
                lines.append("")

            cits = citations_by_finding.get(finding.id, [])
            if not cits:
                lines.append("_No citations attached._")
                lines.append("")
            else:
                lines.append("**Citations:**")
                for cit in cits:
                    if cit.target_type == CitationTargetType.EVENT:
                        label = evt_labels.setdefault(
                            cit.target_id, f"EVT-{len(evt_labels) + 1:03d}"
                        )
                        ev = events_by_id.get(cit.target_id)
                        if ev is not None:
                            ts = format_utc_iso(ev.effective_timestamp_utc)
                            detail = ev.summary or cit.excerpt or "(no summary)"
                            ledger_rows.append(
                                (label, "event", cit.target_id, f"{ts} | {ev.source_type}")
                            )
                            lines.append(
                                f"- `[{label}]` (`{cit.target_id}`, `{ts}`) — "
                                f"{_escape_md_inline(detail)}"
                            )
                        else:
                            ledger_rows.append((label, "event", cit.target_id, "MISSING"))
                            lines.append(
                                f"- `[{label}]` (`{cit.target_id}`) — **[WARNING: MISSING EVENT]**"
                            )
                    else:
                        label = art_labels.setdefault(
                            cit.target_id, f"ART-{len(art_labels) + 1:03d}"
                        )
                        art = artifacts_by_id.get(cit.target_id)
                        if art is not None:
                            ledger_rows.append(
                                (
                                    label,
                                    "artifact",
                                    cit.target_id,
                                    f"{art.original_name} ({art.sha256[:16]}...)",
                                )
                            )
                            excerpt_part = (
                                f" — {_escape_md_inline(cit.excerpt)}" if cit.excerpt else ""
                            )
                            lines.append(
                                f"- `[{label}]` (`{cit.target_id}`, `{art.sha256[:16]}...`) "
                                f"{_escape_md_inline(art.original_name)}{excerpt_part}"
                            )
                        else:
                            ledger_rows.append((label, "artifact", cit.target_id, "MISSING"))
                            lines.append(
                                f"- `[{label}]` (`{cit.target_id}`) — "
                                "**[WARNING: MISSING ARTIFACT]**"
                            )
                lines.append("")

    # MITRE ATT&CK Table
    mitre_ids: list[str] = sorted(
        {tid.strip().upper() for f in findings for tid in f.mitre_techniques if tid.strip()}
    )
    lines.extend(["## MITRE ATT&CK Mapping", ""])
    if not mitre_ids:
        lines.append("_No MITRE ATT&CK techniques mapped._")
        lines.append("")
    else:
        lines.append("| ID | Name | Tactics | Platforms |")
        lines.append("|---|---|---|---|")
        for tid in mitre_ids:
            entry = mitre_index.get(tid) if mitre_index is not None else None
            if entry is not None:
                tactics_str = ", ".join(entry.tactics) or "-"
                plats_str = ", ".join(entry.platforms) or "-"
                safe_name = _escape_md_inline(entry.name).replace("|", r"\|")
                safe_tactics = _escape_md_inline(tactics_str).replace("|", r"\|")
                safe_plats = _escape_md_inline(plats_str).replace("|", r"\|")
                lines.append(
                    f"| `{entry.attack_id}` | {safe_name} | {safe_tactics} | {safe_plats} |"
                )
            else:
                lines.append(f"| `{tid}` | (unknown offline ID) | - | - |")
        lines.append("")

    # IOC Appendix
    lines.extend(["## IOC Appendix", ""])
    if not entities:
        lines.append("_No entities extracted._")
        lines.append("")
    else:
        lines.append("| Kind | Indicator | Verdict | Entity ID |")
        lines.append("|---|---|---|---|")
        for ent in entities:
            val = _format_ioc(ent, defang_iocs=defang_iocs)
            lines.append(f"| `{ent.kind}` | `{val}` | `{ent.verdict.value}` | `{ent.id}` |")
        lines.append("")

    # Citation Ledger
    lines.extend(["## Citation Ledger", ""])
    if not ledger_rows:
        lines.append("_No citations referenced._")
        lines.append("")
    else:
        lines.append("| Ref | Type | Target ID | Provenance |")
        lines.append("|---|---|---|---|")
        for label, ctype, tid, prov in ledger_rows:
            lines.append(f"| `[{label}]` | `{ctype}` | `{tid}` | {_escape_md_inline(prov)} |")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_report_html(
    *,
    title: str,
    handle: CaseHandle,
    findings: list[Finding],
    citations_by_finding: dict[str, list[FindingCitation]],
    events_by_id: dict[str, EffectiveEvent],
    artifacts_by_id: dict[str, Artifact],
    entities: list[Entity],
    broken_ids: list[str],
    audit_head_seq: int,
    audit_head_hash: str,
    defang_iocs: bool,
    mitre_index: MitreAttackIndex | None,
) -> str:
    """Render XSS-safe, CSP-locked, self-contained HTML Incident Response report."""
    def esc(value: Any) -> str:
        return html.escape(str(value), quote=True)
    generated = format_utc_iso(utc_now())
    broken_set = set(broken_ids)
    evt_labels: dict[str, str] = {}
    art_labels: dict[str, str] = {}
    ledger_rows: list[tuple[str, str, str, str]] = []
    seen_ledger_labels: set[str] = set()

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{REPORT_CSP_POLICY}">',
        f"<title>{esc(title)}</title>",
        "<style>",
        "body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;"
        "padding:0 1rem;color:#111;line-height:1.5}",
        "h1,h2,h3{color:#0f172a}code{background:#f1f5f9;padding:0.1rem 0.3rem;border-radius:3px}",
        "table{border-collapse:collapse;width:100%;margin:1rem 0}"
        "th,td{border:1px solid #cbd5e1;padding:0.4rem 0.6rem;text-align:left}",
        "th{background:#f8fafc}.warn{background:#fef2f2;border:1px solid #dc2626;"
        "padding:0.75rem;color:#991b1b;margin:1rem 0}",
        ".meta{background:#f8fafc;border:1px solid #e2e8f0;padding:0.75rem 1rem;border-radius:4px}",
        ".finding{border-left:3px solid #334155;padding-left:1rem;margin:1.25rem 0}",
        "</style>",
        "</head>",
        "<body>",
        f"<h1>{esc(title)}</h1>",
        '<div class="meta">',
        f"<p><strong>Case ID:</strong> <code>{esc(handle.case.id)}</code> | ",
        f"<strong>Name:</strong> {esc(handle.case.name)} | ",
        f"<strong>TLP:</strong> <code>TLP:{esc(handle.case.tlp_level.value)}</code> | ",
        f"<strong>Offline Only:</strong> <code>{esc(handle.case.offline_only)}</code></p>",
        f"<p><strong>Generated (UTC):</strong> <code>{esc(generated)}</code> | ",
        f"<strong>Audit Head:</strong> seq <code>{audit_head_seq}</code> / "
        f"<code>{esc(audit_head_hash)}</code> | ",
        f"<strong>IOC Mode:</strong> <code>{'defanged' if defang_iocs else 'raw'}</code></p>",
        "</div>",
    ]

    if broken_ids:
        parts.append(
            '<div class="warn"><strong>[WARNING: CITATION BROKEN]</strong> '
            f"{len(broken_ids)} finding(s) have broken or unverified citations: "
            + ", ".join(f"<code>{esc(fid)}</code>" for fid in broken_ids)
            + "</div>"
        )

    confirmed_cnt = sum(1 for f in findings if f.status == FindingStatus.CONFIRMED)
    parts.append("<h2>Executive Summary</h2>")
    parts.append(
        f"<p>Findings: <strong>{len(findings)}</strong> ({confirmed_cnt} confirmed) | "
        f"Artifacts: <strong>{len(artifacts_by_id)}</strong> | "
        f"Canonical Observables: <strong>{len(entities)}</strong>.</p>"
    )

    parts.append("<h2>Findings &amp; Evidence</h2>")
    if not findings:
        parts.append("<p><em>No findings recorded.</em></p>")
    else:
        for finding in findings:
            warn_badge = (
                ' <span class="warn">[WARNING: CITATION BROKEN]</span>'
                if finding.id in broken_set
                else ""
            )
            parts.append('<div class="finding">')
            parts.append(
                f"<h3>{esc(finding.id)}: {_render_inline_safe(finding.title)}{warn_badge}</h3>"
            )
            parts.append(
                f"<p><strong>Status:</strong> <code>{esc(finding.status.value)}</code> | "
                f"<strong>Confidence:</strong> <code>{finding.confidence:.2f}</code> | "
                f"<strong>Author:</strong> <code>{esc(finding.created_by)}</code></p>"
            )
            if finding.mitre_techniques:
                parts.append(
                    "<p><strong>MITRE ATT&amp;CK:</strong> "
                    + ", ".join(f"<code>{esc(t)}</code>" for t in finding.mitre_techniques)
                    + "</p>"
                )
            if finding.summary:
                parts.append(f"<p>{_render_inline_safe(finding.summary)}</p>")

            cits = citations_by_finding.get(finding.id, [])
            if not cits:
                parts.append("<p><em>No citations attached.</em></p>")
            else:
                parts.append("<ul>")
                for cit in cits:
                    if cit.target_type == CitationTargetType.EVENT:
                        label = evt_labels.setdefault(
                            cit.target_id, f"EVT-{len(evt_labels) + 1:03d}"
                        )
                        anchor_id = label.lower()
                        ev = events_by_id.get(cit.target_id)
                        if ev is not None:
                            ts = format_utc_iso(ev.effective_timestamp_utc)
                            detail = ev.summary or cit.excerpt or "(no summary)"
                            if label not in seen_ledger_labels:
                                seen_ledger_labels.add(label)
                                ledger_rows.append(
                                    (label, "event", cit.target_id, f"{ts} | {ev.source_type}")
                                )
                            parts.append(
                                f'<li><a href="#{esc(anchor_id)}"><code>[{esc(label)}]</code></a> '
                                f"(<code>{esc(cit.target_id)}</code>, <code>{esc(ts)}</code>) — "
                                f"{_render_inline_safe(detail)}</li>"
                            )
                        else:
                            if label not in seen_ledger_labels:
                                seen_ledger_labels.add(label)
                                ledger_rows.append((label, "event", cit.target_id, "MISSING"))
                            parts.append(
                                f'<li><a href="#{esc(anchor_id)}"><code>[{esc(label)}]</code></a> '
                                f"(<code>{esc(cit.target_id)}</code>) — "
                                "<strong>[WARNING: MISSING EVENT]</strong></li>"
                            )
                    else:
                        label = art_labels.setdefault(
                            cit.target_id, f"ART-{len(art_labels) + 1:03d}"
                        )
                        anchor_id = label.lower()
                        art = artifacts_by_id.get(cit.target_id)
                        if art is not None:
                            if label not in seen_ledger_labels:
                                seen_ledger_labels.add(label)
                                ledger_rows.append(
                                    (
                                        label,
                                        "artifact",
                                        cit.target_id,
                                        f"{art.original_name} ({art.sha256[:16]}...)",
                                    )
                                )
                            excerpt_html = (
                                f" — {_render_inline_safe(cit.excerpt)}" if cit.excerpt else ""
                            )
                            parts.append(
                                f'<li><a href="#{esc(anchor_id)}"><code>[{esc(label)}]</code></a> '
                                f"(<code>{esc(cit.target_id)}</code>, "
                                f"<code>{esc(art.sha256[:16])}...</code>) "
                                f"{esc(art.original_name)}{excerpt_html}</li>"
                            )
                        else:
                            if label not in seen_ledger_labels:
                                seen_ledger_labels.add(label)
                                ledger_rows.append((label, "artifact", cit.target_id, "MISSING"))
                            parts.append(
                                f'<li><a href="#{esc(anchor_id)}"><code>[{esc(label)}]</code></a> '
                                f"(<code>{esc(cit.target_id)}</code>) — "
                                "<strong>[WARNING: MISSING ARTIFACT]</strong></li>"
                            )
                parts.append("</ul>")
            parts.append("</div>")

    mitre_ids = sorted(
        {tid.strip().upper() for f in findings for tid in f.mitre_techniques if tid.strip()}
    )
    parts.append("<h2>MITRE ATT&amp;CK Mapping</h2>")
    if not mitre_ids:
        parts.append("<p><em>No MITRE ATT&amp;CK techniques mapped.</em></p>")
    else:
        parts.append("<table><thead><tr><th>ID</th><th>Name</th><th>Tactics</th><th>Platforms</th></tr></thead><tbody>")
        for tid in mitre_ids:
            entry = mitre_index.get(tid) if mitre_index is not None else None
            if entry is not None:
                parts.append(
                    f"<tr><td><code>{esc(entry.attack_id)}</code></td>"
                    f"<td>{esc(entry.name)}</td>"
                    f"<td>{esc(', '.join(entry.tactics) or '-')}</td>"
                    f"<td>{esc(', '.join(entry.platforms) or '-')}</td></tr>"
                )
            else:
                parts.append(
                    f"<tr><td><code>{esc(tid)}</code></td>"
                    "<td>(unknown offline ID)</td><td>-</td><td>-</td></tr>"
                )
        parts.append("</tbody></table>")

    parts.append("<h2>IOC Appendix</h2>")
    if not entities:
        parts.append("<p><em>No entities extracted.</em></p>")
    else:
        parts.append(
            "<table><thead><tr><th>Kind</th><th>Indicator</th>"
            "<th>Verdict</th><th>Entity ID</th></tr></thead><tbody>"
        )
        for ent in entities:
            val = _format_ioc(ent, defang_iocs=defang_iocs)
            parts.append(
                f"<tr><td><code>{esc(ent.kind)}</code></td>"
                f"<td><code>{esc(val)}</code></td>"
                f"<td><code>{esc(ent.verdict.value)}</code></td>"
                f"<td><code>{esc(ent.id)}</code></td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append("<h2>Citation Ledger</h2>")
    if not ledger_rows:
        parts.append("<p><em>No citations referenced.</em></p>")
    else:
        parts.append(
            "<table><thead><tr><th>Ref</th><th>Type</th>"
            "<th>Target ID</th><th>Provenance</th></tr></thead><tbody>"
        )
        for label, ctype, tid, prov in ledger_rows:
            anchor_id = label.lower()
            parts.append(
                f'<tr id="{esc(anchor_id)}"><td><code>[{esc(label)}]</code></td>'
                f"<td><code>{esc(ctype)}</code></td>"
                f"<td><code>{esc(tid)}</code></td>"
                f"<td>{esc(prov)}</td></tr>"
            )
        parts.append("</tbody></table>")

    parts.extend(["</body>", "</html>", ""])
    return "\n".join(parts)


def export_report(
    handle: CaseHandle,
    *,
    fmt: Literal["md", "html"],
    output_path: Path | None = None,
    title: str | None = None,
    defang_iocs: bool = True,
    strict_citations: bool = True,
    mitre_index: MitreAttackIndex | None = None,
    actor_id: str = "analyst",
) -> ReportExportResult:
    """Verify citations and audit chain, compile MD/HTML report, save atomically, and audit."""
    if fmt not in {"md", "html"}:
        raise ExportError(f"Unsupported report format {fmt!r}; expected 'md' or 'html'.")

    chain_status = handle.audit.verify_chain(handle.case.id)
    handle.repo.verify_finding_citations(handle.case.id, handle.timeline)
    findings, citations_by_finding, events_by_id, artifacts_by_id, broken_ids = (
        _collect_citation_bundle(handle)
    )
    if broken_ids and strict_citations:
        raise CitationIntegrityError(
            "Cannot export cited report; broken or unverified citations "
            f"on finding(s): {broken_ids}"
        )

    active_mitre = mitre_index
    if active_mitre is None:
        try:
            active_mitre = MitreAttackIndex.load()
        except MitreDataError:
            active_mitre = None

    report_title = title or f"Incident Response Report: {handle.case.name}"
    entities = handle.repo.list_entities(handle.case.id)
    ext = "html" if fmt == "html" else "md"
    default_filename = f"ir_report_{handle.case.id}.{ext}"
    target_path, relpath = resolve_export_path(
        handle, output_path, default_filename=default_filename
    )

    kwargs: dict[str, Any] = {
        "title": report_title,
        "handle": handle,
        "findings": findings,
        "citations_by_finding": citations_by_finding,
        "events_by_id": events_by_id,
        "artifacts_by_id": artifacts_by_id,
        "entities": entities,
        "broken_ids": broken_ids,
        "audit_head_seq": chain_status.head_seq,
        "audit_head_hash": chain_status.head_hash,
        "defang_iocs": defang_iocs,
        "mitre_index": active_mitre,
    }
    rendered = (
        render_report_html(**kwargs) if fmt == "html" else render_report_markdown(**kwargs)
    )
    raw_bytes = rendered.encode("utf-8")
    atomic_write_bytes(target_path, raw_bytes)

    note_report_id: str | None = None
    if relpath is not None:
        existing_notes = handle.repo.list_notes_reports(handle.case.id)
        existing_match = next((n for n in existing_notes if n.relpath == relpath), None)
        note_kwargs: dict[str, Any] = {
            "case_id": handle.case.id,
            "kind": NoteReportKind.REPORT,
            "title": report_title,
            "relpath": relpath,
            "created_by": actor_id,
        }
        if existing_match is not None:
            note_kwargs["id"] = existing_match.id
        saved_note = handle.repo.upsert_note_report(NoteReport(**note_kwargs))
        note_report_id = saved_note.id

    citations_count = sum(len(v) for v in citations_by_finding.values())
    handle.audit.append(
        handle.case.id,
        actor_id,
        "report_exported",
        payload={
            "format": fmt,
            "output_path": str(target_path),
            "relpath": relpath,
            "note_report_id": note_report_id,
            "findings_count": len(findings),
            "citations_count": citations_count,
            "broken_finding_ids": broken_ids,
            "defang_iocs": defang_iocs,
            "size_bytes": len(raw_bytes),
        },
    )
    handle.manifest = load_case_manifest(handle.case_dir)

    return ReportExportResult(
        case_id=handle.case.id,
        format=fmt,
        output_path=str(target_path),
        relpath=relpath,
        note_report_id=note_report_id,
        findings_count=len(findings),
        citations_count=citations_count,
        broken_finding_ids=broken_ids,
        defanged=defang_iocs,
        audit_head_seq=chain_status.head_seq,
        audit_head_hash=chain_status.head_hash,
        size_bytes=len(raw_bytes),
    )
