"""Pure-Python PDF 1.4 report renderer (zero external dependencies)."""
from __future__ import annotations

import textwrap

from aegisai.models import AIAnalysis, Asset, Finding, Severity


def _esc(text: str) -> str:
    ascii_safe = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_bytes(lines: list[tuple[str, bool]]) -> bytes:
    """Build a multi-page A4 PDF from (text, is_bold) lines."""
    pages_content: list[str] = []
    y = 790
    buf: list[str] = ["BT"]

    for text, bold in lines:
        if y < 56:
            buf.append("ET")
            pages_content.append("\n".join(buf))
            buf = ["BT"]
            y = 790
        font = "/F2" if bold else "/F1"
        size = 13 if bold and text.startswith("AegisAI") else (11 if bold else 9.5)
        buf.append(f"{font} {size} Tf 48 {y} Td ({_esc(text)}) Tj 0 0 Td")
        # Reset text matrix per line for predictable positioning
        buf[-1] = f"1 0 0 1 48 {y} Tm {font} {size} Tf ({_esc(text)}) Tj"
        y -= 16 if bold else 13

    buf.append("ET")
    pages_content.append("\n".join(buf))

    objects: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: F1, 4: F2
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_ids = []
    next_id = 5
    page_objs: list[bytes] = []
    for content in pages_content:
        c_bytes = content.encode("latin-1")
        p_id = next_id
        c_id = next_id + 1
        next_id += 2
        page_ids.append(p_id)
        page_objs.append(
            f"{p_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {c_id} 0 R >>\nendobj\n".encode("latin-1")
        )
        page_objs.append(
            f"{c_id} 0 obj\n<< /Length {len(c_bytes)} >>\nstream\n".encode("latin-1")
            + c_bytes
            + b"\nendstream\nendobj\n"
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("latin-1"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
    objects.extend(page_objs)

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return bytes(out)


def render_pdf(asset: Asset, findings: list[Finding], ai: AIAnalysis | None = None) -> bytes:
    """Render an AegisAI security report as PDF bytes."""
    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    lines: list[tuple[str, bool]] = [
        ("AegisAI Security Report", True),
        (f"Target: {asset.source} ({len(asset.services)} services)", False),
        (
            f"Summary: Critical={counts[Severity.CRITICAL]}  High={counts[Severity.HIGH]}  "
            f"Medium={counts[Severity.MEDIUM]}  Low={counts[Severity.LOW]}",
            True,
        ),
        ("", False),
    ]

    if ai:
        lines.append(("AI Analysis", True))
        for w in textwrap.wrap(ai.summary, 88):
            lines.append((w, False))
        for idx, p in enumerate(ai.priorities, 1):
            lines.append((f"{idx}. [{p.risk.value.upper()}] {', '.join(p.finding_ids)}", True))
            for w in textwrap.wrap(f"Why: {p.why}", 86):
                lines.append((w, False))
            for w in textwrap.wrap(f"Fix: {p.fix}", 86):
                lines.append((w, False))
        lines.append(("", False))

    lines.append((f"Findings ({len(findings)})", True))
    if not findings:
        lines.append(("No findings. All deterministic checks passed.", False))
    for f in findings:
        lines.append((f"[{f.severity.value.upper()}] {f.title} ({f.service}) - {f.id}", True))
        for w in textwrap.wrap(f"Evidence: {f.evidence}", 86):
            lines.append((w, False))
        for w in textwrap.wrap(f"Remediation: {f.remediation}", 86):
            lines.append((w, False))
        lines.append((f"Ref: {f.standard_ref}", False))
        lines.append(("", False))

    return _build_pdf_bytes(lines)
