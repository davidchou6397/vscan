"""PDF report export (CJK-capable).

Uses reportlab with a built-in Adobe CJK font (STSong-Light) so Chinese renders
without shipping a font file. Produces a structured PDF: cover + scope, score
summary, external and internal findings tables.

Requires reportlab.
"""
from __future__ import annotations

import os

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
)

# Prefer embedding a real CJK TrueType font so the PDF renders on ANY viewer.
# Fall back to the non-embedded Adobe CID font only if none is found (that
# fallback needs the Adobe Asian font pack on the reader's side).
_CJK_CANDIDES = [
    os.environ.get("VSCAN_PDF_FONT", ""),
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/System/Library/Fonts/PingFang.ttc",
]
_FONT = "STSong-Light"
_registered = False


def _ttc_face_index(path: str) -> int:
    """Find a Traditional-Chinese (else Simplified, else first) face in a TTC."""
    try:
        from fontTools.ttLib import TTCollection
        faces = TTCollection(path).fonts
    except Exception:
        return 0
    sc = None
    for i, font in enumerate(faces):
        name = font["name"].getDebugName(1) or ""
        if "TC" in name and "Mono" not in name:
            return i
        if sc is None and "SC" in name and "Mono" not in name:
            sc = i
    return sc if sc is not None else 0


def _ensure_font():
    """Register the best available CJK font; return the registered font name."""
    global _FONT, _registered
    if _registered:
        return _FONT
    for path in _CJK_CANDIDES:
        if path and os.path.exists(path):
            try:
                idx = _ttc_face_index(path) if path.lower().endswith(".ttc") else 0
                pdfmetrics.registerFont(TTFont("VScanCJK", path, subfontIndex=idx))
                _FONT = "VScanCJK"
                _registered = True
                return _FONT
            except Exception:
                continue
    # Last resort: non-embedded CID font (needs Asian font pack to display).
    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
    _FONT = "STSong-Light"
    _registered = True
    return _FONT


_SEV_COLOR = {
    "CRITICAL": colors.HexColor("#8e1b1b"), "HIGH": colors.HexColor("#c0392b"),
    "MEDIUM": colors.HexColor("#d68910"), "LOW": colors.HexColor("#2e86c1"),
    "INFO": colors.HexColor("#7f8c8d"),
}
_SEV_LABEL = {"CRITICAL": "嚴重", "HIGH": "高", "MEDIUM": "中", "LOW": "低", "INFO": "資訊"}
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_VERIF = {"detected": "掃描發現", "verified": "已驗證", "info": "參考"}


def _styles():
    _ensure_font()
    ss = getSampleStyleSheet()
    base = ParagraphStyle("cjk", parent=ss["Normal"], fontName=_FONT, fontSize=9, leading=13)
    return {
        "title": ParagraphStyle("t", parent=base, fontSize=20, leading=26),
        "h2": ParagraphStyle("h2", parent=base, fontSize=13, leading=18, spaceBefore=10),
        "sub": ParagraphStyle("s", parent=base, fontSize=8, textColor=colors.HexColor("#666666")),
        "body": base,
        "cell": ParagraphStyle("c", parent=base, fontSize=8, leading=11),
    }


def _findings_table(findings, reviewed, st):
    headers = ["風險", "項目與建議", "標的", "狀態"]
    if reviewed:
        headers.append("複核")
    data = [[Paragraph(f"<b>{h}</b>", st["cell"]) for h in headers]]

    for f in sorted(findings, key=lambda x: _SEV_ORDER.get(x["severity"], 9)):
        detail = f"<b>{_esc(f['title'])}</b>"
        if f.get("description"):
            detail += f"<br/>{_esc(f['description'])}"
        if f.get("cve_ids"):
            detail += f"<br/><font color='#8e1b1b'>{', '.join(f['cve_ids'])}</font>"
        if f.get("recommendation"):
            detail += f"<br/><font color='#1a5276'>建議：{_esc(f['recommendation'])}</font>"
        row = [
            Paragraph(_SEV_LABEL.get(f["severity"], f["severity"]), st["cell"]),
            Paragraph(detail, st["cell"]),
            Paragraph(_esc(f["target"]), st["cell"]),
            Paragraph(_VERIF.get(f.get("verification", "detected"), "—"), st["cell"]),
        ]
        if reviewed:
            row.append(Paragraph(f.get("disposition_label", "尚未複核"), st["cell"]))
        data.append(row)

    widths = [16*mm, 95*mm, 32*mm, 20*mm] + ([18*mm] if reviewed else [])
    # fit page width
    total = sum(widths)
    avail = 180*mm
    widths = [w*avail/total for w in widths]
    t = Table(data, colWidths=widths, repeatRows=1)
    style = [
        ("FONTNAME", (0, 0), (-1, -1), _FONT),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#dddddd")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f2f2f2")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fbfbfb")]),
    ]
    for i, f in enumerate(sorted(findings, key=lambda x: _SEV_ORDER.get(x["severity"], 9)), 1):
        style.append(("TEXTCOLOR", (0, i), (0, i), _SEV_COLOR.get(f["severity"], _SEV_COLOR["INFO"])))
    t.setStyle(TableStyle(style))
    return t


def _esc(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_pdf(report: dict, path: str) -> str:
    st = _styles()
    meta = report.get("meta", {})
    reviewed = "review" in report
    story = []

    story.append(Paragraph("系統風險評估報告", st["title"]))
    story.append(Paragraph(
        f"VScan · 產生時間 {_esc(report.get('generated_at',''))} · 客戶：{_esc(meta.get('client','—'))}",
        st["sub"]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("授權範圍聲明", st["h2"]))
    story.append(Paragraph(_esc(meta.get("scope", "（未填寫授權範圍）")), st["body"]))
    story.append(Paragraph(
        "本報告僅針對上述經授權之標的進行非破壞性檢測，未執行任何入侵或破壞性利用行為。", st["sub"]))

    if reviewed and report["review"].get("signoff"):
        so = report["review"]["signoff"]
        story.append(Paragraph("複核簽核", st["h2"]))
        story.append(Paragraph(
            f"結果：{_esc(report['review'].get('signoff_label', so['decision']))}　"
            f"複核人：{_esc(so.get('reviewer','—'))}", st["body"]))

    story.append(Paragraph("風險摘要", st["h2"]))
    scores = report.get("scores", {})
    for key, label in (("external", "外網"), ("internal", "內網"), ("combined", "整體")):
        s = scores.get(key)
        if s:
            story.append(Paragraph(
                f"{label}：{s['grade']} 級　風險分數 {s['score']}/100　"
                f"（嚴重 {s['counts']['CRITICAL']}、高 {s['counts']['HIGH']}、"
                f"中 {s['counts']['MEDIUM']}、低 {s['counts']['LOW']}）", st["body"]))

    findings = report.get("findings", [])
    story.append(Paragraph("外網檢測結果（模擬外部攻擊者）", st["h2"]))
    story.append(_findings_table([f for f in findings if f["scan_type"] == "external"], reviewed, st))
    story.append(Paragraph("內網檢測結果（模擬已入侵情境）", st["h2"]))
    story.append(_findings_table([f for f in findings if f["scan_type"] == "internal"], reviewed, st))

    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "「掃描發現」為工具比對結果（可能有誤報）；「已驗證」為非破壞性確認。"
        "本報告為自動化掃描結果，建議搭配人工複核與簽核。", st["sub"]))

    SimpleDocTemplate(
        path, pagesize=A4,
        leftMargin=15*mm, rightMargin=15*mm, topMargin=18*mm, bottomMargin=18*mm,
    ).build(story)
    return path
