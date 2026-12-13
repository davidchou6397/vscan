"""Word (.docx) report export.

Renders the same report structure as the JSON/HTML outputs into a Word
document: cover with scope statement, score summary, then external and internal
findings tables, with review/disposition columns when the report has been
reviewed.

Requires python-docx.
"""
from __future__ import annotations

from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH

_SEV_RGB = {
    "CRITICAL": RGBColor(0x8E, 0x1B, 0x1B), "HIGH": RGBColor(0xC0, 0x39, 0x2B),
    "MEDIUM": RGBColor(0xD6, 0x89, 0x10), "LOW": RGBColor(0x2E, 0x86, 0xC1),
    "INFO": RGBColor(0x7F, 0x8C, 0x8D),
}
_SEV_LABEL = {"CRITICAL": "嚴重", "HIGH": "高", "MEDIUM": "中", "LOW": "低", "INFO": "資訊"}
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _score_line(doc, title, s):
    p = doc.add_paragraph()
    r = p.add_run(f"{title}：{s['grade']} 級　風險分數 {s['score']}/100　"
                  f"（嚴重 {s['counts']['CRITICAL']}、高 {s['counts']['HIGH']}、"
                  f"中 {s['counts']['MEDIUM']}、低 {s['counts']['LOW']}）")
    r.font.size = Pt(11)


def _findings_table(doc, findings, reviewed):
    if not findings:
        doc.add_paragraph("此範圍未發現問題。")
        return
    cols = 4 + (1 if reviewed else 0)
    table = doc.add_table(rows=1, cols=cols)
    table.style = "Light Grid Accent 1"
    hdr = table.rows[0].cells
    headers = ["風險", "項目與建議", "標的", "狀態"]
    if reviewed:
        headers.append("複核")
    for i, h in enumerate(headers):
        hdr[i].text = h

    for f in sorted(findings, key=lambda x: _SEV_ORDER.get(x["severity"], 9)):
        cells = table.add_row().cells
        sev_run = cells[0].paragraphs[0].add_run(_SEV_LABEL.get(f["severity"], f["severity"]))
        sev_run.font.color.rgb = _SEV_RGB.get(f["severity"], _SEV_RGB["INFO"])
        sev_run.font.bold = True

        c1 = cells[1]
        c1.paragraphs[0].add_run(f["title"]).bold = True
        if f.get("description"):
            c1.add_paragraph(f["description"]).runs[0].font.size = Pt(9)
        if f.get("cve_ids"):
            c1.add_paragraph("CVE: " + ", ".join(f["cve_ids"])).runs[0].font.size = Pt(9)
        if f.get("recommendation"):
            rec = c1.add_paragraph("建議：" + f["recommendation"])
            rec.runs[0].font.size = Pt(9)

        cells[2].text = f["target"]
        verif = {"detected": "掃描發現", "verified": "已驗證", "info": "參考"}
        cells[3].text = verif.get(f.get("verification", "detected"), "—")
        if reviewed:
            cells[4].text = f.get("disposition_label", "尚未複核")


def build_docx(report: dict, path: str) -> str:
    doc = Document()
    meta = report.get("meta", {})
    reviewed = "review" in report

    title = doc.add_heading("系統風險評估報告", level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT
    sub = doc.add_paragraph(
        f"VScan ·  產生時間 {report.get('generated_at', '')} ·  客戶：{meta.get('client', '—')}")
    sub.runs[0].font.size = Pt(9)
    sub.runs[0].font.color.rgb = RGBColor(0x66, 0x66, 0x66)

    # scope statement
    doc.add_heading("授權範圍聲明", level=2)
    doc.add_paragraph(meta.get("scope", "（未填寫授權範圍）"))
    doc.add_paragraph("本報告僅針對上述經授權之標的進行非破壞性檢測，未執行任何入侵或破壞性利用行為。"
                      ).runs[0].font.size = Pt(9)

    # sign-off, if present
    if reviewed and report["review"].get("signoff"):
        so = report["review"]["signoff"]
        doc.add_heading("複核簽核", level=2)
        doc.add_paragraph(f"結果：{report['review'].get('signoff_label', so['decision'])}　"
                          f"複核人：{so.get('reviewer', '—')}")
        if so.get("note"):
            doc.add_paragraph(so["note"]).runs[0].font.size = Pt(9)

    # scores
    doc.add_heading("風險摘要", level=2)
    scores = report.get("scores", {})
    for key, label in (("external", "外網"), ("internal", "內網"), ("combined", "整體")):
        if key in scores:
            _score_line(doc, label, scores[key])
    if reviewed:
        ec = report["review"]["effective_counts"]
        doc.add_paragraph(
            f"（扣除誤報/已修補後有效風險：嚴重 {ec['CRITICAL']}、高 {ec['HIGH']}、"
            f"中 {ec['MEDIUM']}、低 {ec['LOW']}）").runs[0].font.size = Pt(9)

    findings = report.get("findings", [])
    doc.add_heading("外網檢測結果（模擬外部攻擊者）", level=2)
    _findings_table(doc, [f for f in findings if f["scan_type"] == "external"], reviewed)
    doc.add_heading("內網檢測結果（模擬已入侵情境）", level=2)
    _findings_table(doc, [f for f in findings if f["scan_type"] == "internal"], reviewed)

    note = doc.add_paragraph(
        "「掃描發現」為工具比對結果（可能有誤報）；「已驗證」為非破壞性確認。"
        "本報告為自動化掃描結果，建議搭配人工複核與簽核。")
    note.runs[0].font.size = Pt(8)
    note.runs[0].font.color.rgb = RGBColor(0x99, 0x99, 0x99)

    doc.save(path)
    return path
