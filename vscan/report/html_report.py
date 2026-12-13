"""Chinese HTML report, printable to PDF (browser / weasyprint / wkhtmltopdf).

Renders external and internal sections separately, then a combined posture, to
mirror the two threat models. Self-contained (inline CSS), no external assets.
"""
from __future__ import annotations

import html

from ..core.models import ScanResult
from .json_report import build_report

_SEV_COLOR = {
    "CRITICAL": "#8e1b1b", "HIGH": "#c0392b", "MEDIUM": "#d68910",
    "LOW": "#2e86c1", "INFO": "#7f8c8d",
}
_GRADE_COLOR = {"A": "#1e8449", "B": "#58d68d", "C": "#d68910", "D": "#e67e22", "F": "#c0392b"}


def _score_card(title: str, s: dict) -> str:
    grade = s["grade"]
    return f"""
    <div class="card">
      <div class="card-title">{html.escape(title)}</div>
      <div class="grade" style="color:{_GRADE_COLOR[grade]}">{grade}</div>
      <div class="score">風險分數 {s['score']} / 100</div>
      <div class="counts">嚴重 {s['counts']['CRITICAL']} ·
        高 {s['counts']['HIGH']} · 中 {s['counts']['MEDIUM']} ·
        低 {s['counts']['LOW']}</div>
    </div>"""


def _finding_row(f: dict) -> str:
    color = _SEV_COLOR[f["severity"]]
    cves = " ".join(html.escape(c) for c in f["cve_ids"])
    verif = {"detected": "掃描發現", "verified": "已驗證", "info": "參考"}[f["verification"]]
    return f"""
    <tr>
      <td><span class="sev" style="background:{color}">{f['severity_label']}</span></td>
      <td><strong>{html.escape(f['title'])}</strong>
          <div class="desc">{html.escape(f['description'])}</div>
          {f'<div class="cve">{cves}</div>' if cves else ''}
          <div class="rec">建議：{html.escape(f['recommendation'])}</div></td>
      <td>{html.escape(f['target'])}</td>
      <td><span class="verif">{verif}</span></td>
    </tr>"""


def _section(title: str, findings: list[dict]) -> str:
    if not findings:
        rows = '<tr><td colspan="4" class="empty">此範圍未發現問題。</td></tr>'
    else:
        rows = "".join(_finding_row(f) for f in findings)
    return f"""
    <h2>{html.escape(title)}</h2>
    <table>
      <thead><tr><th>風險</th><th>項目</th><th>標的</th><th>狀態</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""


def render_html(result: ScanResult, meta: dict | None = None) -> str:
    report = build_report(result, meta)
    meta = report["meta"]
    ext = [f for f in report["findings"] if f["scan_type"] == "external"]
    int_ = [f for f in report["findings"] if f["scan_type"] == "internal"]
    scores = report["scores"]

    scope = html.escape(meta.get("scope", "（未填寫授權範圍）"))
    client = html.escape(meta.get("client", "—"))

    return f"""<!DOCTYPE html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<title>VScan 風險評估報告</title>
<style>
  body {{ font-family: "Noto Sans TC","PingFang TC","Microsoft JhengHei",sans-serif;
         color:#222; margin:0; padding:40px; line-height:1.6; }}
  h1 {{ font-size:26px; margin:0 0 4px; }}
  .sub {{ color:#666; margin-bottom:24px; }}
  .cards {{ display:flex; gap:16px; margin:24px 0; }}
  .card {{ flex:1; border:1px solid #e0e0e0; border-radius:10px; padding:18px; text-align:center; }}
  .card-title {{ font-size:14px; color:#666; }}
  .grade {{ font-size:48px; font-weight:800; line-height:1.1; }}
  .score {{ font-size:14px; color:#444; }}
  .counts {{ font-size:12px; color:#888; margin-top:6px; }}
  h2 {{ margin-top:34px; border-left:4px solid #2c3e50; padding-left:10px; font-size:19px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:12px; }}
  th,td {{ text-align:left; padding:10px; border-bottom:1px solid #eee; vertical-align:top; font-size:14px; }}
  th {{ background:#f7f7f7; font-size:13px; color:#555; }}
  .sev {{ color:#fff; padding:2px 8px; border-radius:4px; font-size:12px; white-space:nowrap; }}
  .desc {{ color:#555; font-size:13px; margin-top:4px; }}
  .rec {{ color:#1a5276; font-size:13px; margin-top:4px; }}
  .cve {{ color:#8e1b1b; font-size:12px; margin-top:2px; font-family:monospace; }}
  .verif {{ font-size:12px; color:#666; }}
  .empty {{ color:#999; text-align:center; padding:20px; }}
  .scope {{ background:#fff8e1; border:1px solid #ffe082; border-radius:8px;
            padding:14px; font-size:13px; margin:20px 0; }}
  footer {{ margin-top:40px; color:#999; font-size:12px; border-top:1px solid #eee; padding-top:12px; }}
</style></head>
<body>
  <h1>系統風險評估報告</h1>
  <div class="sub">VScan · 產生時間 {html.escape(report['generated_at'])} · 客戶：{client}</div>

  <div class="scope"><strong>授權範圍聲明：</strong>{scope}<br>
    本報告僅針對上述經授權之標的進行非破壞性檢測，未執行任何入侵或破壞性利用行為。</div>

  <div class="cards">
    {_score_card('外網 (External)', scores['external'])}
    {_score_card('內網 (Internal)', scores['internal'])}
    {_score_card('整體 (Combined)', scores['combined'])}
  </div>

  {_section('外網檢測結果（模擬外部攻擊者）', ext)}
  {_section('內網檢測結果（模擬已入侵情境）', int_)}

  <footer>標的：{html.escape('、'.join(report['targets']))}。
    風險分數越高代表風險越大。「掃描發現」為工具比對結果（可能有誤報），
    「已驗證」為非破壞性確認。本報告為自動化掃描結果，建議搭配人工複核與簽核。</footer>
</body></html>"""


def write_html(result: ScanResult, path: str, meta: dict | None = None) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(result, meta))
    return path
