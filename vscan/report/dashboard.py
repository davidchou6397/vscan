"""Self-contained HTML dashboard.

Renders a one-page dashboard from the report structure: score cards per vantage
point, and a severity-by-vantage bar chart drawn as inline SVG (no external
assets, works offline). Severity uses a reserved status palette; every bar
carries a text label, so identity never rests on colour alone.

Embed this in the SaaS UI or export it as a standalone file.
"""
from __future__ import annotations

import html

# Reserved status palette (not categorical) — each always shown with its label.
_SEV = [
    ("CRITICAL", "嚴重", "#8e1b1b"),
    ("HIGH", "高", "#c0392b"),
    ("MEDIUM", "中", "#d68910"),
    ("LOW", "低", "#2e86c1"),
    ("INFO", "資訊", "#7f8c8d"),
]
_GRADE_COLOR = {"A": "#1e8449", "B": "#58d68d", "C": "#d68910", "D": "#e67e22", "F": "#c0392b"}


def _score_card(title, s):
    g = s["grade"]
    return f"""
    <div class="card">
      <div class="ct">{html.escape(title)}</div>
      <div class="grade" style="color:{_GRADE_COLOR[g]}">{g}</div>
      <div class="sc">風險分數 {s['score']} / 100</div>
      <div class="tot">{s['total']} 項發現</div>
    </div>"""


def _bar_row(label, counts, max_total):
    total = sum(counts.get(k, 0) for k, _, _ in _SEV) or 0
    width_pct = (total / max_total * 100) if max_total else 0
    segs = ""
    for key, zh, color in _SEV:
        n = counts.get(key, 0)
        if n <= 0:
            continue
        seg_pct = n / total * 100 if total else 0
        segs += (f'<span class="seg" style="width:{seg_pct:.1f}%;background:{color}" '
                 f'title="{zh} {n}">{zh} {n}</span>')
    if not segs:
        segs = '<span class="seg empty">無</span>'
    return f"""
    <div class="row">
      <div class="rlabel">{html.escape(label)}</div>
      <div class="track" style="width:{max(width_pct,4):.1f}%">{segs}</div>
      <div class="rtotal">{total}</div>
    </div>"""


def _legend():
    items = "".join(
        f'<span class="lg"><i style="background:{c}"></i>{zh}</span>'
        for _, zh, c in _SEV)
    return f'<div class="legend">{items}</div>'


def render_dashboard(report: dict) -> str:
    meta = report.get("meta", {})
    scores = report.get("scores", {})
    findings = report.get("findings", [])

    def counts(scan_type):
        c = {k: 0 for k, _, _ in _SEV}
        for f in findings:
            if f["scan_type"] == scan_type:
                c[f["severity"]] += 1
        return c
    ext_c, int_c = counts("external"), counts("internal")
    max_total = max(sum(ext_c.values()), sum(int_c.values()), 1)

    reviewed = "review" in report
    review_html = ""
    if reviewed:
        r = report["review"]
        ec = r["effective_counts"]
        so = r.get("signoff_label") or "尚未簽核"
        review_html = f"""
        <div class="review">
          <strong>複核狀態：</strong>{html.escape(so)}
          已複核 {r['reviewed']}/{r['total']} 項
          有效風險：嚴重 {ec['CRITICAL']}、高 {ec['HIGH']}、中 {ec['MEDIUM']}、低 {ec['LOW']}
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<title>VScan 風險儀表板</title>
<style>
  body {{ font-family:"Noto Sans TC","PingFang TC","Microsoft JhengHei",sans-serif;
         background:#fafafa; color:#1f2937; margin:0; padding:28px; }}
  h1 {{ font-size:20px; margin:0 0 2px; }}
  .sub {{ color:#6b7280; font-size:12px; margin-bottom:18px; }}
  .cards {{ display:flex; gap:14px; margin-bottom:22px; }}
  .card {{ flex:1; background:#fff; border:1px solid #e5e7eb; border-radius:12px;
           padding:16px; text-align:center; }}
  .ct {{ font-size:13px; color:#6b7280; }}
  .grade {{ font-size:44px; font-weight:800; line-height:1.15; }}
  .sc {{ font-size:13px; }} .tot {{ font-size:11px; color:#9ca3af; margin-top:4px; }}
  .panel {{ background:#fff; border:1px solid #e5e7eb; border-radius:12px; padding:18px; }}
  .ptitle {{ font-size:14px; font-weight:600; margin-bottom:14px; }}
  .row {{ display:flex; align-items:center; gap:10px; margin:10px 0; }}
  .rlabel {{ width:120px; font-size:13px; color:#374151; }}
  .track {{ display:flex; height:26px; border-radius:6px; overflow:hidden;
            background:#f3f4f6; min-width:40px; }}
  .seg {{ display:flex; align-items:center; justify-content:center; color:#fff;
          font-size:11px; white-space:nowrap; border-right:2px solid #fff; }}
  .seg.empty {{ color:#9ca3af; width:100%; }}
  .rtotal {{ font-size:13px; color:#374151; width:36px; text-align:right; }}
  .legend {{ margin-top:14px; display:flex; gap:14px; flex-wrap:wrap; }}
  .lg {{ font-size:12px; color:#4b5563; display:flex; align-items:center; gap:5px; }}
  .lg i {{ width:12px; height:12px; border-radius:3px; display:inline-block; }}
  .review {{ background:#eef6ff; border:1px solid #bcdcff; border-radius:10px;
             padding:12px; font-size:13px; margin-bottom:18px; }}
  footer {{ margin-top:18px; color:#9ca3af; font-size:11px; }}
</style></head>
<body>
  <h1>系統風險儀表板</h1>
  <div class="sub">VScan · {html.escape(report.get('generated_at',''))} · 客戶：{html.escape(meta.get('client','—'))}</div>
  {review_html}
  <div class="cards">
    {_score_card('外網', scores.get('external', {'grade':'A','score':0,'total':0}))}
    {_score_card('內網', scores.get('internal', {'grade':'A','score':0,'total':0}))}
    {_score_card('整體', scores.get('combined', {'grade':'A','score':0,'total':0}))}
  </div>
  <div class="panel">
    <div class="ptitle">各風險等級發現數（依檢測視角）</div>
    {_bar_row('外網 External', ext_c, max_total)}
    {_bar_row('內網 Internal', int_c, max_total)}
    {_legend()}
  </div>
  <footer>風險分數越高代表風險越大。條狀圖長度代表該視角發現總數，內部分段為各等級數量。</footer>
</body></html>"""


def write_dashboard(report: dict, path: str) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_dashboard(report))
    return path
