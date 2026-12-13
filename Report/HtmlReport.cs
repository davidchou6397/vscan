using System.Net;
using System.Text;
using VScanHostCheck.Checks;
using VScanHostCheck.Models;

namespace VScanHostCheck.Report;

/// <summary>把檢查結果輸出成自包含的中文 HTML 報告（可列印成 PDF）。</summary>
public static class HtmlReport
{
    public static string Build(IReadOnlyList<CheckResult> results)
    {
        var (score, grade, counts) = HostScanner.Summarize(results);
        string gradeColor = grade switch
        {
            "A" => "#1e8449", "B" => "#58d68d", "C" => "#d68910",
            "D" => "#e67e22", _ => "#c0392b",
        };

        var sb = new StringBuilder();
        sb.Append("""
            <!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">
            <title>本機資安健檢報告</title><style>
            body{font-family:"Microsoft JhengHei","Noto Sans TC",sans-serif;color:#222;margin:0;padding:36px;}
            h1{font-size:22px;margin:0 0 2px;} .sub{color:#666;font-size:13px;margin-bottom:20px;}
            .card{display:inline-block;border:1px solid #e0e0e0;border-radius:10px;padding:16px 28px;text-align:center;margin-bottom:20px;}
            .grade{font-size:42px;font-weight:800;line-height:1.1;} .sc{font-size:13px;color:#444;}
            table{width:100%;border-collapse:collapse;margin-top:8px;}
            th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #eee;font-size:13px;vertical-align:top;}
            th{background:#f7f7f7;color:#555;} .sev{color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;white-space:nowrap;}
            .rec{color:#1a5276;font-size:12px;margin-top:3px;} footer{margin-top:28px;color:#999;font-size:11px;}
            </style></head><body>
            """);
        sb.Append("<h1>本機資安健檢報告</h1>");
        sb.Append($"<div class=\"sub\">VScan Host Check · {WebUtility.HtmlEncode(Environment.MachineName)} · {DateTime.Now:yyyy-MM-dd HH:mm}</div>");
        sb.Append($"<div class=\"card\"><div class=\"grade\" style=\"color:{gradeColor}\">{grade}</div>");
        sb.Append($"<div class=\"sc\">風險分數 {score} / 100</div>");
        sb.Append($"<div class=\"sc\">嚴重 {counts[Severity.Critical]} · 高 {counts[Severity.High]} · 中 {counts[Severity.Medium]} · 低 {counts[Severity.Low]}</div></div>");

        sb.Append("<table><thead><tr><th>風險</th><th>項目</th><th>說明與建議</th></tr></thead><tbody>");
        foreach (var r in results)
        {
            sb.Append("<tr><td><span class=\"sev\" style=\"background:");
            sb.Append(r.SeverityColor).Append("\">").Append(r.SeverityLabel).Append("</span></td>");
            sb.Append("<td><strong>").Append(WebUtility.HtmlEncode(r.Title)).Append("</strong><br>");
            sb.Append("<span style=\"color:#888;font-size:11px\">").Append(WebUtility.HtmlEncode(r.Category)).Append("</span></td>");
            sb.Append("<td>").Append(WebUtility.HtmlEncode(r.Detail));
            if (!string.IsNullOrEmpty(r.Recommendation))
                sb.Append("<div class=\"rec\">建議：").Append(WebUtility.HtmlEncode(r.Recommendation)).Append("</div>");
            sb.Append("</td></tr>");
        }
        sb.Append("</tbody></table>");
        sb.Append("<footer>本報告僅檢查本機設定狀態，未對外掃描或修改系統。風險分數越高代表風險越大。</footer>");
        sb.Append("</body></html>");
        return sb.ToString();
    }
}
