using System.Text.RegularExpressions;
using VScanHostCheck.Models;

namespace VScanHostCheck;

/// <summary>為一筆發現產生「查最新情報」的權威來源連結：
/// 含 CVE 的直接連到 NVD 漏洞頁；其餘連到搜尋結果（廠商/官方公告）。
/// 獨立 C# 工具沒有內建 LLM，故提供來源連結而非自動摘要。</summary>
public static class AdvisoryLinks
{
    public static string For(CheckResult r)
    {
        var cve = ExtractCve(r.Title);
        if (cve is not null)
            return $"https://nvd.nist.gov/vuln/detail/{cve}";
        var q = Uri.EscapeDataString($"{r.Title} Windows 資安 修復 advisory");
        return $"https://www.bing.com/search?q={q}";
    }

    private static string? ExtractCve(string s)
    {
        var m = Regex.Match(s, @"CVE-\d{4}-\d+", RegexOptions.IgnoreCase);
        return m.Success ? m.Value.ToUpperInvariant() : null;
    }
}
