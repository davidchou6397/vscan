using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using VScanHostCheck.Checks;
using VScanHostCheck.Models;

namespace VScanHostCheck.Intel;

/// <summary>主動搜尋：列舉已安裝軟體，對每項查 NVD。優先用 CPE＋版本比對（精準），
/// 再以「版本是否落在 CVE 受影響範圍」過濾，大幅降低誤判；CPE 無結果才退回關鍵字，
/// 且只保留版本相符者。原始回應走本機快取（NvdCache）：重複掃描即時、離線可用、避開速率限制。
/// 查詢經授權服務的 /nvd 代理，API key 由伺服器端補上，不隨程式散布。</summary>
public sealed class VulnSearch
{
    public async Task<IReadOnlyList<CheckResult>> RunAsync(
        IProgress<string>? progress = null, int maxSoftware = 25, CancellationToken ct = default)
    {
        var software = InstalledSoftware.Enumerate()
            .Where(s => !string.IsNullOrEmpty(s.Version))
            .Take(maxSoftware)
            .ToList();

        var results = new List<CheckResult>();
        using var nvd = new NvdClient();           // 查詢經授權服務 /nvd 代理（key 在伺服器端）
        const int delay = 400;                       // 伺服器端已全域節流，用戶端僅輕微間隔
        bool pacer = false;

        async Task<IReadOnlyList<NvdCve>> Query(string url)
        {
            bool net = !nvd.IsCached(url);
            if (net && pacer) await Task.Delay(delay, ct);
            var r = await nvd.GetAsync(url, ct);
            if (net) pacer = true;
            return r;
        }

        int i = 0;
        foreach (var s in software)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report($"查詢 {s.Name} {s.Version}（{++i}/{software.Count}）");
            var product = Cpe.NormalizeProduct(s.Name);

            // 1) CPE + 版本（精準）
            var applicable = new List<NvdCve>();
            if (product.Length > 0)
            {
                var cves = await Query(nvd.CpeUrl(product, s.Version));
                applicable.AddRange(cves.Where(c => Applies(c, product, s.Version)));
            }

            // 2) 關鍵字備援：只保留版本相符者
            int keywordCandidates = 0;
            if (applicable.Count == 0)
            {
                var cves = await Query(nvd.KeywordUrl($"{s.Name} {s.Version}"));
                keywordCandidates = cves.Count;
                applicable.AddRange(cves.Where(c => Applies(c, product, s.Version)));
            }

            foreach (var v in applicable.DistinctBy(c => c.Id))
            {
                results.Add(new CheckResult
                {
                    Category = "線上漏洞",
                    Title = $"{s.Name} {s.Version}：{v.Id}",
                    Severity = MapSeverity(v.Severity),
                    Detail = "（版本落在受影響範圍）" + Truncate(v.Summary, 180),
                    Recommendation = $"參考 https://nvd.nist.gov/vuln/detail/{v.Id} 評估更新或修補。",
                });
            }

            // 有關鍵字候選但版本都不相符：給一筆低度提示，不整串灌進來。
            if (applicable.Count == 0 && keywordCandidates > 0)
                results.Add(new CheckResult
                {
                    Category = "線上漏洞", Title = $"{s.Name} {s.Version}：候選未相符",
                    Severity = Severity.Info,
                    Detail = $"NVD 有 {keywordCandidates} 筆關鍵字候選，但沒有一筆的受影響版本涵蓋本機版本，多半不適用。",
                    Recommendation = "如仍有疑慮，可到 NVD 以產品名手動查證。",
                });
        }

        if (results.Count == 0)
            results.Add(CheckResult.Ok("線上漏洞", "主動搜尋",
                "未比對到版本相符的已知漏洞。"));
        return results;
    }

    private static bool Applies(NvdCve cve, string product, string version)
    {
        if (cve.Cpes.Count == 0) return false;
        foreach (var c in cve.Cpes)
        {
            if (!c.Vulnerable) continue;
            if (!Cpe.ProductMatches(product, Cpe.ProductOf(c.Criteria))) continue;
            if (Cpe.InRange(version, Cpe.VersionOf(c.Criteria),
                    c.StartIncl, c.StartExcl, c.EndIncl, c.EndExcl))
                return true;
        }
        return false;
    }

    private static Severity MapSeverity(string s) => s switch
    {
        "CRITICAL" => Severity.Critical,
        "HIGH" => Severity.High,
        "MEDIUM" => Severity.Medium,
        "LOW" => Severity.Low,
        _ => Severity.Info,
    };

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + "…";
}
