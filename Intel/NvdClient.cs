using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using VScanHostCheck.Security;

namespace VScanHostCheck.Intel;

internal sealed record NvdCpe(string Criteria, bool Vulnerable,
    string? StartIncl, string? StartExcl, string? EndIncl, string? EndExcl);

internal sealed record NvdCve(string Id, string Severity, string Summary, List<NvdCpe> Cpes);

/// <summary>唯讀查詢 NVD 2.0 線上漏洞庫，透過自家授權服務的 /nvd 代理（API key 由伺服器端補上，
/// 不隨程式散布）。支援 keywordSearch 與 virtualMatchString（CPE＋版本）。
/// 原始回應寫入本機快取（NvdCache），重複查詢即時、已快取離線可用。</summary>
internal sealed class NvdClient : IDisposable
{
    private static string Endpoint => ServiceEndpoints.Nvd;
    private readonly HttpClient _http;

    public NvdClient()
    {
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("VScanHostCheck/0.2");
    }

    /// <summary>以 CPE product＋version 查（NVD 以版本範圍判定適用，較精準）。</summary>
    public Task<IReadOnlyList<NvdCve>> SearchByCpeAsync(
        string product, string version, int max = 20, CancellationToken ct = default)
    {
        var vms = $"cpe:2.3:a:*:{product}:{version}:*:*:*:*:*:*:*";
        var url = $"{Endpoint}?virtualMatchString={Uri.EscapeDataString(vms)}&resultsPerPage={max}";
        return GetAsync(url, ct);
    }

    /// <summary>關鍵字比對（備援，誤判較多）。</summary>
    public Task<IReadOnlyList<NvdCve>> SearchAsync(
        string keyword, int max = 15, CancellationToken ct = default)
    {
        var url = $"{Endpoint}?keywordSearch={Uri.EscapeDataString(keyword)}&resultsPerPage={max}";
        return GetAsync(url, ct);
    }

    // 查詢 + 快取（快取原始 JSON；命中則不打 NVD，也不算入速率限制）。
    public async Task<IReadOnlyList<NvdCve>> GetAsync(string url, CancellationToken ct = default)
    {
        string? json = NvdCache.Get(url);
        bool fromCache = json is not null;
        if (!fromCache)
        {
            try
            {
                using var resp = await _http.GetAsync(url, ct);
                if (!resp.IsSuccessStatusCode) return Array.Empty<NvdCve>();
                json = await resp.Content.ReadAsStringAsync(ct);
                NvdCache.Put(url, json);
            }
            catch { return Array.Empty<NvdCve>(); }
        }

        try { return Parse(json!); }
        catch { return Array.Empty<NvdCve>(); }
    }

    /// <summary>此次查詢是否命中快取（供呼叫端決定要不要 sleep 做速率控制）。</summary>
    public bool IsCached(string url) => NvdCache.Get(url) is not null;

    public string KeywordUrl(string keyword, int max = 15)
        => $"{Endpoint}?keywordSearch={Uri.EscapeDataString(keyword)}&resultsPerPage={max}";
    public string CpeUrl(string product, string version, int max = 20)
        => $"{Endpoint}?virtualMatchString={Uri.EscapeDataString($"cpe:2.3:a:*:{product}:{version}:*:*:*:*:*:*:*")}&resultsPerPage={max}";

    private static List<NvdCve> Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var list = new List<NvdCve>();
        if (!doc.RootElement.TryGetProperty("vulnerabilities", out var vulns))
            return list;

        foreach (var v in vulns.EnumerateArray())
        {
            if (!v.TryGetProperty("cve", out var cve)) continue;
            var id = cve.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
            if (id.Length == 0) continue;
            list.Add(new NvdCve(id, ExtractSeverity(cve), ExtractSummary(cve), ExtractCpes(cve)));
        }
        return list;
    }

    private static List<NvdCpe> ExtractCpes(JsonElement cve)
    {
        var cpes = new List<NvdCpe>();
        if (!cve.TryGetProperty("configurations", out var configs)) return cpes;
        foreach (var cfg in configs.EnumerateArray())
        {
            if (!cfg.TryGetProperty("nodes", out var nodes)) continue;
            foreach (var node in nodes.EnumerateArray())
            {
                if (!node.TryGetProperty("cpeMatch", out var matches)) continue;
                foreach (var cm in matches.EnumerateArray())
                {
                    var criteria = cm.TryGetProperty("criteria", out var c) ? c.GetString() ?? "" : "";
                    if (criteria.Length == 0) continue;
                    bool vuln = cm.TryGetProperty("vulnerable", out var vb) && vb.ValueKind == JsonValueKind.True;
                    cpes.Add(new NvdCpe(criteria, vuln,
                        Str(cm, "versionStartIncluding"), Str(cm, "versionStartExcluding"),
                        Str(cm, "versionEndIncluding"), Str(cm, "versionEndExcluding")));
                }
            }
        }
        return cpes;
    }

    private static string? Str(JsonElement e, string prop)
        => e.TryGetProperty(prop, out var v) ? v.GetString() : null;

    private static string ExtractSummary(JsonElement cve)
    {
        if (cve.TryGetProperty("descriptions", out var ds))
            foreach (var d in ds.EnumerateArray())
                if (d.TryGetProperty("lang", out var l) && l.GetString() == "en"
                    && d.TryGetProperty("value", out var val))
                    return val.GetString() ?? "";
        return "";
    }

    private static string ExtractSeverity(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out var m)) return "UNKNOWN";
        foreach (var key in new[] { "cvssMetricV31", "cvssMetricV30" })
            if (m.TryGetProperty(key, out var arr) && arr.GetArrayLength() > 0
                && arr[0].TryGetProperty("cvssData", out var data)
                && data.TryGetProperty("baseSeverity", out var bs))
                return bs.GetString()?.ToUpperInvariant() ?? "UNKNOWN";
        if (m.TryGetProperty("cvssMetricV2", out var a2) && a2.GetArrayLength() > 0
            && a2[0].TryGetProperty("baseSeverity", out var bs2))
            return bs2.GetString()?.ToUpperInvariant() ?? "UNKNOWN";
        return "UNKNOWN";
    }

    public void Dispose() => _http.Dispose();
}
