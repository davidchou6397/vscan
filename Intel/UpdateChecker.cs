using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace VScanHostCheck.Intel;

public sealed record UpdateInfo(
    bool Available, string Current, string? Latest, string? Url, string Message,
    string? ZipUrl = null, string? ZipName = null, string? ChecksumsUrl = null);

/// <summary>檢查是否有新版本：查發行來源的 releases/latest，和目前組件版本比對，
/// 並取出發行版附檔（zip 與 SHA256SUMS）供自動更新使用。
/// 註：更新來源目前使用 Releases API（見 LatestUrl）；若不想對外顯示該來源，
/// 可把 LatestUrl 改為你自己的更新伺服器（例如 apphub.center 下的端點）。</summary>
public static class UpdateChecker
{
    private const string LatestUrl =
        "https://api.github.com/repos/davidchou6397/vscan/releases/latest";

    public static async Task<UpdateInfo> CheckAsync(CancellationToken ct = default)
    {
        var current = typeof(UpdateChecker).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("VScanHostCheck-UpdateCheck/0.2");
            var json = await http.GetStringAsync(LatestUrl, ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var tag = root.TryGetProperty("tag_name", out var t) ? t.GetString() : null;
            var url = root.TryGetProperty("html_url", out var u) ? u.GetString() : null;
            if (string.IsNullOrEmpty(tag))
                return new UpdateInfo(false, current, null, url, "尚無發行版可比對。");

            // 取出附檔：更新包 zip 與 SHA256 校驗清單。
            string? zipUrl = null, zipName = null, sumsUrl = null;
            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var a in assets.EnumerateArray())
                {
                    var n = a.TryGetProperty("name", out var nn) ? nn.GetString() : null;
                    var dl = a.TryGetProperty("browser_download_url", out var dd) ? dd.GetString() : null;
                    if (n is null || dl is null) continue;
                    if (n.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) { zipUrl = dl; zipName = n; }
                    else if (n.Contains("SHA256", StringComparison.OrdinalIgnoreCase)) { sumsUrl = dl; }
                }
            }

            var latest = tag.TrimStart('v', 'V');
            bool newer = CompareVersions(latest, current) > 0;
            return new UpdateInfo(newer, current, latest, url,
                newer ? $"有新版本 {latest}（目前 {current}）。"
                      : $"已是最新（{current}）。",
                zipUrl, zipName, sumsUrl);
        }
        catch (Exception ex)
        {
            return new UpdateInfo(false, current, null, null, $"無法檢查更新：{ex.Message}");
        }
    }

    private static int CompareVersions(string a, string b)
    {
        var pa = a.Split('.');
        var pb = b.Split('.');
        for (int i = 0; i < Math.Max(pa.Length, pb.Length); i++)
        {
            int na = i < pa.Length && int.TryParse(pa[i], out var x) ? x : 0;
            int nb = i < pb.Length && int.TryParse(pb[i], out var y) ? y : 0;
            if (na != nb) return na.CompareTo(nb);
        }
        return 0;
    }
}
