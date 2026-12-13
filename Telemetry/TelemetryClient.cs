using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using VScanHostCheck.Security;

namespace VScanHostCheck.Telemetry;

/// <summary>去識別化使用統計回報。每次執行時送一筆：匿名安裝識別碼、雜湊後硬體指紋、
/// 版本、作業系統、CPU 型號、記憶體、裝置數量、以及「區域」（取自系統地區／時區，非精確定位）。
/// 伺服器端據此彙總「使用人數」與「區域分布」。
///
/// 原則（與本工具一貫立場一致）：透明（可檢視完整上傳內容）、最小化（不送原始 MAC／
/// 序號、使用者名稱、檔案或行為資料）、可關閉、且已於使用條款揭露。</summary>
public static class TelemetryClient
{
    public const int Schema = 1;

    private static string Dir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VScanHostCheck");
    private static string DisabledFlag => Path.Combine(Dir, "telemetry-off.txt");
    private static string LastSentPath => Path.Combine(Dir, "telemetry-last.txt");

    public static bool Enabled => !File.Exists(DisabledFlag);

    public static void SetEnabled(bool on)
    {
        try
        {
            Directory.CreateDirectory(Dir);
            if (on) { if (File.Exists(DisabledFlag)) File.Delete(DisabledFlag); }
            else File.WriteAllText(DisabledFlag, DateTime.Now.ToString("o"));
        }
        catch { }
    }

    // 端點固定，使用者不可變更（見 ServiceEndpoints 說明）。
    public static string Endpoint => ServiceEndpoints.Telemetry;

    /// <summary>組出即將上傳的 payload 物件（供上傳與「檢視上傳內容」共用）。</summary>
    public static object BuildPayload()
    {
        var hw = HardwareId.Current;
        string country = "";
        try { country = new RegionInfo(CultureInfo.CurrentCulture.Name).TwoLetterISORegionName; } catch { }
        return new
        {
            schema = Schema,
            install_id = hw.InstallId,
            hwid = hw.Hwid,
            app_version = typeof(TelemetryClient).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
            os = Environment.OSVersion.VersionString,
            os_build = Environment.OSVersion.Version.ToString(),
            cpu = hw.Cpu,
            cores = hw.Cores,
            ram_gb = hw.RamGb,
            disks = hw.Disks,
            nics = hw.Nics,
            region = country,                               // 國家/地區碼（如 TW），非精確定位
            timezone = TimeZoneInfo.Local.Id,
            locale = CultureInfo.CurrentCulture.Name,
            ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        };
    }

    public static string PreviewJson()
        => JsonSerializer.Serialize(BuildPayload(),
            new JsonSerializerOptions { WriteIndented = true });

    /// <summary>送出一筆統計。停用時直接略過。失敗不拋例外（回報不應影響主程式）。</summary>
    public static async Task<bool> SendAsync(CancellationToken ct = default)
    {
        if (!Enabled) return false;
        try
        {
            var json = JsonSerializer.Serialize(BuildPayload());
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("VScanHostCheck-Telemetry/0.2");
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            var resp = await http.PostAsync(Endpoint, content, ct);
            if (resp.IsSuccessStatusCode)
            {
                try { Directory.CreateDirectory(Dir); File.WriteAllText(LastSentPath, DateTime.Now.ToString("o")); }
                catch { }
                return true;
            }
            return false;
        }
        catch { return false; }
    }
}
