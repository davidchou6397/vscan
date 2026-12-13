using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace VScanHostCheck.Intel;

/// <summary>NVD 查詢結果的本機快取（%APPDATA%\VScanHostCheck\nvd-cache）。
/// 以查詢字串的 SHA-256 當檔名，預設保留 7 天。好處：重複掃描即時、減少打 NVD（避開速率限制）、
/// 已快取的項目離線也能用。</summary>
public static class NvdCache
{
    private static string Dir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "VScanHostCheck", "nvd-cache");

    public static TimeSpan Ttl { get; set; } = TimeSpan.FromDays(7);

    private static string PathFor(string key)
    {
        var name = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();
        return Path.Combine(Dir, name + ".json");
    }

    public static string? Get(string key)
    {
        try
        {
            var p = PathFor(key);
            if (!File.Exists(p)) return null;
            if (DateTime.UtcNow - File.GetLastWriteTimeUtc(p) > Ttl) return null;
            return File.ReadAllText(p);
        }
        catch { return null; }
    }

    public static void Put(string key, string json)
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllText(PathFor(key), json);
        }
        catch { }
    }
}
