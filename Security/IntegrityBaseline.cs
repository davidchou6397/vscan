using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VScanHostCheck.Security;

/// <summary>自我完整性基準：記錄程式自身檔案（exe/dll）的 SHA-256，
/// 以 TPM 金鑰簽章、DPAPI 加密後落地。啟動時重算並比對：
///   - 基準檔的 TPM 簽章驗不過 → 基準被竄改（攻擊者改了基準卻無 TPM 金鑰可重簽）。
///   - 檔案雜湊與基準不符 → 程式檔被動過（或你自行更新了，可重設基準）。
/// 存於 %APPDATA%\VScanHostCheck\integrity.dat。</summary>
public static class IntegrityBaseline
{
    public sealed record Entry(string File, string Sha256);
    public sealed record Baseline(List<Entry> Files, string? TpmSignatureB64, bool TpmProtected,
        string? AppVersion = null);

    private static string CurrentVersion =>
        typeof(IntegrityBaseline).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    private static string Dir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VScanHostCheck");
    private static string StorePath => Path.Combine(Dir, "integrity.dat");

    private static List<string> AppFiles()
    {
        var list = new List<string>();
        try
        {
            var baseDir = AppContext.BaseDirectory;
            foreach (var f in Directory.EnumerateFiles(baseDir, "*.dll"))
                list.Add(f);
            foreach (var f in Directory.EnumerateFiles(baseDir, "*.exe"))
                list.Add(f);
        }
        catch { }
        return list;
    }

    private static string HashFile(string path)
    {
        using var s = File.OpenRead(path);
        using var sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(s));
    }

    public static Baseline Compute()
    {
        var entries = new List<Entry>();
        foreach (var f in AppFiles())
        {
            try { entries.Add(new Entry(Path.GetFileName(f), HashFile(f))); }
            catch { }
        }
        return new Baseline(entries, null, false, CurrentVersion);
    }

    private static byte[] Canon(Baseline b) => Encoding.UTF8.GetBytes(
        string.Join("\n", b.Files.OrderBy(e => e.File, StringComparer.OrdinalIgnoreCase)
            .Select(e => $"{e.File}|{e.Sha256}")));

    public static void Save(Baseline b)
    {
        var sig = SecureStore.TpmSign(Canon(b));
        var stored = b with
        {
            TpmSignatureB64 = sig is not null ? Convert.ToBase64String(sig) : null,
            TpmProtected = sig is not null,
        };
        var json = JsonSerializer.SerializeToUtf8Bytes(stored);
        Directory.CreateDirectory(Dir);
        byte[] blob;
        try { blob = SecureStore.Protect(json); } catch { blob = json; }
        File.WriteAllBytes(StorePath, blob);
    }

    public static void Reset() => Save(Compute());

    private static Baseline? Load()
    {
        if (!File.Exists(StorePath)) return null;
        try
        {
            var blob = File.ReadAllBytes(StorePath);
            byte[] json;
            try { json = SecureStore.Unprotect(blob); } catch { json = blob; }
            return JsonSerializer.Deserialize<Baseline>(json);
        }
        catch { return null; }
    }

    /// <summary>驗證目前狀態。Status：ok / first / changed / tamper。</summary>
    public static (string Status, string Message) Verify()
    {
        var current = Compute();
        var stored = Load();
        if (stored is null)
        {
            Save(current);
            return ("first",
                $"已建立自我完整性基準（TPM 簽章：{(SecureStore.TpmAvailable() ? "是" : "否，改用 DPAPI")}）。");
        }

        // 版本變更＝合法更新（含自動更新）：重設基準，不視為竄改。
        if (!string.Equals(stored.AppVersion, CurrentVersion, StringComparison.Ordinal))
        {
            Save(current);
            return ("ok", $"程式已更新至 {CurrentVersion}，已重設自我完整性基準。");
        }

        if (stored.TpmProtected && stored.TpmSignatureB64 is not null)
        {
            bool ok;
            try { ok = SecureStore.TpmVerify(Canon(stored), Convert.FromBase64String(stored.TpmSignatureB64)); }
            catch { ok = false; }
            if (!ok)
                return ("tamper", "自我完整性基準的 TPM 簽章驗證失敗，基準檔可能遭竄改。");
        }

        var storedMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in stored.Files) storedMap[e.File] = e.Sha256;

        var diffs = new List<string>();
        foreach (var e in current.Files)
            if (!storedMap.TryGetValue(e.File, out var h) || h != e.Sha256)
                diffs.Add(e.File);
        foreach (var e in stored.Files)
            if (!current.Files.Any(c => string.Equals(c.File, e.File, StringComparison.OrdinalIgnoreCase)))
                diffs.Add(e.File + "（缺少）");

        if (diffs.Count > 0)
            return ("changed",
                "程式檔與基準不符：" + string.Join("、", diffs.Take(10))
                + "。若為你自行更新，可在「關於」重設基準；否則可能遭竄改。");

        return ("ok", "自我完整性基準相符。");
    }
}
