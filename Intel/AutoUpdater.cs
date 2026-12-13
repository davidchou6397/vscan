using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using VScanHostCheck.Security;

namespace VScanHostCheck.Intel;

/// <summary>自動更新：下載發行版 zip、以 SHA256 校驗清單驗證完整性、檢查執行檔簽章，
/// 再用外部批次腳本等本程式結束後覆蓋檔案並重啟。
/// 安全閘：發行版「必須」附 SHA256 校驗清單且雜湊相符才繼續；否則中止，不覆蓋任何檔案。
/// 執行檔是否已簽章會一併回報，交由上層決定是否需要使用者再確認。</summary>
public static class AutoUpdater
{
    public sealed record Prepared(bool Ok, string? SourceDir, bool Signed, string Message);

    private static string WorkDir => Path.Combine(Path.GetTempPath(), "vscan-update");

    public static async Task<Prepared> DownloadVerifyAsync(UpdateInfo info, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(info.ZipUrl) || string.IsNullOrEmpty(info.ZipName))
            return new Prepared(false, null, false, "此發行版未附可自動更新的 zip，請改用手動下載。");
        if (string.IsNullOrEmpty(info.ChecksumsUrl))
            return new Prepared(false, null, false, "發行版未提供 SHA256 校驗清單，為安全起見不自動更新。");

        try
        {
            Directory.CreateDirectory(WorkDir);
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("VScanHostCheck-AutoUpdate/0.2");

            var bytes = await http.GetByteArrayAsync(info.ZipUrl, ct);
            var zipPath = Path.Combine(WorkDir, info.ZipName);
            await File.WriteAllBytesAsync(zipPath, bytes, ct);

            // 完整性校驗：對照發行版的 SHA256 清單。
            var actual = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            var sums = await http.GetStringAsync(info.ChecksumsUrl, ct);
            var expect = ParseSha(sums, info.ZipName);
            if (expect is null)
                return new Prepared(false, null, false, "校驗清單中找不到此檔的雜湊，已中止。");
            if (!string.Equals(expect, actual, StringComparison.OrdinalIgnoreCase))
                return new Prepared(false, null, false, "下載檔雜湊與發行版不符，已中止（可能遭竄改）。");

            // 解壓縮。
            var outDir = Path.Combine(WorkDir, "extracted");
            if (Directory.Exists(outDir)) Directory.Delete(outDir, recursive: true);
            ZipFile.ExtractToDirectory(zipPath, outDir);

            var exe = Directory.EnumerateFiles(outDir, "VScanHostCheck.exe", SearchOption.AllDirectories)
                .FirstOrDefault();
            if (exe is null)
                return new Prepared(false, null, false, "更新包內找不到 VScanHostCheck.exe。");

            bool signed = Authenticode.IsTrusted(exe);
            return new Prepared(true, Path.GetDirectoryName(exe), signed,
                signed ? "已通過雜湊校驗，且執行檔已簽章。"
                       : "已通過雜湊校驗，但執行檔未簽章。");
        }
        catch (Exception ex)
        {
            return new Prepared(false, null, false, $"自動更新失敗：{ex.Message}");
        }
    }

    /// <summary>以批次腳本在本程式結束後覆蓋安裝目錄並重啟。呼叫後上層應立即結束程式。</summary>
    public static void ApplyAndRestart(string sourceDir)
    {
        var install = AppContext.BaseDirectory.TrimEnd('\\', '/');
        var exe = Path.Combine(install, "VScanHostCheck.exe");
        int pid = Environment.ProcessId;

        var cmdPath = Path.Combine(WorkDir, "apply.cmd");
        var script =
            "@echo off\r\n" +
            ":wait\r\n" +
            $"tasklist /fi \"PID eq {pid}\" | find \"{pid}\" >nul && (ping -n 2 127.0.0.1 >nul & goto wait)\r\n" +
            $"xcopy /e /i /y \"{sourceDir}\\*\" \"{install}\\\" >nul\r\n" +
            $"start \"\" \"{exe}\"\r\n" +
            "del \"%~f0\"\r\n";
        File.WriteAllText(cmdPath, script, Encoding.Default);

        Process.Start(new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/c \"{cmdPath}\"",
            UseShellExecute = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            Verb = "runas",   // 安裝於 Program Files 時需要提權覆蓋
        });
    }

    // SHA256SUMS 格式：每行「<hex>  <filename>」。
    private static string? ParseSha(string sums, string fileName)
    {
        foreach (var line in sums.Split('\n'))
        {
            var parts = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            var name = parts[^1].TrimStart('*');
            if (string.Equals(name, fileName, StringComparison.OrdinalIgnoreCase))
                return parts[0].ToLowerInvariant();
        }
        return null;
    }
}
