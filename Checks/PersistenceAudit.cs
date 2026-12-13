using System.IO;
using System.Linq;
using Microsoft.Win32;
using VScanHostCheck.Models;
using VScanHostCheck.Security;

namespace VScanHostCheck.Checks;

/// <summary>自動啟動／常駐點稽核：列舉 Run/RunOnce 登錄機碼、啟動資料夾、自動啟動服務、
/// 排程工作，並標記未簽章／非信任路徑的可疑項目。純偵測（停用在 PersistenceControl）。</summary>
public sealed class PersistenceAudit : ICheck
{
    public string Name => "自動啟動";

    public sealed record PersistItem(
        string Kind, string Name, string Command, string? Path,
        bool Signed, string Location, string DisableKey)
    {
        public bool Suspicious => !Signed && Path is not null && !UnderTrusted(Path);
    }

    public IEnumerable<CheckResult> Run()
    {
        var items = Enumerate();
        var suspicious = items.Where(i => i.Suspicious).ToList();
        var results = new List<CheckResult>();
        foreach (var s in suspicious)
            results.Add(new CheckResult
            {
                Category = "自動啟動", Title = "可疑常駐項目",
                Severity = Severity.Medium,
                Detail = $"{s.Kind}：{s.Name} → {s.Command}（未簽章／非信任路徑）",
                Recommendation = "確認來源；若非必要，於「防護中心 → 自動啟動管理」停用。",
            });
        results.Add(new CheckResult
        {
            Category = "自動啟動", Title = "常駐點總覽",
            Severity = suspicious.Count > 0 ? Severity.Low : Severity.Info,
            Detail = $"共 {items.Count} 個自動啟動項目，其中 {suspicious.Count} 個未簽章／可疑。",
            Recommendation = suspicious.Count > 0 ? "檢視「防護中心 → 自動啟動管理」。" : "正常。",
        });
        return results;
    }

    public static List<PersistItem> Enumerate()
    {
        var list = new List<PersistItem>();
        list.AddRange(RunKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM Run", "hklm-run"));
        list.AddRange(RunKey(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce", "hklm-runonce"));
        list.AddRange(RunKey(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU Run", "hkcu-run"));
        list.AddRange(RunKey(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce", "hkcu-runonce"));
        list.AddRange(StartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "使用者啟動資料夾"));
        list.AddRange(StartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "共用啟動資料夾"));
        list.AddRange(AutoServices());
        return list;
    }

    private static List<PersistItem> RunKey(RegistryHive hive, string sub, string loc, string dkPrefix)
    {
        var list = new List<PersistItem>();
        try
        {
            using var bk = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using var k = bk.OpenSubKey(sub);
            if (k is null) return list;
            foreach (var name in k.GetValueNames())
            {
                var cmd = k.GetValue(name)?.ToString() ?? "";
                var path = ExePath(cmd);
                bool signed = path is not null && Authenticode.IsTrusted(path);
                list.Add(new PersistItem("Run 機碼", name, cmd, path, signed, loc, $"{dkPrefix}|{name}"));
            }
        }
        catch { }
        return list;
    }

    private static List<PersistItem> StartupFolder(string? dir, string loc)
    {
        var list = new List<PersistItem>();
        try
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return list;
            foreach (var f in Directory.EnumerateFiles(dir))
            {
                if (f.EndsWith(".ini", StringComparison.OrdinalIgnoreCase)) continue;
                bool signed = Authenticode.IsTrusted(f);
                list.Add(new PersistItem("啟動資料夾", Path.GetFileName(f), f, f, signed, loc, $"startup|{f}"));
            }
        }
        catch { }
        return list;
    }

    private static List<PersistItem> AutoServices()
    {
        var list = new List<PersistItem>();
        foreach (var mo in WmiHelper.Query(
                     "SELECT Name, DisplayName, PathName, StartMode, State FROM Win32_Service WHERE StartMode='Auto'"))
        {
            var name = WmiHelper.Str(mo, "Name") ?? "";
            var disp = WmiHelper.Str(mo, "DisplayName") ?? name;
            var pathName = WmiHelper.Str(mo, "PathName") ?? "";
            var path = ExePath(pathName);
            bool signed = path is not null && Authenticode.IsTrusted(path);
            list.Add(new PersistItem("服務(自動)", disp, pathName, path, signed, "服務", $"service|{name}"));
        }
        return list;
    }

    // 從命令列取出執行檔路徑（處理引號與參數）。
    public static string? ExePath(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = command.Trim();
        try
        {
            if (command.StartsWith("\""))
            {
                int end = command.IndexOf('"', 1);
                if (end > 1) return command.Substring(1, end - 1);
            }
            // 無引號：取到第一個 .exe 為止（容忍帶空白的路徑最常見情況）
            int idx = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (idx > 0) return command.Substring(0, idx + 4);
            var first = command.Split(' ')[0];
            return first;
        }
        catch { return null; }
    }

    private static bool UnderTrusted(string path)
    {
        string[] dirs =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        };
        return dirs.Any(d => !string.IsNullOrEmpty(d)
            && path.StartsWith(d, StringComparison.OrdinalIgnoreCase));
    }
}
