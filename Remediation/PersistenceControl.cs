using System.IO;
using Microsoft.Win32;

namespace VScanHostCheck.Remediation;

/// <summary>停用自動啟動／常駐項目。登錄機碼刪值、啟動檔改名停用、服務停並設為停用。
/// 皆為可復原的本機設定變更；由使用者在確認後觸發。</summary>
public static class PersistenceControl
{
    public static (bool ok, string msg) Disable(string disableKey)
    {
        try
        {
            var parts = disableKey.Split('|', 2);
            var kind = parts[0];
            var arg = parts.Length > 1 ? parts[1] : "";
            return kind switch
            {
                "hklm-run" => DeleteRunValue(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", arg),
                "hklm-runonce" => DeleteRunValue(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", arg),
                "hkcu-run" => DeleteRunValue(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", arg),
                "hkcu-runonce" => DeleteRunValue(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", arg),
                "startup" => DisableStartupFile(arg),
                "service" => DisableService(arg),
                "task" => DisableTask(arg),
                _ => (false, "未知的項目類型。"),
            };
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    private static (bool, string) DeleteRunValue(RegistryHive hive, string sub, string name)
    {
        using var bk = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
        using var k = bk.OpenSubKey(sub, writable: true);
        if (k is null) return (false, "找不到機碼。");
        if (k.GetValue(name) is null) return (false, "項目已不存在。");
        k.DeleteValue(name, throwOnMissingValue: false);
        return (true, $"已移除開機自啟項目：{name}");
    }

    private static (bool, string) DisableStartupFile(string path)
    {
        if (!File.Exists(path)) return (false, "檔案已不存在。");
        var disabled = path + ".disabled";
        if (File.Exists(disabled)) File.Delete(disabled);
        File.Move(path, disabled);
        return (true, $"已停用啟動項目（改名為 .disabled）：{Path.GetFileName(path)}");
    }

    private static (bool, string) DisableService(string name)
    {
        ProcessRunner.Run("sc", $"stop \"{name}\"");
        var (ok, output) = ProcessRunner.Run("sc", $"config \"{name}\" start= disabled");
        return (ok, ok ? $"已停止並停用服務：{name}" : output);
    }

    private static (bool, string) DisableTask(string name)
    {
        var (ok, output) = ProcessRunner.Run("schtasks", $"/change /tn \"{name}\" /disable");
        return (ok, ok ? $"已停用排程工作：{name}" : output);
    }
}
