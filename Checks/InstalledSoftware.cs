using Microsoft.Win32;
using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>從登錄檔 Uninstall 機碼列舉已安裝軟體（唯讀）。涵蓋 64 位元與 WOW6432Node。</summary>
public static class InstalledSoftware
{
    private static readonly string[] Roots =
    {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    };

    public static IReadOnlyList<SoftwareItem> Enumerate()
    {
        var list = new List<SoftwareItem>();
        var seen = new HashSet<string>();
        foreach (var sub in Roots)
        {
            try
            {
                using var key = RegistryKey
                    .OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                    .OpenSubKey(sub);
                if (key is null) continue;
                foreach (var name in key.GetSubKeyNames())
                {
                    using var app = key.OpenSubKey(name);
                    if (app is null) continue;
                    if (app.GetValue("DisplayName") is not string dn || string.IsNullOrWhiteSpace(dn))
                        continue;
                    var dv = app.GetValue("DisplayVersion") as string ?? "";
                    var k = dn.Trim() + "|" + dv.Trim();
                    if (seen.Add(k))
                        list.Add(new SoftwareItem(dn.Trim(), dv.Trim()));
                }
            }
            catch
            {
                // 讀取失敗（權限/機碼不存在）：略過此根。
            }
        }
        list.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return list;
    }
}
