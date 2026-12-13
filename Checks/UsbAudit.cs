using System.Linq;
using Microsoft.Win32;
using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>USB 外接儲存裝置稽核：讀取登錄檔 USBSTOR 的歷史裝置清單（曾插入本機的隨身碟／外接硬碟）。
/// 唯讀；用於鑑識「這台機器接過哪些外接儲存裝置」。</summary>
public sealed class UsbAudit : ICheck
{
    public string Name => "USB 稽核";

    public IEnumerable<CheckResult> Run()
    {
        var results = new List<CheckResult>();
        var devices = Enumerate();
        if (devices.Count == 0)
        {
            results.Add(Make(Severity.Info, "USB 儲存裝置", "未發現 USB 儲存裝置使用紀錄。", ""));
            return results;
        }
        results.Add(Make(Severity.Info, "USB 儲存裝置歷史",
            $"本機曾接入 {devices.Count} 個 USB 儲存裝置。",
            "確認是否皆為可信裝置；資料外洩或惡意 USB 常由此入侵。"));
        foreach (var d in devices.Take(20))
            results.Add(Make(Severity.Low, "USB 裝置", d, "若為不明裝置，留意是否曾被用於資料外洩或投放惡意程式。"));
        return results;
    }

    public static List<string> Enumerate()
    {
        var list = new List<string>();
        try
        {
            using var bk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            using var k = bk.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if (k is null) return list;
            foreach (var devClass in k.GetSubKeyNames())
            {
                // 裝置型號藏在機碼名稱，如 Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00
                var friendly = devClass
                    .Replace("Disk&", "").Replace("Ven_", "").Replace("Prod_", " ").Replace("Rev_", " ")
                    .Replace("&", " ").Trim();
                list.Add(friendly);
            }
        }
        catch { }
        return list;
    }

    private static CheckResult Make(Severity sev, string title, string detail, string rec) => new()
    {
        Category = "USB", Title = title, Severity = sev, Detail = detail, Recommendation = rec,
    };
}
