using System.Management;

namespace VScanHostCheck.Checks;

/// <summary>唯讀的 WMI 查詢輔助。只做查詢，不呼叫任何會改變系統的方法。</summary>
internal static class WmiHelper
{
    /// <summary>對指定 scope 跑一段 WQL，回傳結果列。失敗時回傳空集合。
    /// 先在 try 內物化成清單，避免 searcher 釋放後才列舉，也避開 yield 於 try/catch 的限制。</summary>
    public static IReadOnlyList<ManagementObject> Query(string wql, string scope = @"root\CIMV2")
    {
        var list = new List<ManagementObject>();
        try
        {
            using var searcher = new ManagementObjectSearcher(scope, wql);
            foreach (ManagementBaseObject o in searcher.Get())
            {
                if (o is ManagementObject mo)
                    list.Add(mo);
            }
        }
        catch
        {
            // WMI 不可用 / 權限不足：回傳目前已收集到的（通常為空）。
        }
        return list;
    }

    public static string? Str(ManagementObject mo, string prop)
    {
        try { return mo[prop]?.ToString(); }
        catch { return null; }
    }

    public static bool? Bool(ManagementObject mo, string prop)
    {
        try { return mo[prop] is bool b ? b : (bool?)null; }
        catch { return null; }
    }
}
