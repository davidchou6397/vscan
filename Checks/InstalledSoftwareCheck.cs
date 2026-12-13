using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>列出已安裝軟體數量（供「主動搜尋漏洞」比對線上漏洞庫）。</summary>
public sealed class InstalledSoftwareCheck : ICheck
{
    public string Name => "已安裝軟體";

    public IEnumerable<CheckResult> Run()
    {
        var items = InstalledSoftware.Enumerate();
        var withVer = items.Count(s => !string.IsNullOrEmpty(s.Version));
        yield return CheckResult.Ok("軟體", "已安裝軟體",
            $"共 {items.Count} 項（其中 {withVer} 項有版本資訊）。"
            + "按「主動搜尋漏洞」可比對線上 NVD 漏洞庫。");
    }
}
