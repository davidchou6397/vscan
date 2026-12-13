using System.Globalization;
using System.Runtime.InteropServices;
using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>作業系統版本與最近更新。更新太久未安裝視為風險。</summary>
public sealed class OsPatchCheck : ICheck
{
    public string Name => "作業系統與更新";

    public IEnumerable<CheckResult> Run()
    {
        yield return CheckResult.Ok("系統", "作業系統版本",
            $"{RuntimeInformation.OSDescription}（{RuntimeInformation.OSArchitecture}）");

        DateTime? latest = null;
        foreach (var mo in WmiHelper.Query("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"))
        {
            var raw = WmiHelper.Str(mo, "InstalledOn");
            if (DateTime.TryParse(raw, CultureInfo.CurrentCulture, DateTimeStyles.None, out var d)
                || DateTime.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.None, out d))
            {
                if (latest is null || d > latest) latest = d;
            }
        }

        if (latest is null)
        {
            yield return new CheckResult
            {
                Category = "系統", Title = "最近安裝的更新", Severity = Severity.Low,
                Detail = "無法判讀更新安裝紀錄（可能為 Win32_QuickFixEngineering 不含累積更新）。",
                Recommendation = "請以「設定 → Windows Update」確認已安裝最新更新。",
            };
            yield break;
        }

        var days = (int)(DateTime.Now - latest.Value).TotalDays;
        var sev = days switch
        {
            > 180 => Severity.High,
            > 60 => Severity.Medium,
            > 35 => Severity.Low,
            _ => Severity.Info,
        };
        yield return new CheckResult
        {
            Category = "系統", Title = "最近安裝的更新",
            Severity = sev,
            Detail = $"最近一次更新於 {latest:yyyy-MM-dd}（距今約 {days} 天）。",
            Recommendation = sev == Severity.Info
                ? "更新狀態正常。"
                : "請執行 Windows Update 安裝最新安全性更新。",
        };
    }
}
