using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>防毒 / Microsoft Defender 狀態：即時防護與病毒碼更新。</summary>
public sealed class DefenderCheck : ICheck
{
    public string Name => "防毒";

    public IEnumerable<CheckResult> Run()
    {
        var any = false;

        // 優先讀 Microsoft Defender 的狀態。
        foreach (var mo in WmiHelper.Query(
                     "SELECT * FROM MSFT_MpComputerStatus", @"root\Microsoft\Windows\Defender"))
        {
            any = true;
            var rtp = WmiHelper.Bool(mo, "RealTimeProtectionEnabled");
            var amEnabled = WmiHelper.Bool(mo, "AntivirusEnabled");
            int.TryParse(WmiHelper.Str(mo, "AntivirusSignatureAge"), out var sigAge);

            if (amEnabled == false || rtp == false)
            {
                yield return new CheckResult
                {
                    Category = "防毒", Title = "Defender 防護未完全啟用",
                    Severity = Severity.High,
                    Detail = $"AntivirusEnabled={amEnabled}, RealTimeProtection={rtp}。",
                    Recommendation = "啟用 Microsoft Defender 即時防護，或確認已安裝其他防毒。",
                };
            }
            else
            {
                yield return CheckResult.Ok("防毒", "Defender 即時防護", "已啟用。");
            }

            // AntivirusSignatureAge 在 Defender 停用/未回報時會是哨兵值（如 65535），
            // 不是真實天數；只有在防護啟用且天數合理時才判斷過舊，避免荒謬數字。
            bool sigUsable = amEnabled == true && sigAge > 0 && sigAge < 3650;
            if (sigUsable && sigAge > 7)
            {
                yield return new CheckResult
                {
                    Category = "防毒", Title = "病毒碼過舊",
                    Severity = Severity.Medium,
                    Detail = $"病毒定義檔已 {sigAge} 天未更新。",
                    Recommendation = "更新 Defender 病毒定義檔。",
                };
            }
        }

        if (any) yield break;

        // 退回：讀資安中心已註冊的防毒產品。
        foreach (var mo in WmiHelper.Query(
                     "SELECT displayName, productState FROM AntiVirusProduct",
                     @"root\SecurityCenter2"))
        {
            any = true;
            var name = WmiHelper.Str(mo, "displayName") ?? "（未知）";
            yield return CheckResult.Ok("防毒", "已安裝的防毒產品", name);
        }

        if (!any)
        {
            yield return new CheckResult
            {
                Category = "防毒", Title = "未偵測到防毒",
                Severity = Severity.High,
                Detail = "無法透過 WMI 取得任何防毒 / Defender 狀態。",
                Recommendation = "確認已安裝並啟用防毒軟體（Microsoft Defender 或其他）。",
            };
        }
    }
}
