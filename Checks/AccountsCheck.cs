using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>本機帳戶：啟用中的 Guest、內建 Administrator，以及帳戶總覽。</summary>
public sealed class AccountsCheck : ICheck
{
    public string Name => "本機帳戶";

    public IEnumerable<CheckResult> Run()
    {
        var names = new List<string>();
        var sawAny = false;

        foreach (var mo in WmiHelper.Query(
                     "SELECT Name, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount=True"))
        {
            sawAny = true;
            var name = WmiHelper.Str(mo, "Name") ?? "?";
            var sid = WmiHelper.Str(mo, "SID") ?? "";
            var disabled = WmiHelper.Bool(mo, "Disabled") ?? true;
            names.Add(name + (disabled ? "（停用）" : "（啟用）"));

            if (!disabled && sid.EndsWith("-501")) // Guest
            {
                yield return new CheckResult
                {
                    Category = "帳戶", Title = "Guest 來賓帳戶已啟用",
                    Severity = Severity.High,
                    Detail = $"來賓帳戶 {name} 目前為啟用。",
                    Recommendation = "停用來賓帳戶。",
                };
            }

            if (!disabled && sid.EndsWith("-500")) // 內建 Administrator
            {
                yield return new CheckResult
                {
                    Category = "帳戶", Title = "內建 Administrator 已啟用",
                    Severity = Severity.Medium,
                    Detail = $"內建系統管理員帳戶 {name} 目前為啟用。",
                    Recommendation = "改用個別具名的系統管理帳戶，停用內建 Administrator。",
                };
            }
        }

        if (!sawAny)
        {
            yield return new CheckResult
            {
                Category = "帳戶", Title = "帳戶列舉失敗",
                Severity = Severity.Low, Detail = "無法透過 WMI 列舉本機帳戶。",
                Recommendation = "請以系統管理員身分重試。",
            };
            yield break;
        }

        yield return CheckResult.Ok("帳戶", "本機帳戶總覽", string.Join("、", names));
    }
}
