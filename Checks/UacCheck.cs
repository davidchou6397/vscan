using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>使用者帳戶控制（UAC）是否啟用。</summary>
public sealed class UacCheck : ICheck
{
    public string Name => "UAC";

    public IEnumerable<CheckResult> Run()
    {
        var lua = RegistryHelper.ReadLocalMachineDword(
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");

        if (lua is null)
        {
            yield return new CheckResult
            {
                Category = "帳戶", Title = "UAC 狀態未知",
                Severity = Severity.Low, Detail = "無法讀取 UAC 設定。",
                Recommendation = "請確認使用者帳戶控制維持啟用。",
            };
        }
        else if (lua == 0)
        {
            yield return new CheckResult
            {
                Category = "帳戶", Title = "UAC 已停用",
                Severity = Severity.High,
                Detail = "使用者帳戶控制（UAC）目前關閉，提權操作不會提示確認。",
                Recommendation = "重新啟用 UAC（EnableLUA = 1）以降低惡意程式自動提權的風險。",
            };
        }
        else
        {
            yield return CheckResult.Ok("帳戶", "UAC", "使用者帳戶控制已啟用。");
        }
    }
}
