using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>三個防火牆設定檔（網域 / 私人 / 公用）的啟用狀態。</summary>
public sealed class FirewallCheck : ICheck
{
    public string Name => "防火牆";

    private const string Base =
        @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";

    private static readonly (string Key, string Name)[] Profiles =
    {
        ("DomainProfile", "網域"),
        ("StandardProfile", "私人"),
        ("PublicProfile", "公用"),
    };

    public IEnumerable<CheckResult> Run()
    {
        foreach (var (key, zh) in Profiles)
        {
            var enabled = RegistryHelper.ReadLocalMachineDword(Base + key, "EnableFirewall");
            if (enabled is null)
            {
                yield return new CheckResult
                {
                    Category = "防火牆", Title = $"{zh}設定檔",
                    Severity = Severity.Low,
                    Detail = "無法讀取防火牆狀態（可能由群組原則或第三方防火牆管理）。",
                    Recommendation = "請於「Windows Defender 防火牆」確認此設定檔已啟用。",
                };
            }
            else if (enabled == 0)
            {
                yield return new CheckResult
                {
                    Category = "防火牆", Title = $"{zh}設定檔未啟用",
                    Severity = zh == "公用" ? Severity.High : Severity.Medium,
                    Detail = $"{zh}網路的防火牆目前為關閉。",
                    Recommendation = $"啟用{zh}網路的 Windows Defender 防火牆。",
                };
            }
            else
            {
                yield return CheckResult.Ok("防火牆", $"{zh}設定檔", "防火牆已啟用。");
            }
        }
    }
}
