using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>SMBv1 與 RDP 設定。兩者都是常見的入侵入口。</summary>
public sealed class SmbRdpCheck : ICheck
{
    public string Name => "SMB / RDP";

    public IEnumerable<CheckResult> Run()
    {
        // --- SMBv1 ---
        // LanmanServer\Parameters\SMB1：0 = 停用；缺值或 1 = 啟用。
        var smb1 = RegistryHelper.ReadLocalMachineDword(
            @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
        if (smb1 == 0)
        {
            yield return CheckResult.Ok("SMB", "SMBv1", "SMBv1 已停用。");
        }
        else
        {
            yield return new CheckResult
            {
                Category = "SMB", Title = "SMBv1 可能仍啟用",
                Severity = Severity.High,
                Detail = smb1 is null
                    ? "登錄檔未明確停用 SMB1（預設可能啟用，視 Windows 版本而定）。"
                    : "SMB1 設定為啟用。",
                Recommendation = "停用 SMBv1（它是 WannaCry 等攻擊的入口）：以 PowerShell 執行 "
                    + "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol。",
            };
        }

        // --- RDP ---
        // fDenyTSConnections：0 = 允許 RDP 連入。
        var deny = RegistryHelper.ReadLocalMachineDword(
            @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
        if (deny is null)
        {
            yield return new CheckResult
            {
                Category = "RDP", Title = "RDP 狀態未知",
                Severity = Severity.Low, Detail = "無法讀取遠端桌面設定。",
                Recommendation = "請於「系統 → 遠端桌面」確認是否需要開啟。",
            };
        }
        else if (deny == 0)
        {
            // RDP 開啟，進一步看 NLA（網路層級驗證）。
            var nla = RegistryHelper.ReadLocalMachineDword(
                @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                "UserAuthentication");
            if (nla == 1)
            {
                yield return new CheckResult
                {
                    Category = "RDP", Title = "RDP 已開啟（NLA 已啟用）",
                    Severity = Severity.Medium,
                    Detail = "遠端桌面可連入，已要求網路層級驗證（NLA）。",
                    Recommendation = "若非必要請關閉 RDP；需要時限制來源 IP、搭配 VPN 並啟用多因素驗證。",
                };
            }
            else
            {
                yield return new CheckResult
                {
                    Category = "RDP", Title = "RDP 已開啟且未要求 NLA",
                    Severity = Severity.High,
                    Detail = "遠端桌面可連入，且未啟用網路層級驗證，較易遭暴力破解。",
                    Recommendation = "啟用 NLA；若非必要請關閉 RDP，需要時限制來源並搭配 VPN。",
                };
            }
        }
        else
        {
            yield return CheckResult.Ok("RDP", "遠端桌面", "RDP 連入已停用。");
        }
    }
}
