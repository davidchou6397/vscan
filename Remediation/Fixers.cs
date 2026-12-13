using VScanHostCheck.Models;

namespace VScanHostCheck.Remediation;

/// <summary>啟用所有設定檔的 Windows 防火牆。</summary>
public sealed class EnableFirewallFix : IRemediation
{
    public string Id => "firewall-on";
    public string Title => "防火牆未啟用";
    public string Action => "啟用所有設定檔（網域／私人／公用）的 Windows 防火牆";
    public FixRisk Risk => FixRisk.Safe;
    public bool NeedsReboot => false;

    public bool AppliesTo(CheckResult r) => r.Category == "防火牆" && r.Title.Contains("未啟用");

    public FixResult Apply()
    {
        var (ok, output) = ProcessRunner.Run("netsh", "advfirewall set allprofiles state on");
        return new FixResult { Title = Title, Success = ok, Message = ok ? "已啟用防火牆。" : output };
    }
}

/// <summary>停用 SMBv1（檔案分享舊協定，WannaCry 等攻擊入口）。</summary>
public sealed class DisableSmb1Fix : IRemediation
{
    public string Id => "smb1-off";
    public string Title => "SMBv1 可能仍啟用";
    public string Action => "停用 SMBv1 伺服器協定（登錄檔 LanmanServer\\Parameters\\SMB1 = 0）";
    public FixRisk Risk => FixRisk.Caution;   // 極舊的裝置/系統可能靠 SMB1 連線
    public bool NeedsReboot => true;

    public bool AppliesTo(CheckResult r) => r.Title.Contains("SMBv1");

    public FixResult Apply()
    {
        var (ok, prev, msg) = RegistryWriter.SetLocalMachineDword(
            @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0);
        return new FixResult
        {
            Title = Title, Success = ok, Previous = prev, NeedsReboot = true,
            Message = ok ? "已停用 SMBv1（重開機後生效）。" : msg,
        };
    }
}

/// <summary>停用來賓（Guest）帳戶。</summary>
public sealed class DisableGuestFix : IRemediation
{
    public string Id => "guest-off";
    public string Title => "Guest 來賓帳戶已啟用";
    public string Action => "停用來賓帳戶（net user Guest /active:no）";
    public FixRisk Risk => FixRisk.Safe;
    public bool NeedsReboot => false;

    public bool AppliesTo(CheckResult r) => r.Title.Contains("Guest");

    public FixResult Apply()
    {
        var (ok, output) = ProcessRunner.Run("net", "user Guest /active:no");
        return new FixResult
        {
            Title = Title, Success = ok,
            Message = ok ? "已停用來賓帳戶。"
                         : $"停用失敗（帳戶名稱可能已在地化）：{output}",
        };
    }
}

/// <summary>重新啟用使用者帳戶控制（UAC）。</summary>
public sealed class EnableUacFix : IRemediation
{
    public string Id => "uac-on";
    public string Title => "UAC 已停用";
    public string Action => "重新啟用 UAC（登錄檔 EnableLUA = 1，需重開機）";
    public FixRisk Risk => FixRisk.Caution;   // 需重開機；部分舊程式行為會改變
    public bool NeedsReboot => true;

    public bool AppliesTo(CheckResult r) => r.Title.Contains("UAC 已停用");

    public FixResult Apply()
    {
        var (ok, prev, msg) = RegistryWriter.SetLocalMachineDword(
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", 1);
        return new FixResult
        {
            Title = Title, Success = ok, Previous = prev, NeedsReboot = true,
            Message = ok ? "已啟用 UAC（重開機後生效）。" : msg,
        };
    }
}

/// <summary>以防火牆規則「封鎖連入」某個高風險埠（可逆；不停用服務）。
/// 一律 Caution、確認清單中預設不勾，由使用者決定是否關閉。</summary>
public sealed class BlockInboundPortFix : IRemediation
{
    private readonly int _port;
    private readonly string _svc;
    private readonly string _extra;

    public BlockInboundPortFix(int port, string svc, string extra = "")
    {
        _port = port; _svc = svc; _extra = extra;
    }

    public string Id => $"block-port-{_port}";
    public string Title => $"{_svc} 連接埠 {_port} 正在監聽";
    public string Action => $"以防火牆封鎖連入 TCP {_port}（{_svc}）{_extra}";
    public FixRisk Risk => FixRisk.Caution;
    public bool NeedsReboot => false;

    public bool AppliesTo(CheckResult r) =>
        r.Category == "連接埠" && r.Title.Contains($"連接埠 {_port}");

    public FixResult Apply()
    {
        var rule = $"VScan block {_port}";
        var (ok, output) = ProcessRunner.Run("netsh",
            $"advfirewall firewall add rule name=\"{rule}\" dir=in action=block protocol=TCP localport={_port}");
        return new FixResult
        {
            Title = Title, Success = ok,
            Message = ok
                ? $"已新增防火牆規則封鎖連入 {_port}。還原：netsh advfirewall firewall delete rule name=\"{rule}\""
                : output,
        };
    }
}

/// <summary>為 RDP 啟用網路層級驗證（NLA）。</summary>
public sealed class EnableRdpNlaFix : IRemediation
{
    public string Id => "rdp-nla-on";
    public string Title => "RDP 已開啟且未要求 NLA";
    public string Action => "為遠端桌面啟用網路層級驗證（NLA）";
    public FixRisk Risk => FixRisk.Caution;   // 極舊的 RDP 用戶端可能無法連線
    public bool NeedsReboot => false;

    public bool AppliesTo(CheckResult r) => r.Title.Contains("RDP") && r.Title.Contains("NLA");

    public FixResult Apply()
    {
        var (ok, prev, msg) = RegistryWriter.SetLocalMachineDword(
            @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication", 1);
        return new FixResult
        {
            Title = Title, Success = ok, Previous = prev,
            Message = ok ? "已為 RDP 啟用 NLA。" : msg,
        };
    }
}
