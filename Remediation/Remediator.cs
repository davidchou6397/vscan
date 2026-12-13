using VScanHostCheck.Models;

namespace VScanHostCheck.Remediation;

/// <summary>把檢查結果對應到可套用的修復，並負責套用與記錄。
/// 僅強化本機設定；套用前先嘗試建立系統還原點，每筆改動記錄原值以利回溯。</summary>
public sealed class Remediator
{
    private readonly IRemediation[] _fixers =
    {
        new EnableFirewallFix(),
        new DisableSmb1Fix(),
        new DisableGuestFix(),
        new EnableUacFix(),
        new EnableRdpNlaFix(),
        // 高風險埠：確認清單中預設不勾，由使用者選是否封鎖。
        new BlockInboundPortFix(445, "SMB"),
        new BlockInboundPortFix(139, "NetBIOS"),
        new BlockInboundPortFix(135, "RPC", "（注意：可能影響 RPC/DCOM、遠端管理，確認後再勾）"),
    };

    /// <summary>針對這批結果，列出有對應修復的項目（去重）。</summary>
    public IReadOnlyList<IRemediation> Applicable(IReadOnlyList<CheckResult> results)
    {
        var list = new List<IRemediation>();
        foreach (var fixer in _fixers)
        {
            if (results.Any(fixer.AppliesTo))
                list.Add(fixer);
        }
        return list;
    }

    /// <summary>嘗試建立系統還原點。失敗（如還原功能停用或頻率限制）不視為錯誤。</summary>
    public (bool Ok, string Message) TryCreateRestorePoint()
    {
        var (ok, output) = ProcessRunner.Run(
            "powershell",
            "-NoProfile -Command \"Checkpoint-Computer -Description 'VScan 修復前' "
            + "-RestorePointType MODIFY_SETTINGS\"",
            timeoutMs: 120000);
        return (ok, ok ? "已建立系統還原點。" : $"未建立還原點（可忽略）：{output}");
    }

    /// <summary>套用選定的修復，回傳每筆結果。</summary>
    public IReadOnlyList<FixResult> Apply(IEnumerable<IRemediation> selected)
    {
        var results = new List<FixResult>();
        foreach (var fixer in selected)
        {
            try
            {
                results.Add(fixer.Apply());
            }
            catch (Exception ex)
            {
                results.Add(new FixResult
                {
                    Title = fixer.Title, Success = false, Message = ex.Message,
                });
            }
        }
        return results;
    }
}
