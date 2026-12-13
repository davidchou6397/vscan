using VScanHostCheck.Models;

namespace VScanHostCheck.Remediation;

/// <summary>修復的風險等級：Safe 可安心套用；Caution 可能影響連線/行為，需使用者自行確認。</summary>
public enum FixRisk
{
    Safe,
    Caution,
}

/// <summary>單一修復的結果。</summary>
public sealed class FixResult
{
    public required string Title { get; init; }
    public required bool Success { get; init; }
    public string Message { get; init; } = "";
    public string? Previous { get; init; }   // 改動前的原值（可回溯）
    public bool NeedsReboot { get; init; }
}

/// <summary>一個可套用的修復動作。只修復本機設定，皆為系統強化，非攻擊行為。</summary>
public interface IRemediation
{
    string Id { get; }
    string Title { get; }        // 對應的風險項目名稱
    string Action { get; }       // 將執行的動作（人類可讀）
    FixRisk Risk { get; }
    bool NeedsReboot { get; }

    /// <summary>此修復是否對應到某筆檢查結果（用來決定是否顯示給使用者）。</summary>
    bool AppliesTo(CheckResult result);

    /// <summary>實際套用修復。實作不得拋出例外，失敗以 FixResult.Success=false 回報。</summary>
    FixResult Apply();
}
