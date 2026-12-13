namespace VScanHostCheck.Models;

/// <summary>單一檢查項目的結果。檢查層不依賴 WPF，純資料。</summary>
public sealed class CheckResult
{
    public required string Category { get; init; }   // 分類（防火牆、帳號…）
    public required string Title { get; init; }       // 項目名稱
    public required Severity Severity { get; init; }
    public string Detail { get; init; } = "";         // 檢查到的實際狀態
    public string Recommendation { get; init; } = ""; // 修正建議

    public string SeverityLabel => Severity.Label();
    public string SeverityColor => Severity.Color();

    public static CheckResult Ok(string category, string title, string detail) => new()
    {
        Category = category, Title = title, Severity = Severity.Info, Detail = detail,
    };
}
