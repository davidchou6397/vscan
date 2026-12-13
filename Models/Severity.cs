namespace VScanHostCheck.Models;

/// <summary>風險等級，數值越大越嚴重（方便排序）。</summary>
public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

public static class SeverityExtensions
{
    public static string Label(this Severity s) => s switch
    {
        Severity.Critical => "嚴重",
        Severity.High => "高",
        Severity.Medium => "中",
        Severity.Low => "低",
        _ => "資訊",
    };

    /// <summary>報告用的十六進位顏色。</summary>
    public static string Color(this Severity s) => s switch
    {
        Severity.Critical => "#8e1b1b",
        Severity.High => "#c0392b",
        Severity.Medium => "#d68910",
        Severity.Low => "#2e86c1",
        _ => "#7f8c8d",
    };
}
