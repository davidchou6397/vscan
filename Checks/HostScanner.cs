using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>執行所有檢查、彙整結果並算出整體分數。單一檢查丟出例外不會中斷整體。</summary>
public sealed class HostScanner
{
    private readonly ICheck[] _checks =
    {
        new OsPatchCheck(),
        new FirewallCheck(),
        new OpenPortsCheck(),
        new SmbRdpCheck(),
        new UacCheck(),
        new DefenderCheck(),
        new AccountsCheck(),
        new ActiveServiceProbeCheck(),
        new InstalledSoftwareCheck(),
        new SelfIntegrityCheck(),
        new PersistenceAudit(),
        new SecurityEventAudit(),
        new UsbAudit(),
    };

    public IReadOnlyList<CheckResult> RunAll()
    {
        var results = new List<CheckResult>();
        foreach (var check in _checks)
        {
            try
            {
                results.AddRange(check.Run());
            }
            catch (Exception ex)
            {
                results.Add(new CheckResult
                {
                    Category = "錯誤", Title = $"{check.Name} 檢查失敗",
                    Severity = Severity.Low, Detail = ex.Message,
                    Recommendation = "請以系統管理員身分重新執行。",
                });
            }
        }
        // 嚴重的排前面
        results.Sort((a, b) => b.Severity.CompareTo(a.Severity));
        return results;
    }

    /// <summary>0–100 風險分數（越高越差）+ 評級，規則與 VScan 一致：最嚴重項目定底分。</summary>
    public static (double Score, string Grade, Dictionary<Severity, int> Counts) Summarize(
        IReadOnlyList<CheckResult> results)
    {
        var counts = new Dictionary<Severity, int>();
        foreach (Severity s in Enum.GetValues<Severity>()) counts[s] = 0;
        foreach (var r in results) counts[r.Severity]++;

        var worst = results.Count == 0 ? Severity.Info : results.Max(r => r.Severity);
        double floor = worst switch
        {
            Severity.Critical => 75,
            Severity.High => 50,
            Severity.Medium => 25,
            Severity.Low => 8,
            _ => 0,
        };
        double weighted = counts[Severity.Critical] * 40 + counts[Severity.High] * 15
            + counts[Severity.Medium] * 5 + counts[Severity.Low] * 1;
        double volume = Math.Min(25, Math.Sqrt(weighted));
        double score = Math.Min(100, floor + volume);

        string grade = score >= 80 ? "F" : score >= 60 ? "D" : score >= 40 ? "C"
            : score >= 20 ? "B" : "A";
        return (Math.Round(score, 1), grade, counts);
    }
}
