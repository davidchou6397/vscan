using VScanHostCheck.Models;
using VScanHostCheck.Net;

namespace VScanHostCheck.Checks;

/// <summary>本機 TCP 監聽埠（讀作業系統監聽表，本機即為「全埠」）＋ 擁有的 process。
/// 標示敏感服務埠，以及「可疑占用」（擁有者未簽章且位於非信任路徑）。純偵測。</summary>
public sealed class OpenPortsCheck : ICheck
{
    public string Name => "開放連接埠";

    private static readonly Dictionary<int, (string Svc, Severity Sev)> Risky = new()
    {
        [23] = ("Telnet", Severity.High), [135] = ("RPC", Severity.Medium),
        [139] = ("NetBIOS", Severity.Medium), [445] = ("SMB", Severity.High),
        [3389] = ("RDP", Severity.High), [5900] = ("VNC", Severity.High),
        [1433] = ("MSSQL", Severity.Medium), [3306] = ("MySQL", Severity.Medium),
    };

    public IEnumerable<CheckResult> Run()
    {
        List<TcpOwners.Listener> listeners;
        try { listeners = TcpOwners.GetListeners(); }
        catch { listeners = new(); }

        if (listeners.Count == 0)
        {
            yield return CheckResult.Ok("連接埠", "監聽中的 TCP 連接埠", "未偵測到監聽埠（或無法列舉）。");
            yield break;
        }

        foreach (var l in listeners)
        {
            string owner = $"{l.ProcName} (PID {l.Pid})";

            // 可疑占用：不明/未簽章且非信任路徑的程式在聽
            if (l.Suspicious)
                yield return new CheckResult
                {
                    Category = "連接埠", Title = $"可疑程序占用連接埠 {l.Port}",
                    Severity = Severity.High,
                    Detail = $"{owner} 在聽連接埠 {l.Port}；未簽章且位於非信任路徑：{l.Path}",
                    Recommendation = "確認該程式來源；若無法解釋，於「結束程序」結束它並啟動事件應變。",
                };

            // 敏感服務埠
            if (Risky.TryGetValue(l.Port, out var info))
                yield return new CheckResult
                {
                    Category = "連接埠", Title = $"{info.Svc} 連接埠 {l.Port} 正在監聽",
                    Severity = info.Sev,
                    Detail = $"{owner} 開放 {info.Svc}。",
                    Recommendation = $"若非必要請停用 {info.Svc}，或以防火牆限制來源；可於「一鍵修復」封鎖連入。",
                };

            // 一般資訊（含擁有者）
            if (!l.Suspicious && !Risky.ContainsKey(l.Port))
                yield return CheckResult.Ok("連接埠", $"連接埠 {l.Port}",
                    $"{owner}{(l.Path is null ? "" : $"｜{(l.Signed ? "已簽章" : "未簽章")}")}");
        }
    }
}
