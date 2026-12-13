using System.Linq;
using System.Threading;
using VScanHostCheck.Checks;
using VScanHostCheck.Models;
using VScanHostCheck.Net;

namespace VScanHostCheck.Monitoring;

/// <summary>背景監控發出的一則告警。Kind 標示類型，Port 在可疑埠告警時帶出埠號（供自動限流用）。</summary>
public sealed record MonitorAlert(string Title, string Message, Severity Severity,
    string? Kind = null, int? Port = null);

/// <summary>輕量背景監控：定時檢查「可疑程序占用連接埠」與「防毒防護狀態」，
/// 發現新異常就透過 onAlert 回報（由系統匣氣泡通知呈現）。
/// 純偵測：不終止任何程序、不連外。檢查在背景執行緒進行，不阻塞 UI。</summary>
public sealed class BackgroundMonitor : IDisposable
{
    private readonly Action<MonitorAlert> _onAlert;
    private readonly Timer _timer;
    private readonly HashSet<string> _seenPorts = new();
    private readonly HashSet<string> _seenPersist = new();
    private bool _persistInit;
    private int _busy;
    private bool _defenderWarned;

    public int IntervalMs { get; }
    public bool IsRunning { get; private set; }

    public BackgroundMonitor(Action<MonitorAlert> onAlert, int intervalMs = 60_000)
    {
        _onAlert = onAlert;
        IntervalMs = intervalMs;
        _timer = new Timer(_ => Tick(), null, Timeout.Infinite, Timeout.Infinite);
    }

    /// <summary>啟動：延遲 8 秒做第一次（避開開機尖峰），之後每 IntervalMs 一次。</summary>
    public void Start()
    {
        _timer.Change(8_000, IntervalMs);
        IsRunning = true;
    }

    public void Stop()
    {
        _timer.Change(Timeout.Infinite, Timeout.Infinite);
        IsRunning = false;
    }

    private void Tick()
    {
        // 單次只跑一輪，避免上一輪還沒結束就重入。
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        try
        {
            CheckSuspiciousPorts();
            CheckDefender();
            CheckPersistence();
        }
        catch { /* 背景監控失敗不應讓程式崩潰；下一輪再試 */ }
        finally { Interlocked.Exchange(ref _busy, 0); }
    }

    // 只對「新出現」的可疑占用發通知，避免同一個反覆洗版。
    private void CheckSuspiciousPorts()
    {
        foreach (var l in TcpOwners.GetListeners())
        {
            if (!l.Suspicious) continue;
            var key = $"{l.Pid}|{l.Port}|{l.Path}";
            if (_seenPorts.Add(key))
                _onAlert(new MonitorAlert(
                    "可疑程序占用連接埠",
                    $"{l.ProcName}（PID {l.Pid}）正在監聽埠 {l.Port}，未簽章且路徑可疑。",
                    Severity.High, Kind: "suspicious-port", Port: l.Port));
        }
    }

    // 新出現的自動啟動／常駐項目（開機自啟、服務…）：首輪建基線，之後有新增才告警。
    private void CheckPersistence()
    {
        var items = Checks.PersistenceAudit.Enumerate();
        if (!_persistInit)
        {
            foreach (var it in items) _seenPersist.Add($"{it.Location}|{it.Name}|{it.Command}");
            _persistInit = true;
            return;
        }
        foreach (var it in items)
        {
            var key = $"{it.Location}|{it.Name}|{it.Command}";
            if (_seenPersist.Add(key))
                _onAlert(new MonitorAlert(
                    it.Suspicious ? "可疑的新常駐項目" : "新增自動啟動項目",
                    $"{it.Kind}：{it.Name} → {it.Command}"
                    + (it.Suspicious ? "（未簽章／非信任路徑）" : ""),
                    it.Suspicious ? Severity.High : Severity.Low));
        }
    }

    // 防毒即時防護／病毒碼異常：恢復前只提醒一次，恢復後重置。
    private void CheckDefender()
    {
        var high = new DefenderCheck().Run().FirstOrDefault(r => r.Severity >= Severity.High);
        if (high is not null)
        {
            if (_defenderWarned) return;
            _defenderWarned = true;
            _onAlert(new MonitorAlert("防毒防護異常", $"{high.Title}：{high.Detail}", Severity.High));
        }
        else
        {
            _defenderWarned = false;
        }
    }

    public void Dispose() => _timer.Dispose();
}
