using System.Diagnostics;
using System.Threading;
using VScanHostCheck.Net;

namespace VScanHostCheck.ProcessMgmt;

/// <summary>持續監控：每隔數秒，若指定「程式名」或「占用埠」再度出現，就自動結束它。
/// 用於會自動重開(respawn)的程序。使用者層的 kill 迴圈只能治標——受保護/系統程序殺不掉，
/// 真正的惡意常駐應以移除/乾淨環境處理。全程記稽核、可隨時停止。</summary>
public sealed class ProcessWatchdog
{
    private Timer? _timer;
    private HashSet<string> _names = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<int> _ports = new();
    private readonly Action<string> _onKill;

    public bool IsRunning => _timer is not null;

    public ProcessWatchdog(Action<string> onKill) => _onKill = onKill;

    public void Start(IEnumerable<string> names, IEnumerable<int> ports, int intervalMs = 3000)
    {
        Stop();
        _names = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        _ports = new HashSet<int>(ports);
        _timer = new Timer(_ => Tick(), null, intervalMs, intervalMs);
    }

    public void Stop()
    {
        _timer?.Dispose();
        _timer = null;
    }

    private void Tick()
    {
        try
        {
            foreach (var name in _names)
            {
                Process[] procs;
                try { procs = Process.GetProcessesByName(name); } catch { continue; }
                foreach (var p in procs)
                {
                    try { using (p) { int id = p.Id; p.Kill(); _onKill($"watchdog 結束 {name} (PID {id})"); } }
                    catch { }
                }
            }

            if (_ports.Count > 0)
            {
                foreach (var l in TcpOwners.GetListeners())
                {
                    if (l.Pid > 4 && _ports.Contains(l.Port))
                    {
                        var (ok, _) = ProcessControl.Kill(l.Pid);
                        if (ok) _onKill($"watchdog 結束占用埠 {l.Port} 的 PID {l.Pid}");
                    }
                }
            }
        }
        catch { /* 單次巡檢失敗就算了，下次再試 */ }
    }
}
