using System.Diagnostics;

namespace VScanHostCheck.ProcessMgmt;

/// <summary>結束程序。只在使用者於確認視窗明確選取後才呼叫。</summary>
public static class ProcessControl
{
    public static (bool Ok, string Message) Kill(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            var name = p.ProcessName;
            p.Kill();
            p.WaitForExit(5000);
            return (true, $"已結束 {name} (PID {pid})");
        }
        catch (Exception ex)
        {
            return (false, $"結束 PID {pid} 失敗：{ex.Message}");
        }
    }
}
