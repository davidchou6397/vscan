using System.Diagnostics;

namespace VScanHostCheck.Remediation;

/// <summary>執行系統指令（netsh / net / powershell）的輔助。隱藏視窗、擷取輸出。</summary>
internal static class ProcessRunner
{
    public static (bool Ok, string Output) Run(string file, string args, int timeoutMs = 30000)
    {
        try
        {
            var psi = new ProcessStartInfo(file, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return (false, "無法啟動程序。");
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(); } catch { /* ignore */ }
                return (false, "執行逾時。");
            }
            return (p.ExitCode == 0, output.Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}
