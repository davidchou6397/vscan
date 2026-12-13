using System.Diagnostics;
using System.IO;

namespace VScanHostCheck.Hardening;

/// <summary>在敏感操作/啟動時呼叫 NativeAOT 的 VScanGuard.exe（若與本程式放在一起），
/// 依其結束碼判斷（0=乾淨、2=疑似）。找不到就略過。</summary>
public static class GuardRunner
{
    public static (bool Ran, bool Suspicious, string Output) Run(int timeoutMs = 20000)
    {
        try
        {
            var exe = Path.Combine(AppContext.BaseDirectory, "VScanGuard.exe");
            if (!File.Exists(exe))
                return (false, false, "VScanGuard.exe 不存在（未隨附），略過。");

            var psi = new ProcessStartInfo(exe)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return (false, false, "無法啟動 VScanGuard。");
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(); } catch { }
                return (true, false, "VScanGuard 執行逾時。");
            }
            return (true, p.ExitCode == 2, output.Trim());
        }
        catch (Exception ex)
        {
            return (false, false, ex.Message);
        }
    }
}
