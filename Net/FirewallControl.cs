using System.Diagnostics;

namespace VScanHostCheck.Net;

/// <summary>以 Windows 防火牆封鎖與某遠端 IP 的進出流量（供連線監控切斷可疑連線）。
/// 需系統管理員權限。</summary>
public static class FirewallControl
{
    public static (bool ok, string msg) BlockRemoteIp(string ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || !System.Net.IPAddress.TryParse(ip, out _))
            return (false, $"IP {ip} 無效。");
        var ro = Netsh($"advfirewall firewall add rule name=\"VScan-BlockIP-{ip}-out\" dir=out action=block remoteip={ip}");
        var ri = Netsh($"advfirewall firewall add rule name=\"VScan-BlockIP-{ip}-in\" dir=in action=block remoteip={ip}");
        return (ro || ri)
            ? (true, $"已封鎖與 {ip} 的進出連線。")
            : (false, $"封鎖 {ip} 失敗（請確認以系統管理員執行）。");
    }

    private static bool Netsh(string args)
    {
        try
        {
            var psi = new ProcessStartInfo("netsh", args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return false;
            p.WaitForExit(10_000);
            return p.ExitCode == 0;
        }
        catch { return false; }
    }
}
