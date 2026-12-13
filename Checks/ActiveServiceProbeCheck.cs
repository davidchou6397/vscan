using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>主動探測「本機」正在監聽的服務：連到 localhost 的各埠，讀取 banner。
/// 範圍只限這台機器（127.0.0.1）——本工具是本機健檢，不對其他主機掃描。
/// 連線即讀 banner，非破壞性，不送任何攻擊載荷。</summary>
public sealed class ActiveServiceProbeCheck : ICheck
{
    public string Name => "本機服務探測";

    public IEnumerable<CheckResult> Run()
    {
        int[]? ports = null;
        try
        {
            ports = IPGlobalProperties.GetIPGlobalProperties()
                .GetActiveTcpListeners()
                .Select(ep => ep.Port)
                .Distinct()
                .OrderBy(p => p)
                .ToArray();
        }
        catch
        {
            ports = null;
        }

        if (ports is null)
        {
            yield return new CheckResult
            {
                Category = "服務", Title = "本機服務探測失敗",
                Severity = Severity.Low, Detail = "無法列舉監聽連接埠。",
                Recommendation = "請以系統管理員身分重試。",
            };
            yield break;
        }

        foreach (var port in ports)
        {
            var banner = Probe(port);
            if (!string.IsNullOrEmpty(banner))
            {
                yield return CheckResult.Ok("服務", $"連接埠 {port} 服務指紋",
                    Truncate(banner, 160));
            }
        }
    }

    private static string Probe(int port)
    {
        try
        {
            using var client = new TcpClient();
            var connect = client.ConnectAsync("127.0.0.1", port);
            if (!connect.Wait(1500) || !client.Connected) return "";
            using var ns = client.GetStream();
            ns.ReadTimeout = 1000;
            var buf = new byte[256];
            int n;
            try { n = ns.Read(buf, 0, buf.Length); }
            catch { n = 0; }
            return n > 0 ? Encoding.ASCII.GetString(buf, 0, n).Trim() : "";
        }
        catch
        {
            return "";
        }
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + "…";
}
