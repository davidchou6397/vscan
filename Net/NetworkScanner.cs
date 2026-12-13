using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using VScanHostCheck.Models;

namespace VScanHostCheck.Net;

/// <summary>在授權範圍內掃描指定主機／網段：非破壞性 TCP 連線 + banner，不做利用。
/// 呼叫端必須先取得使用者的授權確認（見 NetworkScanDialog）。目標由使用者明確輸入，
/// CIDR 會展開但有上限，避免誤掃過大範圍。</summary>
public sealed class NetworkScanner
{
    public static readonly int[] DefaultPorts =
    {
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
        1433, 3306, 3389, 5432, 5900, 8080, 8443,
    };

    private static readonly Dictionary<int, (string Svc, Severity Sev)> Risky = new()
    {
        [23] = ("Telnet", Severity.High), [135] = ("RPC", Severity.Medium),
        [139] = ("NetBIOS", Severity.Medium), [445] = ("SMB", Severity.High),
        [3389] = ("RDP", Severity.High), [5900] = ("VNC", Severity.High),
        [1433] = ("MSSQL", Severity.Medium), [3306] = ("MySQL", Severity.Medium),
        [5432] = ("PostgreSQL", Severity.Medium),
    };

    public async Task<IReadOnlyList<CheckResult>> ScanAsync(
        IReadOnlyList<string> targets, int[]? ports = null,
        IProgress<string>? progress = null, int maxParallel = 64,
        int timeoutMs = 800, int hostCap = 1024, CancellationToken ct = default)
    {
        ports ??= DefaultPorts;
        var hosts = ExpandTargets(targets, hostCap, out int skipped);
        var results = new ConcurrentBag<CheckResult>();

        if (hosts.Count == 0)
        {
            results.Add(CheckResult.Ok("網路", "網段掃描", "沒有可掃描的有效標的。"));
            return results.ToList();
        }

        var pairs = new List<(string Host, int Port)>();
        foreach (var h in hosts)
            foreach (var p in ports)
                pairs.Add((h, p));

        int done = 0, total = pairs.Count;
        await Parallel.ForEachAsync(pairs,
            new ParallelOptions { MaxDegreeOfParallelism = maxParallel, CancellationToken = ct },
            async (pair, c) =>
            {
                var (banner, open) = await ProbeAsync(pair.Host, pair.Port, timeoutMs, c);
                if (open)
                {
                    if (Risky.TryGetValue(pair.Port, out var info))
                        results.Add(new CheckResult
                        {
                            Category = "網路", Title = $"{pair.Host}:{pair.Port} 開放 {info.Svc}",
                            Severity = info.Sev,
                            Detail = string.IsNullOrEmpty(banner) ? "（無 banner）" : banner,
                            Recommendation = $"確認 {info.Svc} 是否必要對外；非必要請關閉或以防火牆限制來源。",
                        });
                    else
                        results.Add(CheckResult.Ok("網路", $"{pair.Host}:{pair.Port} 開放",
                            string.IsNullOrEmpty(banner) ? "（無 banner）" : banner));
                }
                int d = Interlocked.Increment(ref done);
                if (d % 50 == 0 || d == total)
                    progress?.Report($"掃描中 {d}/{total}（{hosts.Count} 台 × {ports.Length} 埠）");
            });

        if (skipped > 0)
            results.Add(new CheckResult
            {
                Category = "網路", Title = "部分標的超出上限未掃",
                Severity = Severity.Info,
                Detail = $"標的數超過上限 {hostCap}，略過 {skipped} 台。",
                Recommendation = "縮小網段或分批掃描。",
            });

        return results.ToList();
    }

    // --- 目標展開 ---
    public static List<string> ExpandTargets(IEnumerable<string> entries, int cap, out int skipped)
    {
        var hosts = new List<string>();
        var seen = new HashSet<string>();
        skipped = 0;
        foreach (var raw in entries)
        {
            var e = raw.Trim();
            if (e.Length == 0) continue;
            IEnumerable<string> expanded = e.Contains('/') ? ExpandCidr(e) : new[] { e };
            foreach (var h in expanded)
            {
                if (hosts.Count >= cap) { skipped++; continue; }
                if (seen.Add(h)) hosts.Add(h);
            }
        }
        return hosts;
    }

    private static IEnumerable<string> ExpandCidr(string cidr)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var baseIp)
            || baseIp.AddressFamily != AddressFamily.InterNetwork
            || !int.TryParse(parts[1], out var prefix) || prefix < 0 || prefix > 32)
            yield break;

        var b = baseIp.GetAddressBytes();
        uint ip = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        uint mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
        uint network = ip & mask;
        uint broadcast = network | ~mask;
        uint start = prefix < 31 ? network + 1 : network;
        uint end = prefix < 31 ? broadcast - 1 : broadcast;
        for (uint a = start; a >= start && a <= end; a++)
        {
            yield return $"{(a >> 24) & 0xFF}.{(a >> 16) & 0xFF}.{(a >> 8) & 0xFF}.{a & 0xFF}";
            if (a == 0xFFFFFFFF) break;
        }
    }

    // --- 單一探測（非破壞性）---
    private static async Task<(string Banner, bool Open)> ProbeAsync(
        string host, int port, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var client = new TcpClient();
            Task connect = client.ConnectAsync(host, port);
            if (await Task.WhenAny(connect, Task.Delay(timeoutMs, ct)) != connect || !client.Connected)
                return ("", false);
            await connect;  // 觀察例外
            using var ns = client.GetStream();
            var buf = new byte[128];
            int n = 0;
            try
            {
                Task<int> read = ns.ReadAsync(buf, 0, buf.Length, ct);
                if (await Task.WhenAny(read, Task.Delay(600, ct)) == read) n = await read;
            }
            catch { n = 0; }
            return (n > 0 ? Encoding.ASCII.GetString(buf, 0, n).Trim() : "", true);
        }
        catch
        {
            return ("", false);
        }
    }
}
