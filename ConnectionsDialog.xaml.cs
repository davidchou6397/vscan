using System.Collections.Generic;
using System.Linq;
using System.Windows;
using VScanHostCheck.Audit;
using VScanHostCheck.Net;

namespace VScanHostCheck;

public partial class ConnectionsDialog : Window
{
    public sealed class ConnRow
    {
        public required string Remote { get; init; }
        public required string Header { get; init; }
        public required string Detail { get; init; }
        public bool Suspicious { get; init; }
        public bool IsSelected { get; set; }
        public string RiskColor => Suspicious ? "#c0392b" : "#222222";
    }

    public ConnectionsDialog()
    {
        InitializeComponent();
        Load();
    }

    private void Load()
    {
        var rows = Connections.GetEstablished().Select(c => new ConnRow
        {
            Remote = c.Remote,
            Header = $"{c.ProcName} (PID {c.Pid}) → {c.Remote}:{c.RemotePort}"
                     + (c.Suspicious ? "  ⚠ 可疑" : ""),
            Detail = $"本機埠 {c.LocalPort}｜{(c.Signed ? "已簽章" : "未簽章")}"
                     + (c.Path is null ? "" : $"\n{c.Path}"),
            Suspicious = c.Suspicious,
        }).ToList();
        ConnList.ItemsSource = rows;
    }

    private void Refresh_Click(object sender, RoutedEventArgs e) => Load();

    private void Block_Click(object sender, RoutedEventArgs e)
    {
        var rows = (ConnList.ItemsSource as IEnumerable<ConnRow>)?.Where(r => r.IsSelected).ToList()
                   ?? new List<ConnRow>();
        if (rows.Count == 0)
        {
            MessageBox.Show(this, "尚未勾選任何連線。", "外送連線監控",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var ips = rows.Select(r => r.Remote).Distinct().ToList();
        if (MessageBox.Show(this, $"確定封鎖與下列 {ips.Count} 個遠端 IP 的連線？\n\n{string.Join("\n", ips)}",
                "封鎖連線", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        var msgs = new List<string>();
        foreach (var ip in ips)
        {
            var (ok, m) = FirewallControl.BlockRemoteIp(ip);
            AuditLog.Write("block-ip", $"{ip} ok={ok}");
            msgs.Add((ok ? "✓ " : "✗ ") + m);
        }
        MessageBox.Show(this, string.Join("\n", msgs), "封鎖連線",
            MessageBoxButton.OK, MessageBoxImage.Information);
        Load();
    }
}
