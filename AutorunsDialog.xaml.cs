using System.Collections.Generic;
using System.Linq;
using System.Windows;
using VScanHostCheck.Audit;
using VScanHostCheck.Checks;
using VScanHostCheck.Remediation;

namespace VScanHostCheck;

public partial class AutorunsDialog : Window
{
    public sealed class Row
    {
        public required string DisableKey { get; init; }
        public required string Header { get; init; }
        public required string Detail { get; init; }
        public bool Suspicious { get; init; }
        public bool IsSelected { get; set; }
        public string RiskColor => Suspicious ? "#c0392b" : "#222222";
    }

    private List<Row> _all = new();

    public AutorunsDialog()
    {
        InitializeComponent();
        Load();
    }

    private void Load()
    {
        _all = PersistenceAudit.Enumerate().Select(p => new Row
        {
            DisableKey = p.DisableKey,
            Header = $"[{p.Kind}] {p.Name}" + (p.Suspicious ? "  ⚠ 可疑" : ""),
            Detail = $"{p.Location}｜{(p.Signed ? "已簽章" : "未簽章")}\n{p.Command}",
            Suspicious = p.Suspicious,
        }).ToList();
        ItemList.ItemsSource = _all;
    }

    private void OnlySusp_Click(object sender, RoutedEventArgs e)
        => ItemList.ItemsSource = _all.Where(r => r.Suspicious).ToList();

    private void ShowAll_Click(object sender, RoutedEventArgs e)
        => ItemList.ItemsSource = _all;

    private void Disable_Click(object sender, RoutedEventArgs e)
    {
        var rows = _all.Where(r => r.IsSelected).ToList();
        if (rows.Count == 0)
        {
            MessageBox.Show(this, "尚未勾選任何項目。", "自動啟動管理",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (MessageBox.Show(this, $"確定停用所選 {rows.Count} 個自動啟動項目？（可復原）",
                "停用自動啟動", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        var msgs = new List<string>();
        foreach (var r in rows)
        {
            var (ok, m) = PersistenceControl.Disable(r.DisableKey);
            AuditLog.Write("disable-persist", $"{r.DisableKey} ok={ok}");
            msgs.Add((ok ? "✓ " : "✗ ") + m);
        }
        MessageBox.Show(this, string.Join("\n", msgs), "停用自動啟動",
            MessageBoxButton.OK, MessageBoxImage.Information);
        Load();
    }
}
