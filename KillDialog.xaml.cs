using System.Collections.Generic;
using System.Linq;
using System.Windows;
using VScanHostCheck.Net;

namespace VScanHostCheck;

public partial class KillDialog : Window
{
    public sealed class KillOption
    {
        public required int Pid { get; init; }
        public required string Name { get; init; }
        public required List<int> Ports { get; init; }
        public required string Header { get; init; }
        public required string Detail { get; init; }
        public bool Suspicious { get; init; }
        public bool IsSelected { get; set; }
        public string RiskColor => Suspicious ? "#c0392b" : "#222222";
    }

    private readonly List<KillOption> _options;

    public KillDialog(IEnumerable<TcpOwners.Listener> listeners)
    {
        InitializeComponent();
        // 依 PID 匯總：一個程序可能占多個埠。排除系統(PID<=4)。
        _options = listeners
            .Where(l => l.Pid > 4)
            .GroupBy(l => l.Pid)
            .Select(g =>
            {
                var first = g.First();
                var portList = g.Select(x => x.Port).Distinct().OrderBy(p => p).ToList();
                var ports = string.Join(", ", portList);
                bool susp = g.Any(x => x.Suspicious);
                string sig = first.Path is null ? "" : (first.Signed ? "｜已簽章" : "｜未簽章");
                return new KillOption
                {
                    Pid = first.Pid,
                    Name = first.ProcName,
                    Ports = portList,
                    Header = $"{first.ProcName} (PID {first.Pid})" + (susp ? "  ⚠ 可疑" : ""),
                    Detail = $"埠：{ports}{sig}" + (first.Path is null ? "" : $"\n{first.Path}"),
                    Suspicious = susp,
                    IsSelected = false,   // 殺程序危險，一律預設不勾
                };
            })
            .OrderByDescending(o => o.Suspicious)
            .ToList();
        ProcList.ItemsSource = _options;
    }

    public IReadOnlyList<int> SelectedPids =>
        _options.Where(o => o.IsSelected).Select(o => o.Pid).ToList();

    public bool Watch => WatchCheck.IsChecked == true;


    public IReadOnlyList<string> SelectedNames =>
        _options.Where(o => o.IsSelected).Select(o => o.Name).Distinct().ToList();

    public IReadOnlyList<int> SelectedPorts =>
        _options.Where(o => o.IsSelected).SelectMany(o => o.Ports).Distinct().ToList();

    private void Kill_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedPids.Count == 0)
        {
            MessageBox.Show(this, "尚未勾選任何程序。", "結束程序",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (MessageBox.Show(this, $"確定結束所選 {SelectedPids.Count} 個程序？此動作無法復原。",
                "結束程序", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;
        DialogResult = true;
    }
}
