using System.Collections.Generic;
using System.Linq;
using System.Windows;

namespace VScanHostCheck;

public partial class NetworkScanDialog : Window
{
    public IReadOnlyList<string> Targets { get; private set; } = new List<string>();

    public bool FullPorts => FullPortsCheck.IsChecked == true;

    public NetworkScanDialog()
    {
        InitializeComponent();
    }

    private void Start_Click(object sender, RoutedEventArgs e)
    {
        var targets = (TargetsBox.Text ?? "")
            .Split(new[] { '\n', '\r', ',' })
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .Distinct()
            .ToList();

        if (targets.Count == 0)
        {
            MessageBox.Show(this, "請至少輸入一個主機或網段。", "掃描網段",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (AuthCheck.IsChecked != true)
        {
            MessageBox.Show(this, "請先勾選授權確認才能掃描。", "掃描網段",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        Targets = targets;
        DialogResult = true;
    }
}
