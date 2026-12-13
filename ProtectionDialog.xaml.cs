using System.Threading.Tasks;
using System.Windows;
using VScanHostCheck.Audit;
using VScanHostCheck.Remediation;

namespace VScanHostCheck;

public partial class ProtectionDialog : Window
{
    public ProtectionDialog()
    {
        InitializeComponent();
        _ = RefreshStatusAsync();
    }

    private async Task RefreshStatusAsync()
    {
        var s = await Task.Run(() => DefenderControl.Status());
        StatusText.Text = "Defender 狀態：\n" + s;
    }

    private async Task RunAsync(string label, Func<(bool ok, string msg)> action)
    {
        ResultText.Text = label + "…";
        AuditLog.Write("protection", label);
        var (ok, msg) = await Task.Run(action);
        ResultText.Text = (ok ? "✓ " : "✗ ") + msg;
        _ = RefreshStatusAsync();
    }

    private async void EnableRtp_Click(object sender, RoutedEventArgs e)
        => await RunAsync("開啟即時防護", DefenderControl.EnableRealtime);

    private async void UpdateSig_Click(object sender, RoutedEventArgs e)
        => await RunAsync("更新病毒碼", DefenderControl.UpdateSignatures);

    private async void QuickScan_Click(object sender, RoutedEventArgs e)
        => await RunAsync("快速掃描（可能需數分鐘）", DefenderControl.QuickScan);

    private async void Cfa_Click(object sender, RoutedEventArgs e)
        => await RunAsync("開啟勒索防護", DefenderControl.EnableControlledFolderAccess);

    private void Connections_Click(object sender, RoutedEventArgs e)
        => new ConnectionsDialog { Owner = this }.ShowDialog();

    private void Autoruns_Click(object sender, RoutedEventArgs e)
        => new AutorunsDialog { Owner = this }.ShowDialog();

    private void Fim_Click(object sender, RoutedEventArgs e)
        => new FimDialog { Owner = this }.ShowDialog();
}
