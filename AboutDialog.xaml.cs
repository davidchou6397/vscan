using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Navigation;
using VScanHostCheck.Audit;
using VScanHostCheck.Intel;
using VScanHostCheck.Security;

namespace VScanHostCheck;

public partial class AboutDialog : Window
{
    public AboutDialog()
    {
        InitializeComponent();
        var v = typeof(AboutDialog).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        VersionText.Text = $"版本 {v}";
    }

    private void Link_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch { /* 無預設處理程式時忽略 */ }
        e.Handled = true;
    }

    private void ResetBaselineBtn_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            IntegrityBaseline.Reset();
            AuditLog.Write("integrity", "reset");
            MessageBox.Show(this, "已重設自我完整性基準。", "完整性基準",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "完整性基準", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void AuditBtn_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!File.Exists(AuditLog.LogPath))
            {
                MessageBox.Show(this, "尚無稽核紀錄。", "稽核紀錄",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            Process.Start(new ProcessStartInfo(AuditLog.LogPath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "稽核紀錄", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void UpdateBtn_Click(object sender, RoutedEventArgs e)
    {
        UpdateBtn.IsEnabled = false;
        UpdateText.Text = "檢查更新中…";
        var info = await UpdateChecker.CheckAsync();
        UpdateText.Text = info.Available
            ? info.Message + " 將由自動更新下載、驗證後安裝。"
            : info.Message;
        UpdateBtn.IsEnabled = true;
    }
}
