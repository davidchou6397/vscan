using System.Diagnostics;
using System.Windows;
using VScanHostCheck.Audit;
using VScanHostCheck.Security;

namespace VScanHostCheck;

public partial class ActivateDialog : Window
{
    public ActivateDialog()
    {
        InitializeComponent();
        HwidBox.Text = HardwareId.Current.Hwid;
    }

    private void Purchase_Click(object sender, RoutedEventArgs e)
    {
        // 在預設瀏覽器開啟綁定本機 HWID 的綠界結帳頁。
        var url = ServiceEndpoints.Checkout + "?hwid=" + HardwareId.Current.Hwid;
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception ex) { StatusText.Text = "無法開啟瀏覽器：" + ex.Message; return; }
        StatusText.Foreground = System.Windows.Media.Brushes.Gray;
        StatusText.Text = "已開啟付款頁；完成後回來按「我已付款，啟用」。";
    }

    private async void Activate_Click(object sender, RoutedEventArgs e)
    {
        // Email／訂單編號可留空：留空時由伺服器依本機 HWID 查已付款的授權（AIO 自動綁定）。
        var email = EmailBox.Text.Trim();
        var order = OrderBox.Text.Trim();

        ActivateBtn.IsEnabled = false;
        StatusText.Foreground = System.Windows.Media.Brushes.Gray;
        StatusText.Text = "啟用中…";

        var r = await Activation.ActivateAsync(email.Length > 0 ? email : null,
                                               order.Length > 0 ? order : null);
        AuditLog.Write("activate", r.Ok ? "ok" : "fail");

        if (r.Ok)
        {
            MessageBox.Show(this, r.Message, "啟用授權",
                MessageBoxButton.OK, MessageBoxImage.Information);
            DialogResult = true;
        }
        else
        {
            StatusText.Foreground = System.Windows.Media.Brushes.Firebrick;
            StatusText.Text = r.Message;
            ActivateBtn.IsEnabled = true;
        }
    }
}
