using System.Drawing;
using System.Windows.Forms;
using VScanHostCheck.Telemetry;

namespace VScanHostCheck.Tray;

/// <summary>系統匣圖示 + 右鍵選單 + 氣泡通知的薄包裝（WinForms NotifyIcon）。
/// 所有事件由 App 訂閱，並以 WPF Dispatcher 切回 UI 執行緒處理。</summary>
public sealed class TrayIcon : IDisposable
{
    private readonly NotifyIcon _ni;
    private readonly ToolStripMenuItem _monitorItem;
    private readonly ToolStripMenuItem _autoUpdateItem;
    private readonly ToolStripMenuItem _telemetryItem;

    public event Action? OpenRequested;
    public event Action? ScanRequested;
    public event Action? ExitRequested;
    public event Action? CheckUpdateRequested;
    public event Action? ShowTelemetryRequested;
    public event Action? ActivateRequested;
    /// <summary>true = 傳送匿名使用統計。</summary>
    public event Action<bool>? TelemetryToggled;
    /// <summary>true = 使用者勾選啟用背景監控；false = 停用。</summary>
    public event Action<bool>? MonitorToggled;
    /// <summary>true = 自動更新（自動檢查、下載、校驗後詢問安裝）。</summary>
    public event Action<bool>? AutoUpdateToggled;

    public TrayIcon()
    {
        _ni = new NotifyIcon
        {
            Icon = SystemIcons.Shield,   // 內建盾牌圖示，不需外部資源
            Text = "VScan 本機資安健檢（背景監控中）",
            Visible = true,
        };
        _ni.DoubleClick += (_, _) => OpenRequested?.Invoke();
        _ni.BalloonTipClicked += (_, _) => OpenRequested?.Invoke();

        var menu = new ContextMenuStrip();
        menu.Items.Add("開啟主視窗", null, (_, _) => OpenRequested?.Invoke());
        menu.Items.Add("立即檢測", null, (_, _) => ScanRequested?.Invoke());

        _monitorItem = new ToolStripMenuItem("背景監控（可疑連接埠／防毒）")
        {
            Checked = true,
            CheckOnClick = true,
        };
        _monitorItem.CheckedChanged += (_, _) => MonitorToggled?.Invoke(_monitorItem.Checked);
        menu.Items.Add(_monitorItem);

        _autoUpdateItem = new ToolStripMenuItem("自動更新")
        {
            Checked = true,
            CheckOnClick = true,
        };
        _autoUpdateItem.CheckedChanged += (_, _) => AutoUpdateToggled?.Invoke(_autoUpdateItem.Checked);
        menu.Items.Add(_autoUpdateItem);

        _telemetryItem = new ToolStripMenuItem("傳送匿名使用統計")
        {
            Checked = TelemetryClient.Enabled,   // 依本機設定初始化，使用者點選才觸發事件
            CheckOnClick = true,
        };
        _telemetryItem.CheckedChanged += (_, _) => TelemetryToggled?.Invoke(_telemetryItem.Checked);
        menu.Items.Add(_telemetryItem);

        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("立即檢查更新", null, (_, _) => CheckUpdateRequested?.Invoke());
        menu.Items.Add("檢視上傳內容…", null, (_, _) => ShowTelemetryRequested?.Invoke());
        menu.Items.Add("啟用授權…", null, (_, _) => ActivateRequested?.Invoke());

        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("結束程式", null, (_, _) => ExitRequested?.Invoke());

        _ni.ContextMenuStrip = menu;
    }

    public bool MonitorEnabled
    {
        get => _monitorItem.Checked;
        set => _monitorItem.Checked = value;
    }

    public bool AutoUpdateEnabled => _autoUpdateItem.Checked;

    /// <summary>跳出氣泡通知。warning=true 顯示警告圖示。</summary>
    public void Notify(string title, string message, bool warning)
        => _ni.ShowBalloonTip(8000, title, message,
            warning ? ToolTipIcon.Warning : ToolTipIcon.Info);

    public void Dispose()
    {
        _ni.Visible = false;
        _ni.Dispose();
    }
}
