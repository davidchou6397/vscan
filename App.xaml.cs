using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using VScanHostCheck.Audit;
using VScanHostCheck.Checks;
using VScanHostCheck.Hardening;
using VScanHostCheck.Models;
using VScanHostCheck.Monitoring;
using VScanHostCheck.Security;
using VScanHostCheck.Tray;

namespace VScanHostCheck;

public partial class App : Application
{
    private TrayIcon? _tray;
    private BackgroundMonitor? _monitor;
    private FileIntegrityMonitor? _fim;
    private MainWindow? _main;
    private System.Threading.Timer? _updateTimer;
    private bool _trayHintShown;
    private bool _autoUpdate = true;
    private int _updating;   // 0/1，避免重入

    /// <summary>true 表示使用者真的要結束程式（而非只是關視窗縮到系統匣）。</summary>
    public bool ReallyExit { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // 關掉視窗不等於結束程式：由系統匣或選單明確結束，背景監控才停止。
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        // 盡早套用與 JIT 相容的行程緩解（擋 legacy/遠端映像注入）。
        try
        {
            var applied = ProcessHardening.ApplyCompatible();
            if (applied.Count > 0) AuditLog.Write("hardening", string.Join(",", applied));
        }
        catch { /* 緩解套用失敗不影響啟動 */ }

        // 首次啟動須同意使用條款／免責聲明，否則結束。
        if (!Eula.IsAccepted())
        {
            var dlg = new EulaDialog();
            if (dlg.ShowDialog() != true)
            {
                Shutdown();
                return;
            }
            Eula.MarkAccepted();
            AuditLog.Write("eula-accepted", $"version={Eula.Version}");
        }

        AuditLog.Write("app-start");

        // 硬體綁定授權檢查（預設不強制；上線鎖機時於 License.cs 設定公鑰並 Enforce=true）。
        try
        {
            var lic = License.Check();
            AuditLog.Write("license", $"{lic.State} hwid={HardwareId.Current.Hwid[..12]}");
            if (License.ShouldBlock(lic))
            {
                // 未授權：先讓使用者啟用（付款後以 Email／訂單編號取得授權），失敗才結束。
                var prompt = MessageBox.Show(
                    $"本機尚未授權：{lic.Message}\n\n要現在啟用嗎？（需已完成付款）\n\nHWID：{HardwareId.Current.Hwid}",
                    "授權驗證", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                bool activated = false;
                if (prompt == MessageBoxResult.Yes)
                    activated = new ActivateDialog().ShowDialog() == true
                                && License.Check().State == License.State.Ok;
                if (!activated)
                {
                    MessageBox.Show(
                        $"未完成授權，程式結束。\n\n請向供應商（publicsw7@gmail.com）以此 HWID 申請或確認付款：\n{HardwareId.Current.Hwid}",
                        "授權驗證", MessageBoxButton.OK, MessageBoxImage.Error);
                    Shutdown();
                    return;
                }
            }
        }
        catch { /* 授權檢查失敗不應讓程式無法啟動（除非強制鎖機已明確阻擋） */ }

        // 完整性／注入告警只有在「本程式已簽章」時才可信：未簽章的自建版本每次 rebuild
        // 都會與基準不符、且所有模組皆未簽章，會變成每次啟動都誤報。故未簽章時只記稽核、不彈窗。
        bool selfSigned = false;
        try
        {
            var selfExe = Environment.ProcessPath;
            selfSigned = selfExe is not null && Security.Authenticode.IsTrusted(selfExe);
        }
        catch { }

        // 自我完整性基準（TPM 簽章 + DPAPI 落地）：偵測程式檔或基準檔是否被竄改。
        try
        {
            var (status, msg) = IntegrityBaseline.Verify();
            AuditLog.Write("integrity", status);
            if (selfSigned && status is "tamper" or "changed")
                MessageBox.Show(msg, "自我完整性告警",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch { /* 完整性檢查失敗不影響啟動 */ }

        // 啟動快篩：若偵測到疑似注入的模組，立即告警（僅在本程式已簽章時彈窗）。
        try
        {
            var alerts = SelfIntegrityCheck.CheckModules()
                .Where(r => r.Severity >= Severity.High).ToList();
            if (alerts.Count > 0)
            {
                AuditLog.Write("self-integrity-alert", $"modules={alerts.Count}");
                if (selfSigned)
                    MessageBox.Show(
                        "偵測到疑似注入本程式的模組：\n\n"
                        + string.Join("\n", alerts.Select(a => "• " + a.Detail))
                        + "\n\n本機可能已遭入侵，建議停止敏感操作並以乾淨環境重查。",
                        "自我完整性告警", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
        catch { /* 快篩失敗不影響啟動 */ }

        _main = new MainWindow();
        _main.Show();

        // 系統匣圖示 + 右鍵選單。
        _tray = new TrayIcon();
        _tray.OpenRequested += () => Dispatcher.Invoke(ShowMain);
        _tray.ScanRequested += () => Dispatcher.Invoke(() => { ShowMain(); _main?.TriggerScan(); });
        _tray.ExitRequested += () => Dispatcher.Invoke(ExitApp);
        _tray.MonitorToggled += on => Dispatcher.Invoke(() =>
        {
            if (on) _monitor?.Start(); else _monitor?.Stop();
            AuditLog.Write("monitor", on ? "on" : "off");
            _tray?.Notify("背景監控" + (on ? "已開啟" : "已暫停"),
                on ? "再度開始定時檢查可疑連接埠與防毒狀態。"
                   : "已停止背景檢查；可隨時從系統匣右鍵重新開啟。", false);
        });
        _tray.AutoUpdateToggled += on => Dispatcher.Invoke(() =>
        {
            _autoUpdate = on;
            AuditLog.Write("auto-update", on ? "on" : "off");
        });
        _tray.CheckUpdateRequested += () => _ = RunUpdateCheck(silent: false);
        _tray.TelemetryToggled += on => Dispatcher.Invoke(() =>
        {
            Telemetry.TelemetryClient.SetEnabled(on);
            AuditLog.Write("telemetry", on ? "enabled" : "disabled");
            _tray?.Notify("匿名使用統計" + (on ? "已開啟" : "已關閉"),
                on ? "執行時會送出一筆去識別化統計（可從『檢視上傳內容』查看）。"
                   : "已停止傳送任何統計資料。", false);
        });
        _tray.ActivateRequested += () => Dispatcher.Invoke(() =>
        {
            ShowMain();
            new ActivateDialog { Owner = _main }.ShowDialog();
        });
        _tray.ShowTelemetryRequested += () => Dispatcher.Invoke(() =>
        {
            ShowMain();
            MessageBox.Show(_main!,
                "每次執行僅上傳以下去識別化內容（不含原始 MAC／序號、使用者名稱、檔案或行為）：\n\n"
                + Telemetry.TelemetryClient.PreviewJson()
                + $"\n\n回報端點：{Telemetry.TelemetryClient.Endpoint}"
                + $"\n狀態：{(Telemetry.TelemetryClient.Enabled ? "開啟" : "關閉")}",
                "將上傳的匿名統計內容", MessageBoxButton.OK, MessageBoxImage.Information);
        });

        // 背景監控：每分鐘檢查一次，發現新異常跳氣泡通知。
        _monitor = new BackgroundMonitor(a => Dispatcher.Invoke(() => OnAlert(a)));
        _monitor.Start();

        // 檔案完整性監控：依設定的資料夾啟動（有變更跳系統匣通知）。
        _fim = new FileIntegrityMonitor(msg => Dispatcher.Invoke(() =>
        {
            AuditLog.Write("fim-alert", msg);
            _tray?.Notify("檔案完整性警示", msg, true);
        }));
        _fim.Start();

        // 自動更新：啟動 2 分鐘後首查，之後每 24 小時一次。
        _updateTimer = new System.Threading.Timer(
            _ => { _ = RunUpdateCheck(silent: true); }, null,
            TimeSpan.FromMinutes(2), TimeSpan.FromHours(24));

        // 首次說明：讓使用者知道程式會常駐系統匣背景監控。
        _tray.Notify("VScan 背景監控已啟動",
            "本程式常駐系統匣，每分鐘檢查可疑連接埠與防毒狀態、新增的常駐項目，發現異常即通知。"
            + "按兩下圖示開啟主視窗；右鍵可調整背景監控／自動更新或結束程式。", false);

        // 背景呼叫 NativeAOT 的 VScanGuard（若隨附）；回報「疑似」就告警。不阻塞 UI。
        Task.Run(() =>
        {
            var (ran, suspicious, output) = GuardRunner.Run();
            AuditLog.Write("guard-run", ran ? (suspicious ? "suspicious" : "clean") : "skipped");
            if (ran && suspicious)
                Dispatcher.Invoke(() => _tray?.Notify("VScanGuard 告警",
                    "回報疑似注入本程式。本機可能已遭入侵，建議停止敏感操作並以乾淨環境重查。", true));
        });

        // 執行時回報一筆去識別化使用統計（停用則略過）。不阻塞 UI、失敗不影響。
        Task.Run(async () =>
        {
            var ok = await Telemetry.TelemetryClient.SendAsync();
            AuditLog.Write("telemetry",
                ok ? "sent" : (Telemetry.TelemetryClient.Enabled ? "failed" : "disabled"));
        });
    }

    // 背景監控告警處理：跳系統匣通知。
    private void OnAlert(MonitorAlert a)
    {
        AuditLog.Write("monitor-alert", $"{a.Severity} {a.Title}");
        _tray?.Notify(a.Title, a.Message, a.Severity >= Severity.High);
    }

    // 自動更新流程：檢查 →（自動更新開）下載＋校驗 → 詢問是否安裝並重啟。
    private async Task RunUpdateCheck(bool silent)
    {
        if (System.Threading.Interlocked.Exchange(ref _updating, 1) == 1) return;
        try
        {
            var info = await Intel.UpdateChecker.CheckAsync();
            AuditLog.Write("update-check", info.Message);
            if (!info.Available)
            {
                if (!silent) Dispatcher.Invoke(() => _tray?.Notify("檢查更新", info.Message, false));
                return;
            }

            // 未開自動更新：只通知、附發行頁連結（點通知開主視窗，再到「關於」手動更新）。
            if (!_autoUpdate)
            {
                Dispatcher.Invoke(() => _tray?.Notify("有新版本",
                    info.Message + " 右鍵選單可開啟自動更新，或到『關於』手動下載。", false));
                return;
            }

            Dispatcher.Invoke(() => _tray?.Notify("正在下載更新", info.Message, false));
            var prep = await Intel.AutoUpdater.DownloadVerifyAsync(info);
            AuditLog.Write("update-download", $"ok={prep.Ok} signed={prep.Signed} {prep.Message}");
            if (!prep.Ok || prep.SourceDir is null)
            {
                Dispatcher.Invoke(() => _tray?.Notify("自動更新中止", prep.Message, true));
                return;
            }

            Dispatcher.Invoke(() =>
            {
                ShowMain();
                var warn = prep.Signed ? "" : "\n\n注意：此更新包未經數位簽章。";
                var ok = MessageBox.Show(_main!,
                    $"{info.Message}\n{prep.Message}{warn}\n\n現在安裝並重新啟動？",
                    "自動更新", MessageBoxButton.YesNo,
                    prep.Signed ? MessageBoxImage.Information : MessageBoxImage.Warning,
                    prep.Signed ? MessageBoxResult.Yes : MessageBoxResult.No);
                if (ok != MessageBoxResult.Yes) return;

                AuditLog.Write("update-apply", $"to={info.Latest}");
                Intel.AutoUpdater.ApplyAndRestart(prep.SourceDir);
                ReallyExit = true;
                _monitor?.Stop(); _monitor?.Dispose();
                _tray?.Dispose();
                Shutdown();
            });
        }
        catch (Exception ex)
        {
            AuditLog.Write("update-error", ex.Message);
            if (!silent) Dispatcher.Invoke(() => _tray?.Notify("檢查更新失敗", ex.Message, true));
        }
        finally { System.Threading.Interlocked.Exchange(ref _updating, 0); }
    }

    /// <summary>FIM 設定變更後重新套用監控資料夾。</summary>
    public void RestartFim()
    {
        try { _fim?.Start(); } catch { }
    }

    private void ShowMain()
    {
        if (_main is null) return;
        _main.Show();
        _main.WindowState = WindowState.Normal;
        _main.Activate();
    }

    /// <summary>關視窗時由 MainWindow 呼叫：縮到系統匣，並只提示一次。</summary>
    public void NotifyMinimizedToTray()
    {
        if (_trayHintShown) return;
        _trayHintShown = true;
        _tray?.Notify("VScan 仍在背景執行",
            "程式已縮到系統匣，持續監控中。按兩下圖示可重新開啟；右鍵可結束程式。", false);
    }

    private void ExitApp()
    {
        ReallyExit = true;
        _updateTimer?.Dispose();
        _monitor?.Stop();
        _monitor?.Dispose();
        _fim?.Dispose();
        _tray?.Dispose();
        AuditLog.Write("app-exit");
        _main?.Close();
        Shutdown();
    }
}
