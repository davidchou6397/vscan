using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;
using VScanHostCheck.Audit;
using VScanHostCheck.Checks;
using VScanHostCheck.Intel;
using VScanHostCheck.Models;
using VScanHostCheck.Net;
using VScanHostCheck.ProcessMgmt;
using VScanHostCheck.Remediation;
using VScanHostCheck.Report;

namespace VScanHostCheck;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<CheckResult> _results = new();
    private readonly List<CheckResult> _last = new();
    private ProcessWatchdog? _watchdog;

    public MainWindow()
    {
        InitializeComponent();
        ResultsGrid.ItemsSource = _results;
        SubText.Text = $"{Environment.MachineName} · {Environment.UserName}";
    }

    /// <summary>供系統匣選單「立即檢測」呼叫。</summary>
    public void TriggerScan() => _ = RunScanAsync();

    // 關閉視窗 → 縮到系統匣背景執行；由系統匣選單「結束程式」才真正退出。
    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        if (Application.Current is App { ReallyExit: false } app)
        {
            e.Cancel = true;
            Hide();
            app.NotifyMinimizedToTray();
            return;
        }
        base.OnClosing(e);
    }

    // 最小化 → 也縮到系統匣。
    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        if (WindowState == WindowState.Minimized
            && Application.Current is App { ReallyExit: false } app)
        {
            Hide();
            app.NotifyMinimizedToTray();
        }
    }

    // --- 檢測 ---
    private async void ScanBtn_Click(object sender, RoutedEventArgs e) => await RunScanAsync();

    private async Task RunScanAsync()
    {
        SetBusy(true, "檢測中…");
        _results.Clear();
        _last.Clear();

        AuditLog.Write("host-scan", "start");
        var results = await Task.Run(() => new HostScanner().RunAll());
        foreach (var r in results) { _results.Add(r); _last.Add(r); }
        AuditLog.Write("host-scan", $"done findings={results.Count}");

        UpdateSummary();
        SetBusy(false, $"完成，共 {_last.Count} 項。");
        RefreshButtons();
    }

    // --- 主動搜尋漏洞（線上 NVD）---
    private async void SearchBtn_Click(object sender, RoutedEventArgs e)
    {
        SetBusy(true, "主動搜尋漏洞中（查詢線上漏洞庫，可能需數分鐘）…");
        var progress = new Progress<string>(msg => StatusText.Text = msg);
        try
        {
            var found = await new VulnSearch().RunAsync(progress);
            foreach (var r in found) { _results.Add(r); _last.Add(r); }
            UpdateSummary();
            SetBusy(false, $"主動搜尋完成，新增 {found.Count} 項。");
        }
        catch (Exception ex)
        {
            SetBusy(false, "主動搜尋失敗。");
            MessageBox.Show(this, ex.Message, "主動搜尋漏洞", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        RefreshButtons();
    }

    // --- 一鍵修復 ---
    private async void FixBtn_Click(object sender, RoutedEventArgs e)
    {
        var remediator = new Remediator();
        var fixers = remediator.Applicable(_last);
        if (fixers.Count == 0)
        {
            MessageBox.Show(this, "目前沒有可自動修復的風險項目。", "一鍵修復",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dlg = new FixDialog(fixers) { Owner = this };
        if (dlg.ShowDialog() != true) return;

        var selected = dlg.Selected;
        bool restore = dlg.CreateRestorePoint;
        AuditLog.Write("one-click-fix",
            $"restore={restore} items={string.Join(",", selected.Select(f => f.Id))}");
        SetBusy(true, "修復中…");

        var (fixResults, restoreMsg) = await Task.Run(() =>
        {
            string rmsg = "";
            if (restore) rmsg = remediator.TryCreateRestorePoint().Message;
            var fr = remediator.Apply(selected);
            return (fr, rmsg);
        });

        SetBusy(false, "修復完成，重新檢測中…");

        int ok = fixResults.Count(r => r.Success);
        bool reboot = fixResults.Any(r => r.Success && r.NeedsReboot);
        var lines = fixResults.Select(r =>
            $"{(r.Success ? "✓" : "✗")} {r.Title}：{r.Message}");
        var summary = (restore ? restoreMsg + "\n\n" : "")
            + string.Join("\n", lines)
            + $"\n\n成功 {ok}/{fixResults.Count} 項。"
            + (reboot ? "\n部分變更需重新開機才生效。" : "");
        MessageBox.Show(this, summary, "一鍵修復結果", MessageBoxButton.OK,
            reboot ? MessageBoxImage.Warning : MessageBoxImage.Information);

        await RunScanAsync();  // 重新檢測以反映修復後狀態
    }

    // --- 查情報（開瀏覽器到權威來源）---
    private void InfoBtn_Click(object sender, RoutedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is not CheckResult r)
        {
            MessageBox.Show(this, "請先在清單中選取一個項目。", "查情報",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo(AdvisoryLinks.For(r)) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "查情報", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ExportBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_last.Count == 0) return;
        var dlg = new SaveFileDialog
        {
            FileName = $"host-check-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.html",
            Filter = "HTML 報告 (*.html)|*.html",
        };
        if (dlg.ShowDialog() != true) return;
        try
        {
            File.WriteAllText(dlg.FileName, HtmlReport.Build(_last));
            StatusText.Text = $"已匯出：{dlg.FileName}";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "匯出失敗", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // --- 掃描網段（需授權）---
    private async void NetScanBtn_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new NetworkScanDialog { Owner = this };
        if (dlg.ShowDialog() != true) return;
        int[]? ports = dlg.FullPorts ? Enumerable.Range(1, 65535).ToArray() : null;
        AuditLog.Write("network-scan",
            $"authorized=true full={dlg.FullPorts} targets={string.Join(",", dlg.Targets)}");
        SetBusy(true, dlg.FullPorts ? "全埠掃描中（很慢）…" : "網段掃描中…");
        var progress = new Progress<string>(m => StatusText.Text = m);
        try
        {
            var found = await new NetworkScanner().ScanAsync(dlg.Targets, ports, progress: progress);
            foreach (var r in found) { _results.Add(r); _last.Add(r); }
            UpdateSummary();
            SetBusy(false, $"網段掃描完成，新增 {found.Count} 項。");
        }
        catch (Exception ex)
        {
            SetBusy(false, "網段掃描失敗。");
            MessageBox.Show(this, ex.Message, "掃描網段", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        RefreshButtons();
    }

    // --- 結束程序（占用連接埠）+ 可選持續監控 ---
    private async void KillBtn_Click(object sender, RoutedEventArgs e)
    {
        // 若監控中，先問要不要停止監控
        if (_watchdog is { IsRunning: true })
        {
            if (MessageBox.Show(this, "目前正在持續監控自動結束程序，要停止嗎？", "停止監控",
                    MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            {
                _watchdog.Stop();
                AuditLog.Write("watchdog", "stopped");
                StatusText.Text = "已停止持續監控。";
            }
            return;
        }

        var listeners = TcpOwners.GetListeners();
        var dlg = new KillDialog(listeners) { Owner = this };
        if (dlg.ShowDialog() != true) return;

        AuditLog.Write("kill-process", $"pids={string.Join(",", dlg.SelectedPids)}");
        var msgs = new List<string>();
        foreach (var pid in dlg.SelectedPids)
        {
            var (ok, m) = ProcessControl.Kill(pid);
            msgs.Add((ok ? "✓ " : "✗ ") + m);
        }

        if (dlg.Watch && (dlg.SelectedNames.Count > 0 || dlg.SelectedPorts.Count > 0))
        {
            _watchdog = new ProcessWatchdog(msg =>
                Dispatcher.Invoke(() => { AuditLog.Write("watchdog", msg); StatusText.Text = msg; }));
            _watchdog.Start(dlg.SelectedNames, dlg.SelectedPorts);
            AuditLog.Write("watchdog", $"started names={string.Join(",", dlg.SelectedNames)} ports={string.Join(",", dlg.SelectedPorts)}");
            msgs.Add("已開始持續監控：再出現就自動結束（再按「結束程序」可停止）。");
        }

        MessageBox.Show(this, string.Join("\n", msgs), "結束程序",
            MessageBoxButton.OK, MessageBoxImage.Information);
        await RunScanAsync();
    }

    // --- 防護中心 ---
    private void ProtectBtn_Click(object sender, RoutedEventArgs e)
        => new ProtectionDialog { Owner = this }.ShowDialog();

    // --- 購買／啟用 ---
    private void BuyBtn_Click(object sender, RoutedEventArgs e)
        => new ActivateDialog { Owner = this }.ShowDialog();

    // --- 關於 ---
    private void AboutBtn_Click(object sender, RoutedEventArgs e)
        => new AboutDialog { Owner = this }.ShowDialog();

    // --- 共用 ---
    private void UpdateSummary()
    {
        var (score, grade, counts) = HostScanner.Summarize(_last);
        GradeText.Text = grade;
        GradeText.Foreground = new SolidColorBrush(GradeColor(grade));
        SummaryText.Text = $"風險分數 {score} / 100　（嚴重 {counts[Severity.Critical]}、"
            + $"高 {counts[Severity.High]}、中 {counts[Severity.Medium]}、低 {counts[Severity.Low]}）";
    }

    private void SetBusy(bool busy, string status)
    {
        Progress.IsIndeterminate = busy;
        StatusText.Text = status;
        ScanBtn.IsEnabled = !busy;
        NetScanBtn.IsEnabled = !busy;
        KillBtn.IsEnabled = !busy;
        SearchBtn.IsEnabled = !busy && _last.Count > 0;
        FixBtn.IsEnabled = !busy && _last.Count > 0;
        InfoBtn.IsEnabled = !busy && _last.Count > 0;
        ExportBtn.IsEnabled = !busy && _last.Count > 0;
    }

    private void RefreshButtons()
    {
        bool any = _last.Count > 0;
        SearchBtn.IsEnabled = any;
        InfoBtn.IsEnabled = any;
        ExportBtn.IsEnabled = any;
        FixBtn.IsEnabled = new Remediator().Applicable(_last).Count > 0;
    }

    private static Color GradeColor(string grade) => grade switch
    {
        "A" => Color.FromRgb(0x1e, 0x84, 0x49),
        "B" => Color.FromRgb(0x58, 0xd6, 0x8d),
        "C" => Color.FromRgb(0xd6, 0x89, 0x10),
        "D" => Color.FromRgb(0xe6, 0x7e, 0x22),
        _ => Color.FromRgb(0xc0, 0x39, 0x2b),
    };
}
