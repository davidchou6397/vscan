using System.Collections.Generic;
using System.Linq;
using System.Windows;
using VScanHostCheck.Audit;
using VScanHostCheck.Monitoring;

namespace VScanHostCheck;

public partial class FimDialog : Window
{
    private readonly List<string> _folders;

    public FimDialog()
    {
        InitializeComponent();
        _folders = FileIntegrityMonitor.Folders();
        Refresh();
    }

    private void Refresh() => FolderList.ItemsSource = _folders.ToList();

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        using var dlg = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "選擇要監控的資料夾",
            UseDescriptionForTitle = true,
        };
        if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK
            && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
        {
            if (!_folders.Contains(dlg.SelectedPath)) _folders.Add(dlg.SelectedPath);
            Refresh();
        }
    }

    private void Remove_Click(object sender, RoutedEventArgs e)
    {
        foreach (var item in FolderList.SelectedItems.Cast<string>().ToList())
            _folders.Remove(item);
        Refresh();
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        FileIntegrityMonitor.SetFolders(_folders);
        AuditLog.Write("fim", $"folders={_folders.Count}");
        (Application.Current as App)?.RestartFim();
        MessageBox.Show(this, $"已儲存並套用，監控 {_folders.Count} 個資料夾。", "檔案完整性監控",
            MessageBoxButton.OK, MessageBoxImage.Information);
        DialogResult = true;
    }
}
