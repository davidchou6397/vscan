using System.IO;
using System.Linq;

namespace VScanHostCheck.Monitoring;

/// <summary>檔案完整性監控（FIM）：對使用者指定的資料夾掛 FileSystemWatcher，
/// 檔案新增／刪除／修改／改名時透過 onAlert 回報（由系統匣氣泡呈現）。
/// 監控清單存於 %APPDATA%\VScanHostCheck\fim-folders.txt。純偵測，不改檔。</summary>
public sealed class FileIntegrityMonitor : IDisposable
{
    private readonly Action<string> _onAlert;
    private readonly List<FileSystemWatcher> _watchers = new();
    private DateTime _lastAlert = DateTime.MinValue;

    private static string Dir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VScanHostCheck");
    private static string ConfigPath => Path.Combine(Dir, "fim-folders.txt");

    public FileIntegrityMonitor(Action<string> onAlert) => _onAlert = onAlert;

    public static List<string> Folders()
    {
        try
        {
            return File.Exists(ConfigPath)
                ? File.ReadAllLines(ConfigPath).Select(l => l.Trim())
                    .Where(l => l.Length > 0).Distinct().ToList()
                : new List<string>();
        }
        catch { return new List<string>(); }
    }

    public static void SetFolders(IEnumerable<string> folders)
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllLines(ConfigPath, folders.Select(f => f.Trim())
                .Where(f => f.Length > 0).Distinct());
        }
        catch { }
    }

    public bool IsRunning => _watchers.Count > 0;

    public void Start()
    {
        Stop();
        foreach (var dir in Folders())
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                var w = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite
                                   | NotifyFilters.Size | NotifyFilters.CreationTime,
                    EnableRaisingEvents = true,
                };
                w.Changed += OnChange; w.Created += OnChange; w.Deleted += OnChange; w.Renamed += OnRename;
                _watchers.Add(w);
            }
            catch { }
        }
    }

    public void Stop()
    {
        foreach (var w in _watchers)
        {
            try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
        }
        _watchers.Clear();
    }

    // 合併短時間內的大量事件，避免洗版。
    private void OnChange(object sender, FileSystemEventArgs e)
    {
        if ((DateTime.Now - _lastAlert).TotalSeconds < 10) return;
        _lastAlert = DateTime.Now;
        _onAlert($"受監控資料夾有變更：{e.ChangeType} {e.FullPath}");
    }

    private void OnRename(object sender, RenamedEventArgs e)
    {
        if ((DateTime.Now - _lastAlert).TotalSeconds < 10) return;
        _lastAlert = DateTime.Now;
        _onAlert($"受監控檔案被改名：{e.OldName} → {e.Name}");
    }

    public void Dispose() => Stop();
}
