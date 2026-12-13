using System.IO;

namespace VScanHostCheck.Audit;

/// <summary>透明的本機稽核紀錄：把工具自己做了什麼記在本機，使用者隨時可查。
/// 這是「可追責」而非「暗中監控」——不會把任何資料外送給第三方或機構。
/// 檔案位置：%APPDATA%\VScanHostCheck\audit.log</summary>
public static class AuditLog
{
    private static readonly object _lock = new();

    private static string Dir => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VScanHostCheck");

    public static string LogPath => System.IO.Path.Combine(Dir, "audit.log");

    public static void Write(string action, string detail = "")
    {
        try
        {
            lock (_lock)
            {
                Directory.CreateDirectory(Dir);
                File.AppendAllText(LogPath,
                    $"{DateTime.Now:o}\t{Environment.UserName}\t{action}\t{detail}{Environment.NewLine}");
            }
        }
        catch
        {
            // 稽核寫入失敗不應影響主功能。
        }
    }
}
