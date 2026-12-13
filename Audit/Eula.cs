using System.IO;

namespace VScanHostCheck.Audit;

/// <summary>記錄使用者是否已接受使用條款／免責聲明。存在本機 %APPDATA% 下。</summary>
public static class Eula
{
    // 條款變更（新增匿名統計、硬體綁定、自動更新揭露）→ 版本提升，使用者須重新同意。
    public const string Version = "2";

    private static string Dir => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VScanHostCheck");

    private static string AcceptedPath => System.IO.Path.Combine(Dir, "eula-accepted.txt");

    public static bool IsAccepted()
    {
        try
        {
            return File.Exists(AcceptedPath)
                && File.ReadAllText(AcceptedPath).Trim().StartsWith(Version + "|");
        }
        catch { return false; }
    }

    public static void MarkAccepted()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllText(AcceptedPath, $"{Version}|{DateTime.Now:o}|{Environment.UserName}");
        }
        catch { /* ignore */ }
    }
}
