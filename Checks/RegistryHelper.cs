using Microsoft.Win32;

namespace VScanHostCheck.Checks;

/// <summary>唯讀的登錄檔讀取輔助。永不寫入登錄檔。</summary>
internal static class RegistryHelper
{
    /// <summary>讀取 HKLM 下某個 DWORD；讀不到回傳 null。</summary>
    public static int? ReadLocalMachineDword(string subKey, string valueName)
    {
        try
        {
            using var key = RegistryKey
                .OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default)
                .OpenSubKey(subKey);
            var v = key?.GetValue(valueName);
            return v is int i ? i : (v is null ? null : Convert.ToInt32(v));
        }
        catch
        {
            return null;
        }
    }

    public static string? ReadLocalMachineString(string subKey, string valueName)
    {
        try
        {
            using var key = RegistryKey
                .OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default)
                .OpenSubKey(subKey);
            return key?.GetValue(valueName)?.ToString();
        }
        catch
        {
            return null;
        }
    }
}
