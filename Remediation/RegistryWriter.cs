using Microsoft.Win32;

namespace VScanHostCheck.Remediation;

/// <summary>可寫入的登錄檔輔助（修復用）。寫入前先讀回原值以利回溯。</summary>
internal static class RegistryWriter
{
    /// <summary>設定 HKLM 下某個 DWORD。回傳是否成功、原值（字串，可能為 null）、訊息。</summary>
    public static (bool Ok, string? Previous, string Message) SetLocalMachineDword(
        string subKey, string name, int value)
    {
        try
        {
            using var key = RegistryKey
                .OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default)
                .CreateSubKey(subKey, writable: true);
            if (key is null) return (false, null, "無法開啟登錄機碼。");
            var prev = key.GetValue(name)?.ToString();
            key.SetValue(name, value, RegistryValueKind.DWord);
            return (true, prev, "OK");
        }
        catch (Exception ex)
        {
            return (false, null, ex.Message);
        }
    }
}
