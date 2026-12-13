using System.Runtime.InteropServices;

namespace VScanHostCheck.Security;

/// <summary>用 WinVerifyTrust 檢查檔案是否有「可信的」Authenticode 簽章。
/// 回傳狀態碼而非丟例外——避免對每個未簽模組丟 CryptographicException（偵錯器會洗版）。</summary>
public static class Authenticode
{
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
        new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

    /// <summary>true = 檔案有可信的 Authenticode 簽章；false = 未簽/不可信/出錯。</summary>
    public static bool IsTrusted(string path)
    {
        IntPtr pFile = IntPtr.Zero, pData = IntPtr.Zero, pPath = IntPtr.Zero;
        try
        {
            pPath = Marshal.StringToCoTaskMemUni(path);
            var fi = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = pPath,
            };
            pFile = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fi, pFile, false);

            var wd = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = pFile,
                dwStateAction = WTD_STATEACTION_VERIFY,
            };
            pData = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_DATA>());
            Marshal.StructureToPtr(wd, pData, false);

            var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            uint result = WinVerifyTrust(IntPtr.Zero, ref action, pData);

            // 關閉驗證狀態（釋放資源）
            var wd2 = Marshal.PtrToStructure<WINTRUST_DATA>(pData);
            wd2.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(wd2, pData, true);
            WinVerifyTrust(IntPtr.Zero, ref action, pData);

            return result == 0;  // ERROR_SUCCESS = 可信簽章
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pData != IntPtr.Zero) Marshal.FreeCoTaskMem(pData);
            if (pFile != IntPtr.Zero) Marshal.FreeCoTaskMem(pFile);
            if (pPath != IntPtr.Zero) Marshal.FreeCoTaskMem(pPath);
        }
    }
}
