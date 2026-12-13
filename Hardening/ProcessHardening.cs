using System.Runtime.InteropServices;

namespace VScanHostCheck.Hardening;

/// <summary>在啟動極早期套用「與 .NET JIT 相容」的行程緩解（process mitigation）。
/// 刻意不開 ACG / CIG / 禁動態碼——那些會擋掉 .NET 的 JIT 與未簽模組，程式會壞；
/// 那些留給無 JIT 的 NativeAOT 元件 VScanGuard。
///
/// 這裡開的是不影響 JIT 的項目：
///   - Extension Point Disable：擋 AppInit_DLLs、legacy hook、IME 等舊式注入點。
///   - Image Load：禁遠端映像、禁低完整性映像、優先 System32。
/// 必須在載入其他東西之前盡早呼叫；只影響「之後」的載入。</summary>
public static class ProcessHardening
{
    // PROCESS_MITIGATION_POLICY
    private const int ProcessExtensionPointDisablePolicy = 6;
    private const int ProcessImageLoadPolicy = 10;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessMitigationPolicy(int policy, ref uint lpBuffer, UIntPtr dwLength);

    /// <summary>套用相容緩解，回傳成功套用的項目名稱（供稽核）。失敗不丟例外。</summary>
    public static List<string> ApplyCompatible()
    {
        var applied = new List<string>();
        var size = (UIntPtr)sizeof(uint);

        // Extension Point Disable：DisableExtensionPoints = bit0
        if (TrySet(ProcessExtensionPointDisablePolicy, 0x1u, size))
            applied.Add("ExtensionPointDisable");

        // Image Load：NoRemoteImages(1) | NoLowMandatoryLabelImages(2) | PreferSystem32Images(4)
        if (TrySet(ProcessImageLoadPolicy, 0x1u | 0x2u | 0x4u, size))
            applied.Add("ImageLoad(NoRemote|NoLowIL|PreferSystem32)");

        return applied;
    }

    private static bool TrySet(int policy, uint value, UIntPtr size)
    {
        try { return SetProcessMitigationPolicy(policy, ref value, size); }
        catch { return false; }
    }
}
