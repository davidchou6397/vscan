using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace VScanHostCheck.Security;

/// <summary>以 Windows 安全機制保護重要資料：
///   - TPM：透過 CNG「Microsoft Platform Crypto Provider」建立不可匯出的金鑰做簽章。
///   - DPAPI：把資料落地前加密（綁使用者）。
/// 先用 NCryptOpenStorageProvider「無例外地」探測 TPM 供應者是否存在；不存在就完全不碰
/// CngKey（避免 first-chance CryptographicException），直接退回只用 DPAPI。</summary>
public static class SecureStore
{
    private const string TpmProvider = "Microsoft Platform Crypto Provider";
    private const string KeyName = "VScanHostCheck.Integrity";

    [DllImport("ncrypt.dll")]
    private static extern int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, uint dwFlags);
    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeObject(IntPtr hObject);

    private static bool? _providerAvailable;

    /// <summary>探測 TPM 的 Platform Crypto Provider 是否可用——不丟例外。結果快取。</summary>
    private static bool ProviderAvailable()
    {
        if (_providerAvailable is bool cached) return cached;
        bool ok = false;
        try
        {
            if (NCryptOpenStorageProvider(out IntPtr h, TpmProvider, 0) == 0)
            {
                ok = true;
                NCryptFreeObject(h);
            }
        }
        catch { ok = false; }
        _providerAvailable = ok;
        return ok;
    }

    public static bool TpmAvailable() => ProviderAvailable();

    private static CngKey? GetOrCreateKey()
    {
        if (!ProviderAvailable()) return null;   // 不碰 CngKey，避免例外
        try
        {
            var provider = new CngProvider(TpmProvider);
            if (CngKey.Exists(KeyName, provider)) return CngKey.Open(KeyName, provider);
            return CngKey.Create(CngAlgorithm.ECDsaP256, KeyName, new CngKeyCreationParameters
            {
                Provider = provider,
                ExportPolicy = CngExportPolicies.None,   // 金鑰留在 TPM、不可匯出
            });
        }
        catch { return null; }
    }

    /// <summary>用 TPM 金鑰簽章；TPM 不可用時回傳 null。</summary>
    public static byte[]? TpmSign(byte[] data)
    {
        var key = GetOrCreateKey();
        if (key is null) return null;
        try
        {
            using (key)
            using (var ecdsa = new ECDsaCng(key))
                return ecdsa.SignData(data, HashAlgorithmName.SHA256);
        }
        catch { return null; }
    }

    public static bool TpmVerify(byte[] data, byte[] sig)
    {
        var key = GetOrCreateKey();
        if (key is null) return false;
        try
        {
            using (key)
            using (var ecdsa = new ECDsaCng(key))
                return ecdsa.VerifyData(data, sig, HashAlgorithmName.SHA256);
        }
        catch { return false; }
    }

    /// <summary>DPAPI 加密（綁目前使用者）。</summary>
    public static byte[] Protect(byte[] data)
        => ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);

    public static byte[] Unprotect(byte[] blob)
        => ProtectedData.Unprotect(blob, null, DataProtectionScope.CurrentUser);
}
