using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VScanHostCheck.Security;

/// <summary>硬體綁定授權（離線驗證）。授權檔由廠商以私鑰對「HWID|到期日」簽章，
/// 本程式用內嵌公鑰驗證，且必須與本機硬體指紋相符、未過期才算有效。
///
/// 預設不強制（Enforce=false），讓開發／自用版本可直接執行；
/// 要上線鎖機時，把 PublicKeyPem 換成真正公鑰並將 Enforce 設為 true。
/// 授權檔路徑：%ProgramData%\VScanHostCheck\license.json
///   { "hwid": "...", "expiry": "2027-12-31", "signature": "base64(RSA-SHA256)" }</summary>
public static class License
{
    public enum State { Ok, Trial, NoLicense, WrongMachine, Expired, Invalid }

    // 上線鎖機時改這兩個：填入廠商公鑰、設為 true。
    public const bool Enforce = false;
    private const string PublicKeyPem = ""; // 例如 "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"

    public static string LicensePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "VScanHostCheck", "license.json");

    /// <summary>驗證一份授權（簽章＋HWID＋到期）——不受 Enforce 影響，供啟用時先驗後存。
    /// 若未內嵌公鑰（開發模式）則回傳 true 但視為未驗證。</summary>
    public static (bool ok, string msg) VerifyObject(string hwid, string expiry, string signatureB64)
    {
        if (string.IsNullOrWhiteSpace(PublicKeyPem))
            return (true, "（開發模式：未內嵌公鑰，略過簽章驗證）");
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(PublicKeyPem);
            var payload = Encoding.UTF8.GetBytes($"{hwid}|{expiry}");
            var sig = Convert.FromBase64String(signatureB64);
            if (!rsa.VerifyData(payload, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                return (false, "簽章無效");
            if (!string.Equals(hwid, HardwareId.Current.Hwid, StringComparison.OrdinalIgnoreCase))
                return (false, "不屬於本機硬體");
            if (DateTime.TryParse(expiry, out var exp) && exp.Date < DateTime.UtcNow.Date)
                return (false, "已過期");
            return (true, "有效");
        }
        catch (Exception ex) { return (false, ex.Message); }
    }

    /// <summary>把啟用取得的授權檔寫入本機（%ProgramData%，需管理員權限）。</summary>
    public static void Save(string licenseJson)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(LicensePath)!);
        File.WriteAllText(LicensePath, licenseJson);
    }

    public sealed record Result(State State, string Message, string? Expiry = null);

    public static Result Check()
    {
        var hwid = HardwareId.Current.Hwid;

        // 未設定公鑰或未強制：以試用／未鎖機模式執行。
        if (!Enforce || string.IsNullOrWhiteSpace(PublicKeyPem))
            return new Result(State.Trial, "未鎖機（試用／自用模式）。");

        if (!File.Exists(LicensePath))
            return new Result(State.NoLicense, "找不到授權檔，本機未授權。");

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(LicensePath));
            var root = doc.RootElement;
            var licHwid = root.GetProperty("hwid").GetString() ?? "";
            var expiry = root.GetProperty("expiry").GetString() ?? "";
            var sigB64 = root.GetProperty("signature").GetString() ?? "";

            using var rsa = RSA.Create();
            rsa.ImportFromPem(PublicKeyPem);
            var payload = Encoding.UTF8.GetBytes($"{licHwid}|{expiry}");
            var sig = Convert.FromBase64String(sigB64);
            if (!rsa.VerifyData(payload, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                return new Result(State.Invalid, "授權檔簽章無效。");

            if (!string.Equals(licHwid, hwid, StringComparison.OrdinalIgnoreCase))
                return new Result(State.WrongMachine, "授權檔不屬於本機硬體。");

            if (DateTime.TryParse(expiry, out var exp) && exp.Date < DateTime.UtcNow.Date)
                return new Result(State.Expired, $"授權已於 {expiry} 到期。", expiry);

            return new Result(State.Ok, $"已授權（至 {expiry}）。", expiry);
        }
        catch (Exception ex)
        {
            return new Result(State.Invalid, $"授權檔無法驗證：{ex.Message}");
        }
    }

    /// <summary>是否應阻擋執行（僅在強制鎖機且驗證未通過時）。</summary>
    public static bool ShouldBlock(Result r)
        => Enforce && r.State is not (State.Ok or State.Trial);
}
