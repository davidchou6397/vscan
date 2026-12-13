namespace VScanHostCheck.Security;

/// <summary>對外服務端點——「硬編碼、使用者不可從設定檔或 UI 變更」。
/// 這是刻意的：授權啟用端點若可被使用者改指向假伺服器，將損及授權方權益。
///
/// 重點：真正的保護是授權檔的 RSA 簽章。即使有人用 hosts／proxy 把網域重導到
/// 假伺服器，假伺服器沒有私鑰，簽不出能通過用戶端公鑰＋HWID 驗證的授權，啟用必然失敗；
/// 重導只會擋到他自己（無授權即無法執行）。因此端點固定、簽章驗證，雙重把關。
///
/// 部署後把 Base 改成你的授權服務網址（建議獨立子網域，例如 https://license.apphub.center），
/// 授權與統計由同一支 license_server.py 提供。</summary>
public static class ServiceEndpoints
{
    // 唯一可改處在「原始碼編譯前」，使用者端無法變更。
    public const string Base = "https://apphub.center/vscan-license";

    public static string Activate => Base.TrimEnd('/') + "/activate";
    public static string Telemetry => Base.TrimEnd('/') + "/telemetry";
    public static string Checkout => Base.TrimEnd('/') + "/checkout";
    public static string Nvd => Base.TrimEnd('/') + "/nvd";

}
