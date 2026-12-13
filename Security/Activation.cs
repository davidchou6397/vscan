using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace VScanHostCheck.Security;

/// <summary>向固定的授權服務啟用：送出本機 HWID ＋付款 email／訂單編號，
/// 取回廠商簽章的授權檔，先以內嵌公鑰驗證，通過才寫入本機。
/// 端點固定於 ServiceEndpoints，使用者不可變更。</summary>
public static class Activation
{
    public sealed record Result(bool Ok, string Message);

    public static async Task<Result> ActivateAsync(string? email, string? orderId)
    {
        var hwid = HardwareId.Current.Hwid;
        var payload = JsonSerializer.Serialize(new
        {
            hwid,
            email = email ?? "",
            order_id = orderId ?? "",
        });

        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("VScanHostCheck-Activate/0.2");
            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            var resp = await http.PostAsync(ServiceEndpoints.Activate, content);
            var text = await resp.Content.ReadAsStringAsync();

            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var status = root.TryGetProperty("status", out var s) ? s.GetString() : "error";

            if (status != "ok" || !root.TryGetProperty("license", out var lic))
            {
                var msg = root.TryGetProperty("message", out var m) ? m.GetString() : null;
                return new Result(false, msg ?? $"啟用失敗（{status}）。");
            }

            var licHwid = lic.GetProperty("hwid").GetString() ?? "";
            var expiry = lic.GetProperty("expiry").GetString() ?? "";
            var sig = lic.GetProperty("signature").GetString() ?? "";

            // 先驗章再落地，拒絕任何無效／非本機／偽造的回應。
            var (ok, why) = License.VerifyObject(licHwid, expiry, sig);
            if (!ok) return new Result(false, $"授權驗證失敗：{why}。");

            License.Save(lic.GetRawText());
            return new Result(true, $"啟用成功，授權至 {expiry}。");
        }
        catch (Exception ex)
        {
            return new Result(false, $"無法連線授權服務：{ex.Message}");
        }
    }
}
