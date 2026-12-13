using System.Diagnostics.Eventing.Reader;
using System.Linq;
using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>安全事件稽核：讀取近 7 天 Windows 事件紀錄的關鍵資安事件
/// （失敗登入、新帳號、服務安裝、排程建立、安全日誌被清除），彙總為風險項目。
/// 唯讀；讀取 Security 紀錄需系統管理員權限。</summary>
public sealed class SecurityEventAudit : ICheck
{
    public string Name => "安全事件";

    public IEnumerable<CheckResult> Run()
    {
        var results = new List<CheckResult>();
        try
        {
            // 近 7 天（毫秒）
            const string window = "TimeCreated[timediff(@SystemTime) <= 604800000]";

            int failedLogon = CountSecurity($"*[System[{window} and (EventID=4625)]]");
            int userCreated = CountSecurity($"*[System[{window} and (EventID=4720)]]");
            int taskCreated = CountSecurity($"*[System[{window} and (EventID=4698)]]");
            int logCleared = CountSecurity($"*[System[{window} and (EventID=1102)]]");
            int svcInstalled = CountLog("System", $"*[System[{window} and (EventID=7045)]]");

            if (logCleared > 0)
                results.Add(Make("安全日誌曾被清除", Severity.High,
                    $"近 7 天發生 {logCleared} 次安全日誌清除（Event 1102）。",
                    "非預期的日誌清除常是入侵痕跡湮滅，請調查。"));
            if (svcInstalled > 0)
                results.Add(Make("近期有新服務安裝", Severity.Medium,
                    $"近 7 天安裝了 {svcInstalled} 個服務（Event 7045）。",
                    "確認是否為你安裝的軟體；未知服務可能是常駐後門。"));
            if (userCreated > 0)
                results.Add(Make("近期有新帳號建立", Severity.Medium,
                    $"近 7 天建立了 {userCreated} 個使用者帳號（Event 4720）。",
                    "確認帳號來源；未知帳號應停用。"));
            if (taskCreated > 0)
                results.Add(Make("近期有排程工作建立", Severity.Low,
                    $"近 7 天建立了 {taskCreated} 個排程工作（Event 4698）。",
                    "於「防護中心 → 自動啟動管理」確認。"));
            if (failedLogon >= 20)
                results.Add(Make("大量登入失敗", Severity.Medium,
                    $"近 7 天有 {failedLogon} 次登入失敗（Event 4625）。",
                    "可能遭暴力破解；確認帳號鎖定政策與來源 IP。"));

            if (results.Count == 0)
                results.Add(Make("安全事件", Severity.Info,
                    $"近 7 天未發現明顯異常事件（登入失敗 {failedLogon} 次）。", "正常。"));
        }
        catch (UnauthorizedAccessException)
        {
            results.Add(Make("安全事件", Severity.Info,
                "無法讀取安全事件紀錄（需以系統管理員執行）。", "以系統管理員重新執行可啟用此稽核。"));
        }
        catch (Exception ex)
        {
            results.Add(Make("安全事件", Severity.Info, "讀取事件紀錄失敗：" + ex.Message, ""));
        }
        return results;
    }

    private static int CountSecurity(string xpath) => CountLog("Security", xpath);

    private static int CountLog(string log, string xpath)
    {
        int n = 0;
        try
        {
            var q = new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(q);
            while (n < 1000)
            {
                using var rec = reader.ReadEvent();
                if (rec is null) break;
                n++;
            }
        }
        catch (UnauthorizedAccessException) { throw; }
        catch { /* 該紀錄不可用：回傳目前計數 */ }
        return n;
    }

    private static CheckResult Make(string title, Severity sev, string detail, string rec) => new()
    {
        Category = "安全事件", Title = title, Severity = sev, Detail = detail, Recommendation = rec,
    };
}
