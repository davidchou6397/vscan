namespace VScanHostCheck.Remediation;

/// <summary>Microsoft Defender 控管：啟用即時防護、更新病毒碼、執行快速掃描、
/// 開啟勒索防護（受控資料夾存取）。皆透過系統內建 PowerShell cmdlet，屬防護強化。</summary>
public static class DefenderControl
{
    private static (bool, string) Ps(string cmd, int timeoutMs = 120000)
        => ProcessRunner.Run("powershell",
            $"-NoProfile -NonInteractive -Command \"{cmd}\"", timeoutMs);

    public static (bool ok, string msg) EnableRealtime()
    {
        var (ok, output) = Ps("Set-MpPreference -DisableRealtimeMonitoring $false");
        return (ok, ok ? "已啟用 Defender 即時防護。" : "啟用失敗（需系統管理員，且未被其他防毒接管）：" + output);
    }

    public static (bool ok, string msg) UpdateSignatures()
    {
        var (ok, output) = Ps("Update-MpSignature");
        return (ok, ok ? "已更新 Defender 病毒碼。" : "更新失敗：" + output);
    }

    public static (bool ok, string msg) QuickScan()
    {
        var (ok, output) = Ps("Start-MpScan -ScanType QuickScan", timeoutMs: 600000);
        return (ok, ok ? "快速掃描完成。" : "掃描失敗或逾時：" + output);
    }

    public static (bool ok, string msg) EnableControlledFolderAccess()
    {
        var (ok, output) = Ps("Set-MpPreference -EnableControlledFolderAccess Enabled");
        return (ok, ok ? "已開啟勒索防護（受控資料夾存取）。" : "開啟失敗（需即時防護啟用）：" + output);
    }

    public static string Status()
    {
        var (ok, output) = Ps(
            "$s=Get-MpComputerStatus; $p=Get-MpPreference; "
            + "Write-Output ('RTP=' + $s.RealTimeProtectionEnabled); "
            + "Write-Output ('SigAge=' + $s.AntivirusSignatureAge); "
            + "Write-Output ('CFA=' + $p.EnableControlledFolderAccess)");
        return ok ? output : "無法取得 Defender 狀態：" + output;
    }
}
