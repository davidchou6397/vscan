namespace VScanHostCheck.Models;

/// <summary>線上漏洞庫（NVD）查到的一筆已知漏洞。</summary>
public sealed class OnlineVuln
{
    public required string Id { get; init; }
    public required string Severity { get; init; }  // CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN
    public string Summary { get; init; } = "";
    public string Url => $"https://nvd.nist.gov/vuln/detail/{Id}";
}

/// <summary>一筆已安裝軟體（名稱 + 版本）。</summary>
public sealed record SoftwareItem(string Name, string Version);
