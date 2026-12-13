using System.Linq;
using System.Text;

namespace VScanHostCheck.Intel;

/// <summary>CPE 比對輔助：產品名正規化、容錯版本比較、版本落在受影響範圍判斷。
/// 用於把 NVD 回來的 CVE 以「版本是否真的落在受影響範圍」過濾，降低誤判。</summary>
public static class Cpe
{
    /// <summary>把軟體名正規化成接近 CPE product 的 token：小寫、去版本尾綴、非英數轉底線。</summary>
    public static string NormalizeProduct(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "";
        var s = name.ToLowerInvariant().Trim();
        var sb = new StringBuilder();
        foreach (var ch in s)
            sb.Append(char.IsLetterOrDigit(ch) ? ch : '_');
        // 收斂連續底線、去頭尾
        var token = string.Join("_", sb.ToString().Split('_', StringSplitOptions.RemoveEmptyEntries));
        return token;
    }

    /// <summary>取 CPE 字串（cpe:2.3:a:vendor:product:version:...）的 product 欄位。</summary>
    public static string ProductOf(string cpe)
    {
        var parts = cpe.Split(':');
        return parts.Length > 4 ? parts[4].ToLowerInvariant() : "";
    }

    public static string VersionOf(string cpe)
    {
        var parts = cpe.Split(':');
        return parts.Length > 5 ? parts[5] : "";
    }

    /// <summary>產品 token 是否相符（彼此包含即可，容忍 7_zip vs 7zip 這類差異）。</summary>
    public static bool ProductMatches(string swProduct, string cpeProduct)
    {
        if (string.IsNullOrEmpty(swProduct) || string.IsNullOrEmpty(cpeProduct)) return false;
        var a = swProduct.Replace("_", "");
        var b = cpeProduct.Replace("_", "");
        return a == b || a.Contains(b) || b.Contains(a);
    }

    /// <summary>容錯版本比較：依數字段比較，缺段視為 0。回傳 -1/0/1。</summary>
    public static int CompareVersions(string a, string b)
    {
        int[] Parse(string v)
        {
            var nums = new List<int>();
            foreach (var seg in v.Split('.', '-', '_', '+', ' '))
            {
                var digits = new string(seg.TakeWhile(char.IsDigit).ToArray());
                nums.Add(int.TryParse(digits, out var n) ? n : 0);
            }
            return nums.ToArray();
        }
        var pa = Parse(a);
        var pb = Parse(b);
        for (int i = 0; i < Math.Max(pa.Length, pb.Length); i++)
        {
            int na = i < pa.Length ? pa[i] : 0;
            int nb = i < pb.Length ? pb[i] : 0;
            if (na != nb) return na.CompareTo(nb);
        }
        return 0;
    }

    /// <summary>版本 ver 是否落在受影響範圍內。exactVersion 非空且非萬用時直接比對相等。</summary>
    public static bool InRange(string ver, string exactVersion,
        string? startIncl, string? startExcl, string? endIncl, string? endExcl)
    {
        if (string.IsNullOrEmpty(ver)) return false;

        if (!string.IsNullOrEmpty(exactVersion) && exactVersion is not ("*" or "-"))
            return CompareVersions(ver, exactVersion) == 0;

        bool ok = true;
        if (!string.IsNullOrEmpty(startIncl)) ok &= CompareVersions(ver, startIncl!) >= 0;
        if (!string.IsNullOrEmpty(startExcl)) ok &= CompareVersions(ver, startExcl!) > 0;
        if (!string.IsNullOrEmpty(endIncl)) ok &= CompareVersions(ver, endIncl!) <= 0;
        if (!string.IsNullOrEmpty(endExcl)) ok &= CompareVersions(ver, endExcl!) < 0;
        // 若完全沒有任何界線也沒有明確版本，無法判定 → 視為不確定（false，不誇大）。
        bool hasBound = !string.IsNullOrEmpty(startIncl) || !string.IsNullOrEmpty(startExcl)
                        || !string.IsNullOrEmpty(endIncl) || !string.IsNullOrEmpty(endExcl);
        return hasBound && ok;
    }
}
