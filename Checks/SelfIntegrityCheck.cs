using System.Diagnostics;
using System.Runtime.InteropServices;
using VScanHostCheck.Models;

namespace VScanHostCheck.Checks;

/// <summary>自我完整性檢查：偵測本行程是否被注入（DLL／執行緒注入）。純偵測，
/// 不含任何注入手法。對 .NET 程式無法硬性「阻止」注入（會擋掉自家 JIT／未簽模組），
/// 故以偵測 + 告警為主，防護面以建議補足。
///
/// 兩種訊號：
///  1) 載入的模組未經 Authenticode 簽章，且位於非信任路徑（暫存/使用者可寫目錄）→ 疑似注入 DLL。
///  2) 執行緒的 Win32 起始位址不落在任何已載入模組範圍內 → 疑似注入執行緒/shellcode（需人工確認）。
/// 所有原生查詢皆以 try/catch 保護，查不到就略過，寧可少報也不誤報當機。</summary>
public sealed class SelfIntegrityCheck : ICheck
{
    public string Name => "自我完整性";

    private const int THREAD_QUERY_INFORMATION = 0x0040;
    private const int ThreadQuerySetWin32StartAddress = 9;

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(
        IntPtr threadHandle, int infoClass, out IntPtr info, int infoLength, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(int access, bool inherit, int threadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    public IEnumerable<CheckResult> Run()
    {
        var results = new List<CheckResult>();
        results.AddRange(CheckModules());
        results.AddRange(CheckThreads());
        if (!results.Any(r => r.Severity >= Severity.Medium))
            results.Add(CheckResult.Ok("完整性", "自我完整性",
                "未發現可疑的注入模組或執行緒。"));
        return results;
    }

    // --- 模組檢查（供啟動快篩重用）---
    public static List<CheckResult> CheckModules()
    {
        var results = new List<CheckResult>();
        var trusted = TrustedDirs();
        Process proc;
        try { proc = Process.GetCurrentProcess(); }
        catch { return results; }

        foreach (ProcessModule m in SafeModules(proc))
        {
            string path;
            try { path = m.FileName; }
            catch { continue; }
            if (string.IsNullOrEmpty(path)) continue;

            bool signed = IsSigned(path);
            bool trustedPath = trusted.Any(d =>
                path.StartsWith(d, StringComparison.OrdinalIgnoreCase));

            if (!signed && !trustedPath)
                results.Add(new CheckResult
                {
                    Category = "完整性", Title = "疑似注入的模組",
                    Severity = Severity.High,
                    Detail = $"未簽章且位於非信任路徑的模組載入本程式：{path}",
                    Recommendation = "立即隔離本機、以乾淨環境重查；確認該 DLL 來源，必要時啟動事件應變。",
                });
            else if (!signed)
                results.Add(new CheckResult
                {
                    Category = "完整性", Title = "未簽章模組",
                    Severity = Severity.Low,
                    Detail = $"模組未經 Authenticode 簽章（位置正常）：{path}",
                    Recommendation = "多為自建/第三方元件；確認來源可信即可。",
                });
        }
        return results;
    }

    // --- 執行緒檢查 ---
    private static List<CheckResult> CheckThreads()
    {
        var results = new List<CheckResult>();
        Process proc;
        try { proc = Process.GetCurrentProcess(); }
        catch { return results; }

        var ranges = ModuleRanges(proc);
        if (ranges.Count == 0) return results;  // 查不到範圍就不判斷，避免誤報

        foreach (ProcessThread t in SafeThreads(proc))
        {
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenThread(THREAD_QUERY_INFORMATION, false, t.Id);
                if (h == IntPtr.Zero) continue;
                if (NtQueryInformationThread(h, ThreadQuerySetWin32StartAddress,
                        out IntPtr start, IntPtr.Size, out _) != 0)
                    continue;
                long addr = start.ToInt64();
                if (addr == 0) continue;
                if (!ranges.Any(r => addr >= r.Start && addr < r.End))
                    results.Add(new CheckResult
                    {
                        Category = "完整性", Title = "疑似注入的執行緒",
                        Severity = Severity.Medium,  // .NET 有少數例外，標為疑似需人工確認
                        Detail = $"執行緒 {t.Id} 的起始位址 0x{addr:X} 不在任何已載入模組範圍內，疑似注入/shellcode。",
                        Recommendation = "需人工確認（少數 .NET 執行階段情況可能誤報）；若無法解釋，視為入侵並啟動應變。",
                    });
            }
            catch { /* 該執行緒查不到就略過 */ }
            finally { if (h != IntPtr.Zero) try { CloseHandle(h); } catch { } }
        }
        return results;
    }

    // --- 輔助 ---
    private static IEnumerable<ProcessModule> SafeModules(Process p)
    {
        try { return p.Modules.Cast<ProcessModule>().ToList(); }
        catch { return Enumerable.Empty<ProcessModule>(); }
    }

    private static IEnumerable<ProcessThread> SafeThreads(Process p)
    {
        try { return p.Threads.Cast<ProcessThread>().ToList(); }
        catch { return Enumerable.Empty<ProcessThread>(); }
    }

    private static List<(long Start, long End)> ModuleRanges(Process p)
    {
        var ranges = new List<(long, long)>();
        foreach (ProcessModule m in SafeModules(p))
        {
            try
            {
                long b = m.BaseAddress.ToInt64();
                ranges.Add((b, b + m.ModuleMemorySize));
            }
            catch { }
        }
        return ranges;
    }

    private static bool IsSigned(string path) => Security.Authenticode.IsTrusted(path);

    private static List<string> TrustedDirs()
    {
        var dirs = new List<string>();
        void add(string? d) { if (!string.IsNullOrEmpty(d)) dirs.Add(d); }
        add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        add(Environment.GetFolderPath(Environment.SpecialFolder.System));
        add(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86));
        add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        add(AppContext.BaseDirectory);
        try { add(RuntimeEnvironment.GetRuntimeDirectory()); } catch { }
        return dirs;
    }
}
