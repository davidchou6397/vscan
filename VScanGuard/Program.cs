// VScanGuard — 無 JIT 的 NativeAOT 自我防護元件。
//
// 因為 NativeAOT 不做 JIT，這裡可以開 .NET(JIT) 開不了的 ACG（禁動態可執行記憶體），
// 大幅提高反 shellcode 注入的門檻；再加上 Extension Point Disable 與 Image Load 政策。
// 之後做一次自我注入自檢（模組 + 執行緒），輸出結果並以結束碼回報（0=乾淨，2=疑似）。
//
// 僅偵測與自我強化，不含任何注入手法。可獨立執行，或由主程式在敏感操作前先叫它跑一次。
//
// 建置（在 Windows）：dotnet publish -c Release -r win-x64

using System.Diagnostics;
using System.Runtime.InteropServices;

var applied = Hardening.Apply();
Console.WriteLine($"[guard] mitigations applied: {(applied.Count > 0 ? string.Join(", ", applied) : "(none)")}");

var findings = SelfCheck.Run();
foreach (var f in findings)
    Console.WriteLine($"[{f.Sev}] {f.Msg}");

bool suspicious = findings.Exists(f => f.Sev is "HIGH" or "MEDIUM");
Console.WriteLine(suspicious ? "[guard] RESULT: SUSPICIOUS" : "[guard] RESULT: CLEAN");
return suspicious ? 2 : 0;


static class Hardening
{
    private const int ProcessDynamicCodePolicy = 2;          // ACG
    private const int ProcessExtensionPointDisablePolicy = 6;
    private const int ProcessImageLoadPolicy = 10;
    // CIG = ProcessSignaturePolicy(8) 預設不開：會擋掉非簽章 DLL，相容性風險高。

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessMitigationPolicy(int policy, ref uint buffer, UIntPtr length);

    public static List<string> Apply()
    {
        var applied = new List<string>();
        var size = (UIntPtr)sizeof(uint);
        if (TrySet(ProcessDynamicCodePolicy, 0x1u, size)) applied.Add("ACG(ProhibitDynamicCode)");
        if (TrySet(ProcessExtensionPointDisablePolicy, 0x1u, size)) applied.Add("ExtensionPointDisable");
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


static class SelfCheck
{
    public readonly record struct Finding(string Sev, string Msg);

    private const int THREAD_QUERY_INFORMATION = 0x0040;
    private const int ThreadQuerySetWin32StartAddress = 9;

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(IntPtr h, int cls, out IntPtr info, int len, out int ret);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(int access, bool inherit, int tid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    public static List<Finding> Run()
    {
        var list = new List<Finding>();
        Process proc;
        try { proc = Process.GetCurrentProcess(); }
        catch { return list; }

        var trusted = TrustedDirs();
        var ranges = new List<(long Start, long End)>();

        foreach (ProcessModule m in Safe(() => proc.Modules.Cast<ProcessModule>().ToList()))
        {
            string path;
            try { path = m.FileName; } catch { continue; }
            try { long b = m.BaseAddress.ToInt64(); ranges.Add((b, b + m.ModuleMemorySize)); } catch { }
            if (string.IsNullOrEmpty(path)) continue;
            bool signed = IsSigned(path);
            bool trustedPath = trusted.Any(d => path.StartsWith(d, StringComparison.OrdinalIgnoreCase));
            if (!signed && !trustedPath)
                list.Add(new Finding("HIGH", $"疑似注入模組（未簽章且非信任路徑）：{path}"));
        }

        if (ranges.Count > 0)
        {
            foreach (ProcessThread t in Safe(() => proc.Threads.Cast<ProcessThread>().ToList()))
            {
                IntPtr h = IntPtr.Zero;
                try
                {
                    h = OpenThread(THREAD_QUERY_INFORMATION, false, t.Id);
                    if (h == IntPtr.Zero) continue;
                    if (NtQueryInformationThread(h, ThreadQuerySetWin32StartAddress,
                            out IntPtr start, IntPtr.Size, out _) != 0) continue;
                    long addr = start.ToInt64();
                    if (addr != 0 && !ranges.Any(r => addr >= r.Start && addr < r.End))
                        list.Add(new Finding("MEDIUM",
                            $"疑似注入執行緒 {t.Id}（起始 0x{addr:X} 不在任何模組內，需人工確認）"));
                }
                catch { }
                finally { if (h != IntPtr.Zero) try { CloseHandle(h); } catch { } }
            }
        }

        if (list.Count == 0) list.Add(new Finding("OK", "未發現可疑注入"));
        return list;
    }

    private static List<T> Safe<T>(Func<List<T>> f) { try { return f(); } catch { return new List<T>(); } }

    private static bool IsSigned(string path) => Authenticode.IsTrusted(path);

    private static List<string> TrustedDirs()
    {
        var d = new List<string>();
        void add(string? p) { if (!string.IsNullOrEmpty(p)) d.Add(p); }
        add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        add(Environment.GetFolderPath(Environment.SpecialFolder.System));
        add(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86));
        add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        add(AppContext.BaseDirectory);
        try { add(RuntimeEnvironment.GetRuntimeDirectory()); } catch { }
        return d;
    }
}


static class Authenticode
{
    private static readonly Guid VerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfo { public uint cb; public IntPtr path; public IntPtr hFile; public IntPtr known; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint cb; public IntPtr policy; public IntPtr sip; public uint ui; public uint revoke;
        public uint union; public IntPtr file; public uint stateAction; public IntPtr state;
        public IntPtr url; public uint provFlags; public uint uiContext; public IntPtr sigSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid action, IntPtr data);

    public static bool IsTrusted(string path)
    {
        IntPtr pFile = IntPtr.Zero, pData = IntPtr.Zero, pPath = IntPtr.Zero;
        try
        {
            pPath = Marshal.StringToCoTaskMemUni(path);
            var fi = new FileInfo { cb = (uint)Marshal.SizeOf<FileInfo>(), path = pPath };
            pFile = Marshal.AllocCoTaskMem(Marshal.SizeOf<FileInfo>());
            Marshal.StructureToPtr(fi, pFile, false);
            var wd = new TrustData
            {
                cb = (uint)Marshal.SizeOf<TrustData>(), ui = 2, revoke = 0, union = 1,
                file = pFile, stateAction = 1,
            };
            pData = Marshal.AllocCoTaskMem(Marshal.SizeOf<TrustData>());
            Marshal.StructureToPtr(wd, pData, false);
            var action = VerifyV2;
            uint result = WinVerifyTrust(IntPtr.Zero, ref action, pData);
            var wd2 = Marshal.PtrToStructure<TrustData>(pData);
            wd2.stateAction = 2; Marshal.StructureToPtr(wd2, pData, true);
            WinVerifyTrust(IntPtr.Zero, ref action, pData);
            return result == 0;
        }
        catch { return false; }
        finally
        {
            if (pData != IntPtr.Zero) Marshal.FreeCoTaskMem(pData);
            if (pFile != IntPtr.Zero) Marshal.FreeCoTaskMem(pFile);
            if (pPath != IntPtr.Zero) Marshal.FreeCoTaskMem(pPath);
        }
    }
}
