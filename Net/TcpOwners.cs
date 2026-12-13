using System.Diagnostics;
using System.Runtime.InteropServices;
using VScanHostCheck.Security;

namespace VScanHostCheck.Net;

/// <summary>列出本機 TCP 監聽埠與其擁有的 process（用 GetExtendedTcpTable 取得 PID）。
/// 並判斷「可疑占用」：擁有者未簽章且位於非信任路徑。純偵測，不終止任何程序。</summary>
public static class TcpOwners
{
    public sealed record Listener(int Port, int Pid, string ProcName, string? Path, bool Signed, bool Suspicious);

    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_LISTENER = 3;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwSize,
        bool sortOrder, int ipVersion, int tableClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state, localAddr, localPort, remoteAddr, remotePort, owningPid;
    }

    public static List<Listener> GetListeners()
    {
        var result = new List<Listener>();
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (size <= 0) return result;

        IntPtr table = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(table, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0)
                return result;
            int count = Marshal.ReadInt32(table);
            IntPtr rowPtr = table + 4;
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            var seen = new HashSet<(int, int)>();
            for (int i = 0; i < count; i++)
            {
                var r = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr += rowSize;
                int port = (int)(((r.localPort & 0xFF) << 8) | ((r.localPort >> 8) & 0xFF));
                int pid = (int)r.owningPid;
                if (!seen.Add((port, pid))) continue;
                result.Add(Build(port, pid));
            }
        }
        catch { /* 列舉失敗回傳已收集到的 */ }
        finally { Marshal.FreeHGlobal(table); }

        result.Sort((a, b) => a.Port.CompareTo(b.Port));
        return result;
    }

    private static Listener Build(int port, int pid)
    {
        string name = "(unknown)";
        string? path = null;
        try
        {
            using var p = Process.GetProcessById(pid);
            name = p.ProcessName;
            try { path = p.MainModule?.FileName; } catch { }
        }
        catch { }

        bool signed = path is not null && Authenticode.IsTrusted(path);
        bool suspicious = path is not null && !signed && !UnderTrusted(path) && pid > 4;
        return new Listener(port, pid, name, path, signed, suspicious);
    }

    private static bool UnderTrusted(string path)
    {
        foreach (var d in TrustedDirs())
            if (!string.IsNullOrEmpty(d) && path.StartsWith(d, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    private static IEnumerable<string> TrustedDirs()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
    }
}
