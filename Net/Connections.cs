using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using VScanHostCheck.Security;

namespace VScanHostCheck.Net;

/// <summary>列出已建立的 TCP 連線（含遠端 IP／埠與擁有程序），標記未簽章／可疑路徑的擁有者。
/// 純偵測；封鎖交由 FirewallControl（對遠端 IP 加封鎖規則）。</summary>
public static class Connections
{
    public sealed record Conn(string Remote, int RemotePort, int LocalPort,
        int Pid, string ProcName, string? Path, bool Signed)
    {
        public bool Suspicious => Path is not null && !Signed && !UnderTrusted(Path) && Pid > 4;
    }

    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const uint MIB_TCP_STATE_ESTAB = 5;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwSize,
        bool sortOrder, int ipVersion, int tableClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state, localAddr, localPort, remoteAddr, remotePort, owningPid;
    }

    public static List<Conn> GetEstablished()
    {
        var result = new List<Conn>();
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return result;
        IntPtr table = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(table, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                return result;
            int count = Marshal.ReadInt32(table);
            IntPtr rowPtr = table + 4;
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            for (int i = 0; i < count; i++)
            {
                var r = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr += rowSize;
                if (r.state != MIB_TCP_STATE_ESTAB) continue;
                var remote = new IPAddress(r.remoteAddr);
                if (IPAddress.IsLoopback(remote)) continue;
                int rport = (int)(((r.remotePort & 0xFF) << 8) | ((r.remotePort >> 8) & 0xFF));
                int lport = (int)(((r.localPort & 0xFF) << 8) | ((r.localPort >> 8) & 0xFF));
                result.Add(Build(remote.ToString(), rport, lport, (int)r.owningPid));
            }
        }
        catch { }
        finally { Marshal.FreeHGlobal(table); }
        return result.OrderByDescending(c => c.Suspicious).ThenBy(c => c.ProcName).ToList();
    }

    private static Conn Build(string remote, int rport, int lport, int pid)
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
        return new Conn(remote, rport, lport, pid, name, path, signed);
    }

    private static bool UnderTrusted(string path)
    {
        string[] dirs =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        };
        return dirs.Any(d => !string.IsNullOrEmpty(d)
            && path.StartsWith(d, StringComparison.OrdinalIgnoreCase));
    }
}
