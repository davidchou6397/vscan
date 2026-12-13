using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using VScanHostCheck.Checks;

namespace VScanHostCheck.Security;

/// <summary>本機硬體指紋：綁定授權與去識別化統計用。
/// 指紋取自機器 GUID、第一張實體網卡 MAC、CPU ProcessorId；另含穩定的安裝識別碼。
/// 對外只送「雜湊後」的指紋，不送原始 MAC / 序號。</summary>
public static class HardwareId
{
    public sealed record Info(
        string Hwid,          // 雜湊後的硬體指紋（對外可送）
        string InstallId,     // 本機安裝識別碼（GUID）
        string MachineGuid,
        string MacHash,
        string Cpu,
        int Cores,
        int RamGb,
        int Disks,
        int Nics);

    private static string Dir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VScanHostCheck");
    private static string InstallIdPath => Path.Combine(Dir, "install-id.txt");

    private static Info? _cached;

    public static Info Current => _cached ??= Build();

    private static Info Build()
    {
        string machineGuid = ReadMachineGuid();
        string mac = FirstPhysicalMac();
        string cpuId = "";
        string cpuName = "";
        int cores = Environment.ProcessorCount;
        long ramBytes = 0;
        int disks = 0, nics = 0;

        try
        {
            foreach (var mo in WmiHelper.Query("SELECT ProcessorId, Name, NumberOfLogicalProcessors FROM Win32_Processor"))
            {
                cpuId = WmiHelper.Str(mo, "ProcessorId");
                cpuName = WmiHelper.Str(mo, "Name");
                if (int.TryParse(WmiHelper.Str(mo, "NumberOfLogicalProcessors"), out var c) && c > 0) cores = c;
                break;
            }
        }
        catch { }
        try
        {
            foreach (var mo in WmiHelper.Query("SELECT TotalPhysicalMemory FROM Win32_ComputerSystem"))
            { long.TryParse(WmiHelper.Str(mo, "TotalPhysicalMemory"), out ramBytes); break; }
        }
        catch { }
        try { disks = WmiHelper.Query("SELECT DeviceID FROM Win32_DiskDrive").Count(); } catch { }
        try
        {
            nics = NetworkInterface.GetAllNetworkInterfaces()
                .Count(n => n.NetworkInterfaceType is not NetworkInterfaceType.Loopback
                    && n.GetPhysicalAddress().GetAddressBytes().Length == 6);
        }
        catch { }

        string hwid = Sha256($"{machineGuid}|{mac}|{cpuId}");
        return new Info(
            Hwid: hwid,
            InstallId: GetOrCreateInstallId(),
            MachineGuid: machineGuid,
            MacHash: Sha256(mac)[..16],
            Cpu: string.IsNullOrWhiteSpace(cpuName) ? "(unknown)" : cpuName.Trim(),
            Cores: cores,
            RamGb: ramBytes > 0 ? (int)Math.Round(ramBytes / 1024d / 1024 / 1024) : 0,
            Disks: disks,
            Nics: nics);
    }

    private static string ReadMachineGuid()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
            return k?.GetValue("MachineGuid") as string ?? "";
        }
        catch { return ""; }
    }

    private static string FirstPhysicalMac()
    {
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType is not NetworkInterfaceType.Loopback
                            and not NetworkInterfaceType.Tunnel)
                .Where(n => n.GetPhysicalAddress().GetAddressBytes().Length == 6)
                .OrderBy(n => n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? 1 : 0)
                .FirstOrDefault();
            return nic?.GetPhysicalAddress().ToString() ?? "";
        }
        catch { return ""; }
    }

    private static string GetOrCreateInstallId()
    {
        try
        {
            if (File.Exists(InstallIdPath))
            {
                var v = File.ReadAllText(InstallIdPath).Trim();
                if (!string.IsNullOrEmpty(v)) return v;
            }
            Directory.CreateDirectory(Dir);
            var id = Guid.NewGuid().ToString("N");
            File.WriteAllText(InstallIdPath, id);
            return id;
        }
        catch { return "unknown"; }
    }

    private static string Sha256(string s)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
}
