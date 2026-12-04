using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace DataGateWin.Services.Traffic;

public sealed record TunnelConnection(
    int Pid,
    string ProcessName,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort);

/// <summary>
/// Lists established IPv4 TCP connections that leave through the OpenVPN Wintun adapter,
/// attributed to the owning process. With a full-tunnel OpenVPN session every app socket is
/// bound to the tunnel IP, so "local address == tunnel IP" identifies tunnelled traffic.
/// The OpenVPN transport socket itself is bound to the physical NIC and is excluded naturally.
/// Backend-independent: pure IP Helper (iphlpapi), no engine/IPC changes. TCP only (UDP sockets
/// have no remote endpoint in the table).
/// </summary>
public static class TunnelConnectionReader
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const uint TcpStateEstablished = 5;
    private const int ErrorInsufficientBuffer = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);

    public static IReadOnlyList<TunnelConnection> Read(IPAddress tunnelIp)
    {
        var rows = ReadTcp4();
        return Filter(rows, tunnelIp, ResolveProcessName);
    }

    internal readonly record struct TcpRow(uint State, uint LocalAddr, uint LocalPortNet, uint RemoteAddr, uint RemotePortNet, uint Pid);

    internal static IReadOnlyList<TunnelConnection> Filter(
        IEnumerable<TcpRow> rows, IPAddress tunnelIp, Func<int, string> nameOf)
    {
        var tunnel = BitConverter.ToUInt32(tunnelIp.GetAddressBytes(), 0);
        var result = new List<TunnelConnection>();
        var names = new Dictionary<int, string>();
        foreach (var r in rows)
        {
            if (r.State != TcpStateEstablished || r.LocalAddr != tunnel)
                continue;
            var pid = (int)r.Pid;
            if (!names.TryGetValue(pid, out var name))
                names[pid] = name = nameOf(pid);
            result.Add(new TunnelConnection(
                pid, name,
                new IPAddress(r.LocalAddr), PortFromNet(r.LocalPortNet),
                new IPAddress(r.RemoteAddr), PortFromNet(r.RemotePortNet)));
        }
        return result;
    }

    private static int PortFromNet(uint netOrder) => (int)(((netOrder & 0xFF) << 8) | ((netOrder >> 8) & 0xFF));

    private static List<TcpRow> ReadTcp4()
    {
        var size = 0;
        var rc = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        // The table can grow between the size probe and the read; retry a few times.
        for (var attempt = 0; attempt < 4 && rc == ErrorInsufficientBuffer; attempt++)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                rc = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (rc == 0)
                    return Parse(buffer);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return [];
    }

    private static List<TcpRow> Parse(IntPtr table)
    {
        var count = Marshal.ReadInt32(table);
        var rows = new List<TcpRow>(count);
        var p = table + 4;
        for (var i = 0; i < count; i++, p += 24)
        {
            rows.Add(new TcpRow(
                (uint)Marshal.ReadInt32(p), (uint)Marshal.ReadInt32(p, 4), (uint)Marshal.ReadInt32(p, 8),
                (uint)Marshal.ReadInt32(p, 12), (uint)Marshal.ReadInt32(p, 16), (uint)Marshal.ReadInt32(p, 20)));
        }
        return rows;
    }

    private static string ResolveProcessName(int pid)
    {
        if (pid is 0 or 4)
            return "System";
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch (Exception)
        {
            return $"pid {pid}";
        }
    }
}
