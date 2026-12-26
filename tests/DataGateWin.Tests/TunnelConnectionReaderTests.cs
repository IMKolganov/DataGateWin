using System.Net;
using DataGateWin.Services.Traffic;
using Xunit;

namespace DataGateWin.Tests;

public class TunnelConnectionReaderTests
{
    private static uint Ip(string s) => BitConverter.ToUInt32(IPAddress.Parse(s).GetAddressBytes(), 0);
    private static uint NetPort(int p) => (uint)(((p & 0xFF) << 8) | (p >> 8));

    [Fact]
    public void Filter_keeps_only_established_rows_bound_to_tunnel_ip()
    {
        var rows = new[]
        {
            new TunnelConnectionReader.TcpRow(5, Ip("10.8.0.2"), NetPort(50000), Ip("93.184.216.34"), NetPort(443), 100),
            new TunnelConnectionReader.TcpRow(5, Ip("192.168.1.5"), NetPort(50001), Ip("1.2.3.4"), NetPort(1194), 200), // transport socket
            new TunnelConnectionReader.TcpRow(2, Ip("10.8.0.2"), NetPort(50002), Ip("1.1.1.1"), NetPort(443), 100),     // SYN_SENT
        };

        var result = TunnelConnectionReader.Filter(rows, IPAddress.Parse("10.8.0.2"), pid => $"p{pid}");

        var c = Assert.Single(result);
        Assert.Equal("p100", c.ProcessName);
        Assert.Equal(50000, c.LocalPort);
        Assert.Equal(443, c.RemotePort);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), c.RemoteAddress);
    }
}
