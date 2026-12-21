using System.Net;
using System.Net.Http;
using DataGateWin.Services.VpnServers;
using DataGateMonitor.SharedModels.Enums;
using Newtonsoft.Json;
using Xunit;

namespace DataGateWin.Tests;

public sealed class AutoServerSelectionTests
{
    [Fact]
    public async Task Auto_RotatesOnlyThroughOnlineServers_LeastBusyFirst()
    {
        var selector = Selector((1, false, 0), (2, true, 5), (3, true, 1));

        var picked = new List<int>();
        for (var i = 0; i < 4; i++)
            picked.Add(await PickAsync(selector, autoPick: true));

        Assert.Equal(new[] { 3, 2, 3, 2 }, picked);
    }

    [Fact]
    public async Task Auto_TriesEveryServer_WhenNoneIsReportedOnline()
    {
        var selector = Selector((1, false, 2), (2, false, 1));

        Assert.Equal(2, await PickAsync(selector, autoPick: true));
        Assert.Equal(1, await PickAsync(selector, autoPick: true));
    }

    [Fact]
    public async Task Manual_StillConnectsToAnOfflineServer()
    {
        var selector = Selector((1, false, 0), (2, true, 0));

        Assert.Equal(1, await PickAsync(selector, autoPick: false, manualId: 1));
    }

    private static async Task<int> PickAsync(WssServerSelector selector, bool autoPick, int? manualId = null)
    {
        var row = await selector.GetServerRowAsync(autoPick, manualId, CancellationToken.None);
        return row!.VpnServerResponses.VpnServer.Id;
    }

    private static WssServerSelector Selector(params (int Id, bool Online, int Clients)[] servers) =>
        new(new OpenVpnServersApiClient(new HttpClient(new Catalog(servers))
        {
            BaseAddress = new Uri("https://vpn.test/"),
        }));

    private sealed class Catalog((int Id, bool Online, int Clients)[] servers) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var rows = servers.Select(s => new
            {
                vpnServerResponses = new
                {
                    vpnServer = new
                    {
                        id = s.Id,
                        serverName = "Server " + s.Id,
                        serverType = VpnServerType.OpenVpn,
                        isOnline = s.Online,
                        isEnableWss = true,
                        isAccessibleForUserQuotaPlan = true,
                        apiUrl = "https://edge.test/",
                    },
                },
                countConnectedClients = s.Clients,
            });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonConvert.SerializeObject(
                    new { success = true, data = new { vpnServerWithStatuses = rows } })),
            });
        }
    }
}
