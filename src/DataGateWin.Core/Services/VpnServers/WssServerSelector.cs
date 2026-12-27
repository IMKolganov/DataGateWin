using System.Linq;
using DataGateMonitor.SharedModels.DataGateMonitor.VpnServers.Dto;
using DataGateMonitor.SharedModels.Enums;

namespace DataGateWin.Services.VpnServers;

public sealed class WssServerSelector(OpenVpnServersApiClient apiClient)
{
    public CatalogRecovery? Recovery { get; init; }
    private int? _lastSelectedServerId;

    public Task<VpnServerV2Dto?> GetBestWssAsync(CancellationToken ct) =>
        GetServerAsync(autoPick: true, manualServerId: null, ct);

/// <summary>
/// Windows-connectable servers with quota access (OpenVPN±WSS or Xray).
/// </summary>
public static List<VpnServerWithStatusV2Dto> FilterEligible(
    IEnumerable<VpnServerWithStatusV2Dto>? source) =>
    FilterWindowsSupported(source)
        .Where(x => x.VpnServerResponses?.VpnServer is { } srv
                     && srv.IsAccessibleForUserQuotaPlanOrDefault())
        .OrderBy(x => x.VpnServerResponses!.VpnServer.ServerName, StringComparer.OrdinalIgnoreCase)
        .ToList();

/// <summary>Access / lists: OpenVPN (WSS or direct) and Xray catalog rows.</summary>
public static List<VpnServerWithStatusV2Dto> FilterWssEnabled(
    IEnumerable<VpnServerWithStatusV2Dto>? source) =>
    FilterWindowsSupported(source)
        .OrderBy(x => x.VpnServerResponses?.VpnServer?.ServerName ?? "", StringComparer.OrdinalIgnoreCase)
        .ToList();

/// <summary>OpenVPN (with or without WSS bridge), or any Xray catalog server.</summary>
public static bool IsWindowsSupported(VpnServerV2Dto? server) =>
    server is { ServerType: VpnServerType.OpenVpn }
    || server is { ServerType: VpnServerType.Xray };

public static bool IsXrayWindowsSupported(VpnServerV2Dto? server) =>
    server is { ServerType: VpnServerType.Xray };

public static bool IsOpenVpnDirect(VpnServerV2Dto? server) =>
    server is { ServerType: VpnServerType.OpenVpn, IsEnableWss: false };

    private static IEnumerable<VpnServerWithStatusV2Dto> FilterWindowsSupported(
        IEnumerable<VpnServerWithStatusV2Dto>? source) =>
        source?
            .Where(static x =>
            {
                try
                {
                    return x?.VpnServerResponses?.VpnServer is { } srv && IsWindowsSupported(srv);
                }
                catch
                {
                    return false;
                }
            })
        ?? Enumerable.Empty<VpnServerWithStatusV2Dto>();

    /// <summary>
    /// Auto = online only (all if none is), least <see cref="VpnServerWithStatusV2Dto.CountConnectedClients"/> first, with rotation.
    /// Manual = server by id if present in filtered list.
    /// </summary>
    public async Task<VpnServerWithStatusV2Dto?> GetServerRowAsync(bool autoPick, int? manualServerId, CancellationToken ct)
    {
        var resp = await apiClient.GetAllWithStatusAsync(ct).ConfigureAwait(false);
        var list = resp.Data?.VpnServerWithStatuses;
        if (list == null || list.Count == 0)
            return null;

        var eligible = FilterEligible(list);

        if (eligible.Count == 0)
            return null;

        if (!autoPick && manualServerId is int id && id > 0)
        {
            var row = eligible.FirstOrDefault(x => x.VpnServerResponses?.VpnServer?.Id == id);
            if (row == null)
                return null;
            _lastSelectedServerId = row.VpnServerResponses.VpnServer.Id;
            return row;
        }

        // Auto rotates through online servers only. If the status says none is online it may be wrong,
        // so then every server is tried. A manual pick above is never filtered by status.
        var online = eligible.Where(x => x.VpnServerResponses.VpnServer.IsOnline).ToList();
        var ranked = (online.Count > 0 ? online : eligible)
            .OrderBy(x => x.CountConnectedClients)
            .ToList();

        ct.ThrowIfCancellationRequested();
        if (autoPick && Recovery?.Next(ranked.Select(x => x.VpnServerResponses.VpnServer)
                .Where(s => s.IsOnline && !s.IsDisabled && !s.IsDeleted && s.Id > 0)
                .Select(s => s.Id).ToArray()) is int target)
        {
            if (target == 0) return null;
            _lastSelectedServerId = target;
            return ranked.First(x => x.VpnServerResponses.VpnServer.Id == target);
        }

        if (ranked.Count == 1)
        {
            var only = ranked[0];
            _lastSelectedServerId = only.VpnServerResponses.VpnServer.Id;
            return only;
        }

        var index = 0;
        if (_lastSelectedServerId.HasValue)
        {
            var prevIndex = ranked.FindIndex(s => s.VpnServerResponses.VpnServer.Id == _lastSelectedServerId.Value);
            if (prevIndex >= 0)
                index = (prevIndex + 1) % ranked.Count;
        }

        var selected = ranked[index];
        _lastSelectedServerId = selected.VpnServerResponses.VpnServer.Id;
        return selected;
    }

    public async Task<VpnServerV2Dto?> GetServerAsync(bool autoPick, int? manualServerId, CancellationToken ct)
    {
        var row = await GetServerRowAsync(autoPick, manualServerId, ct).ConfigureAwait(false);
        return row?.VpnServerResponses?.VpnServer;
    }
}
