using DataGateWin.Localization;
using DataGateWin.Services.VpnServers;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace DataGateWin.Pages.Home;

public sealed partial class HomePage
{
    private static readonly IpLocationClient LocationClient = new(new System.Net.Http.HttpClient
    {
        MaxResponseContentBufferSize = 16 * 1024,
    });
    private readonly IpLocationSession _userLocationSession = new(LocationClient.TryGetAsync);

    private async Task LoadUserLocationAsync()
    {
        try
        {
            if (await _userLocationSession.TryLoadAsync() && IsLoaded)
                UpdateServerMap();
        }
        catch (Exception)
        {
            // Includes UI teardown: optional marker failures must stay isolated.
        }
    }

    private void CancelUserLocationRequest()
    {
        _userLocationSession.Cancel();
    }

    private void AddUserLocationMarker()
    {
        if (_userLocationSession.Location is not { } location) return;
        try
        {
            var label = Loc.T("Home_Map_YourIpLocation");
            var marker = new Button
            {
                Padding = new Thickness(0), CornerRadius = new CornerRadius(12),
                RenderTransformOrigin = new Windows.Foundation.Point(0.5, 0.5),
                RenderTransform = new ScaleTransform(),
                Flyout = new Flyout
                {
                    Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap, MaxWidth = 280 },
                },
            };
            ToolTipService.SetToolTip(marker, label);
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(marker, label);
            // Below the point: when connected, the server label stands above the very same spot.
            StyleMapPill(marker, location.CountryCode, Loc.T("Home_Map_LegendYou"),
                MapViewportMath.Project(location.Latitude, location.Longitude),
                Microsoft.UI.Colors.MediumOrchid, highlighted: true, priority: 4, below: true);
            Canvas.SetZIndex(marker, 10);
            ServerMapMarkers.Children.Add(marker);
        }
        catch (Exception)
        {
            // A failed user marker must not affect the server markers.
        }
    }
}
