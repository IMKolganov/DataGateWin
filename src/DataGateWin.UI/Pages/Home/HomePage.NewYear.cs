using DataGateWin.Services.Ui;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace DataGateWin.Pages.Home;

/// <summary>The announcements bell and the holiday decorations of the connection card.</summary>
public sealed partial class HomePage
{
    private AnnouncementsBell? _bell;
    private FrameworkElement? _statusDecor;
    private Canvas? _connectHat;
    private Brush? _usualConnectBrush;

    private void InitializeHeroExtras()
    {
        _usualConnectBrush = ConnectButton.Background;

        _statusDecor = NewYearDecor.StatusCorners();
        _statusDecor.Margin = new Thickness(0, -36, 0, 0);
        HeroOverlay.Children.Add(_statusDecor);

        // One hat for both buttons: they share this spot and only one is visible.
        ConnectActions.HorizontalAlignment = HorizontalAlignment.Center;
        _connectHat = NewYearDecor.Hat(30, 20, 4, -18);
        _connectHat.HorizontalAlignment = HorizontalAlignment.Left;
        _connectHat.VerticalAlignment = VerticalAlignment.Top;
        ConnectActions.Children.Add(_connectHat);

        _bell = new AnnouncementsBell(App.Announcements);
        _bell.View.HorizontalAlignment = HorizontalAlignment.Left;
        _bell.View.VerticalAlignment = VerticalAlignment.Top;
        // No negative top margin: the slot of this overlay clips whatever hangs above it, which squashed the button.
        _bell.View.Margin = new Thickness(-8, 0, 0, 0);
        HeroOverlay.Children.Add(_bell.View);

        ApplyNewYear();
    }

    private void ApplyNewYear()
    {
        var visibility = NewYearTheme.IsActive ? Visibility.Visible : Visibility.Collapsed;
        if (_statusDecor is not null)
            _statusDecor.Visibility = visibility;
        if (_connectHat is not null)
            _connectHat.Visibility = visibility;
        NewYearTheme.PaintPrimaryButton(ConnectButton, _usualConnectBrush);
    }

    /// <summary>Repaint the holiday decorations after the look was switched on or off.</summary>
    public void RefreshNewYear()
    {
        ApplyHomeCardTheme();
        ApplyTrafficColors();
        ApplyNewYear();
    }

    /// <summary>Called when the window comes back to the foreground or Home is shown.</summary>
    public void RefreshAnnouncements() => _bell?.Refresh();
}
