using System.Globalization;
using DataGateWin.CrashReporting;
using DataGateWin.Localization;
using DataGateWin.Services.Announcements;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace DataGateWin.Services.Ui;

/// <summary>
/// Bell with the number of unread announcements; it opens the list in a flyout. There is no push:
/// the list is refreshed when the host asks for it.
/// </summary>
internal sealed class AnnouncementsBell
{
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromMinutes(1);

    private readonly AnnouncementsCenter _center;
    private readonly InfoBadge _badge = new()
    {
        HorizontalAlignment = HorizontalAlignment.Right,
        VerticalAlignment = VerticalAlignment.Top,
        IsHitTestVisible = false,
        Visibility = Visibility.Collapsed,
    };
    private readonly StackPanel _list = new() { Spacing = 10, Width = 340 };
    private readonly Flyout _flyout;
    private DateTimeOffset _lastRefresh;
    private bool _open;

    /// <summary>What was read when the flyout opened; the rest stays highlighted while it is open.</summary>
    private int _seenBefore;

    /// <summary>The list already marked as read while the flyout is open.</summary>
    private IReadOnlyList<Announcement>? _marked;

    public AnnouncementsBell(AnnouncementsCenter center)
    {
        _center = center;
        _flyout = new Flyout
        {
            Content = new ScrollViewer { Content = _list, MaxHeight = 420 },
        };
        _flyout.Opening += Flyout_Opening;
        _flyout.Closed += (_, _) => _open = false;

        var button = new Button
        {
            // Bell outline from Segoe Fluent Icons, which ships with Windows.
            Content = new FontIcon { Glyph = "\uEA8F", FontSize = 18, FontFamily = new FontFamily("Segoe Fluent Icons,Segoe MDL2 Assets") },
            Width = 40,
            Height = 40,
            Padding = new Thickness(0),
            CornerRadius = new CornerRadius(20),
            Flyout = _flyout,
            // UiCompact squeezes every button to 28 px; this round 40 px one must keep its size.
            Tag = "hero",
        };
        Button = button;
        View = new Grid { Width = 44, Height = 44 };
        View.Children.Add(button);
        View.Children.Add(_badge);

        View.Loaded += (_, _) =>
        {
            _center.Changed -= OnCenterChanged;
            _center.Changed += OnCenterChanged;
            Render();
        };
        View.Unloaded += (_, _) => _center.Changed -= OnCenterChanged;
        ApplyLanguage();
    }

    public Grid View { get; }

    private Button Button { get; }

    public void ApplyLanguage()
    {
        var title = Loc.T("Announcements_Title");
        ToolTipService.SetToolTip(Button, title);
        AutomationProperties.SetName(Button, title);
        Render();
    }

    /// <summary>Reload unless that was done a moment ago.</summary>
    public async void Refresh()
    {
        if (DateTimeOffset.UtcNow - _lastRefresh < RefreshInterval)
            return;
        await RunAsync(() => _center.RefreshAsync(), "Refresh");
        _lastRefresh = DateTimeOffset.UtcNow;
    }

    private async void Flyout_Opening(object? sender, object e)
    {
        _open = true;
        _seenBefore = _center.State.LastSeenId;
        _marked = null;
        Render();
        await RunAsync(() => _center.RefreshAsync(), "Open");
    }

    private static async Task RunAsync(Func<Task> action, string where)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "AnnouncementsBell." + where);
        }
    }

    private void OnCenterChanged() => View.DispatcherQueue.TryEnqueue(Render);

    private void Render()
    {
        try
        {
            var state = _center.State;
            var unread = state.UnreadCount;
            _badge.Value = Math.Min(unread, 99);
            _badge.Visibility = unread > 0 ? Visibility.Visible : Visibility.Collapsed;

            _list.Children.Clear();
            _list.Children.Add(Text(Loc.T("Announcements_Title"), 18, semiBold: true));
            if (state.IsLoading)
                _list.Children.Add(new ProgressBar { IsIndeterminate = true });

            if (state.Error is not null)
            {
                _list.Children.Add(Text(Loc.T("Announcements_LoadFailed"), 13));
                var retry = new Button { Content = Loc.T("Announcements_Retry") };
                retry.Click += async (_, _) => await RunAsync(() => _center.RefreshAsync(), "Retry");
                _list.Children.Add(retry);
            }
            else if (state.Items.Count == 0 && !state.IsLoading)
            {
                _list.Children.Add(Text(Loc.T("Announcements_Empty"), 13));
            }

            foreach (var item in state.Items)
                _list.Children.Add(Entry(item, _open && item.IsRead != true && item.Id > _seenBefore));

            // Whatever is on screen is read, however it got there: already loaded, a reload or a retry.
            // A list that arrives after the flyout was closed stays unread.
            if (_open && !ReferenceEquals(_marked, state.Items))
            {
                _marked = state.Items;
                _ = RunAsync(() => _center.MarkAllSeenAsync(), "MarkSeen");
            }
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "AnnouncementsBell.Render");
        }
    }

    private static Border Entry(Announcement item, bool isNew)
    {
        var panel = new StackPanel { Spacing = 4 };
        var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        if (isNew)
            header.Children.Add(new InfoBadge { VerticalAlignment = VerticalAlignment.Center });
        if (item.Title.Length > 0)
            header.Children.Add(Text(item.Title, 14, semiBold: true, maxWidth: 290));
        panel.Children.Add(header);
        if (item.Message.Length > 0)
            panel.Children.Add(Text(item.Message, 13));
        if (DateTimeOffset.TryParse(item.CreatedAt, CultureInfo.InvariantCulture, DateTimeStyles.None, out var created))
        {
            var date = Text(created.ToLocalTime().ToString("g", CultureInfo.CurrentUICulture), 12);
            date.Opacity = 0.7;
            panel.Children.Add(date);
        }

        return new Border
        {
            Padding = new Thickness(12),
            CornerRadius = new CornerRadius(8),
            BorderThickness = new Thickness(1),
            BorderBrush = new SolidColorBrush(Windows.UI.Color.FromArgb(0x40, 0x80, 0x80, 0x80)),
            Background = new SolidColorBrush(Colors.Transparent),
            Child = panel,
        };
    }

    private static TextBlock Text(string text, double size, bool semiBold = false, double maxWidth = double.PositiveInfinity) => new()
    {
        Text = text,
        FontSize = size,
        MaxWidth = maxWidth,
        TextWrapping = TextWrapping.Wrap,
        IsTextSelectionEnabled = true,
        FontWeight = semiBold ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal,
    };
}
