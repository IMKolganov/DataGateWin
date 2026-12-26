using DataGateWin.Services.Ui;
using DataGateWin.Services.VpnServers;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;

namespace DataGateWin.Pages.Home;

public sealed partial class HomePage
{
    private const double MapPillHeight = 24;
    private const double MapPillGap = 4;
    private const double MapAnchorSize = 8;
    private const double MapPillMarkerHeight = MapPillHeight + MapPillGap + MapAnchorSize;
    private const double MapPillCompactWidth = 32;

    private sealed record MapPill(MapLabel Label, Border Pill, TextBlock Text, StackPanel People);

    /// <summary>
    /// Turns a button into a "flag + caption [+ people]" label above (or below) the location, with a dot on the exact spot.
    /// The dot is the scale origin, so it stays on its coordinates at every zoom.
    /// </summary>
    private void StyleMapPill(
        Button button, string country, string caption, (double X, double Y) point,
        Windows.UI.Color color, bool highlighted, int priority, bool online = true, bool connected = false, int? clients = null,
        bool below = false)
    {
        var light = ActualTheme == ElementTheme.Light;
        // The connected location is filled solid; the others only take their status color.
        var foreground = new SolidColorBrush(light && !connected ? Microsoft.UI.Colors.Black : Microsoft.UI.Colors.White);
        var status = new SolidColorBrush(
            connected ? Microsoft.UI.Colors.White
            : online ? (light ? Microsoft.UI.Colors.ForestGreen : Microsoft.UI.Colors.LimeGreen)
            : Microsoft.UI.Colors.IndianRed);
        var background = connected ? Microsoft.UI.Colors.SeaGreen
            : light ? Microsoft.UI.Colors.White
            : Microsoft.UI.ColorHelper.FromArgb(255, 24, 24, 24);

        FrameworkElement flag = new TextBlock
        {
            Text = country.Length == 2 ? country : "?",
            FontSize = 11,
            Foreground = foreground,
            VerticalAlignment = VerticalAlignment.Center,
        };
        if (country.Length == 2 && ServerNameUi.TryGetFlagImage($"{country} flag") is { } source)
        {
            var image = new Image { Width = 18, Height = 13.5, VerticalAlignment = VerticalAlignment.Center };
            if (UiSafeImage.TryAssign(image, source, "HomePage.StyleMapPill"))
                flag = image;
        }

        var text = new TextBlock
        {
            Text = caption,
            FontSize = 12,
            Foreground = foreground,
            MaxWidth = 150,
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center,
        };
        text.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));

        // People currently connected to the servers of this location, in the online/offline color.
        var people = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 3 };
        people.Children.Add(new FontIcon
        {
            Glyph = "\uE716",
            FontFamily = new FontFamily("Segoe Fluent Icons,Segoe MDL2 Assets"),
            FontSize = 12,
            Foreground = status,
            VerticalAlignment = VerticalAlignment.Center,
        });
        var count = new TextBlock
        {
            Text = clients?.ToString(System.Globalization.CultureInfo.CurrentCulture) ?? "",
            FontSize = 12,
            Foreground = status,
            VerticalAlignment = VerticalAlignment.Center,
        };
        count.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
        people.Children.Add(count);

        var row = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            HorizontalAlignment = HorizontalAlignment.Center,
        };
        row.Children.Add(flag);
        row.Children.Add(text);
        if (clients.HasValue)
            row.Children.Add(people);

        var pill = new Border
        {
            Height = MapPillHeight,
            CornerRadius = new CornerRadius(MapPillHeight / 2),
            Background = new SolidColorBrush(background),
            BorderBrush = new SolidColorBrush(color),
            BorderThickness = new Thickness(highlighted ? 2.5 : 1.5),
            Child = row,
        };
        var content = new StackPanel { Spacing = MapPillGap };
        var anchor = new Microsoft.UI.Xaml.Shapes.Ellipse
        {
            Width = MapAnchorSize,
            Height = MapAnchorSize,
            Fill = new SolidColorBrush(color),
            HorizontalAlignment = HorizontalAlignment.Center,
        };
        content.Children.Add(below ? anchor : pill);
        content.Children.Add(below ? pill : anchor);

        // Draw everything as content, so Button's hover/pressed states cannot repaint the status color.
        button.Content = content;
        button.Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent);
        button.BorderThickness = new Thickness(0);
        foreach (var key in new[] { "ButtonBackgroundPointerOver", "ButtonBackgroundPressed" })
            button.Resources[key] = new SolidColorBrush(Microsoft.UI.Colors.Transparent);
        button.Height = MapPillMarkerHeight;
        button.MinWidth = button.MinHeight = 0;
        button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        button.VerticalContentAlignment = VerticalAlignment.Top;
        // Distance from the top of the button to the middle of the dot, which sits on the location.
        var anchorY = below ? MapAnchorSize / 2 : MapPillMarkerHeight - MapAnchorSize / 2;
        button.RenderTransformOrigin = new Point(0.5, anchorY / MapPillMarkerHeight);
        button.RenderTransform = new ScaleTransform();
        Canvas.SetTop(button, point.Y - anchorY);
        Canvas.SetZIndex(button, priority);

        // Border + side padding, flag, caption, then the people icon with its count; 6 px between them.
        var peopleWidth = clients.HasValue ? 6 + 12 + 3 + count.DesiredSize.Width : 0;
        var fullWidth = Math.Ceiling(18 + 6 + text.DesiredSize.Width + peopleWidth + 20);
        var pillCentre = below ? MapPillMarkerHeight - MapPillHeight / 2 - anchorY : MapPillHeight / 2 - anchorY;
        var label = new MapLabel(point.X, point.Y, fullWidth, MapPillCompactWidth, MapPillHeight, priority, pillCentre);
        button.Tag = new MapPill(label, pill, text, people);
        SetMapPillExpanded(button, true);
    }

    private static void SetMapPillExpanded(Button button, bool expanded)
    {
        if (button.Tag is not MapPill pill) return;
        var width = expanded ? pill.Label.FullWidth : pill.Label.CompactWidth;
        pill.Text.Visibility = pill.People.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        pill.Pill.Width = width;
        button.Width = width;
        Canvas.SetLeft(button, pill.Label.X - width / 2);
    }

    /// <summary>Shows captions only where they fit at the current zoom.</summary>
    private void LayoutMapPills(double pixelsPerUnit)
    {
        var pills = ServerMapMarkers.Children.OfType<Button>().Where(button => button.Tag is MapPill).ToList();
        var expanded = MapLabelLayout.Expanded(pills.Select(button => ((MapPill)button.Tag).Label).ToList(), pixelsPerUnit);
        for (var i = 0; i < pills.Count; i++)
            SetMapPillExpanded(pills[i], expanded[i]);
    }
}
