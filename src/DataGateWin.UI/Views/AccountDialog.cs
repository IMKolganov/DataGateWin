using DataGateWin.CrashReporting;
using DataGateWin.Localization;
using DataGateWin.Services.Access;
using DataGateWin.Services.Auth;
using DataGateWin.Services.Identity;
using DataGateWin.Services.Update;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.ApplicationModel.DataTransfer;

namespace DataGateWin.Views;

public enum AccountAction
{
    None,
    ReportProblem,
    Logout,
}

/// <summary>What the app knows about the signed-in user. Never shows tokens.</summary>
public sealed class AccountDialog
{
    // Glyphs of the bundled (subset) Fluent icon font.
    private const string CopyGlyph = "";
    private const string EmailGlyph = "";
    private const string PlanGlyph = "";
    private const string PlanUntilGlyph = "\U000F0285";
    private const string RoleGlyph = "";
    private const string UserIdGlyph = "";
    private const string DeviceGlyph = "";
    private const string VersionGlyph = "";
    private const string ReportGlyph = "";
    private const string LogoutGlyph = "\U000F08E6";

    private const double Width = 400; // fits a 32-character device id
    private const double RowHeight = 30;
    private const double IdentityTextWidth = 260;

    /// <summary>One value; its elements are hidden while there is nothing to show.</summary>
    private sealed class Field
    {
        public required string Label { get; init; }
        public required TextBlock Value { get; init; }
        public List<FrameworkElement> Elements { get; } = new();
        public string? Text { get; set; }
    }

    private readonly List<Field> _fields = new();
    private readonly Grid _details = new() { ColumnSpacing = 10 };

    /// <returns>What the caller should open next.</returns>
    public async Task<AccountAction> ShowAsync(
        XamlRoot xamlRoot, ElementTheme theme, ImageSource? avatar, string initials)
    {
        var token = App.Session.Current?.Token;
        var close = CaptionCloseButton(Loc.T("Home_History_Close"));
        var header = CreateHeader(
            close,
            AccountDisplay.TryResolveDisplayName(token),
            JwtClaimReader.GetEmailFromBearerToken(token),
            avatar,
            initials);

        foreach (var width in new[] { GridLength.Auto, GridLength.Auto, new GridLength(1, GridUnitType.Star), GridLength.Auto })
            _details.ColumnDefinitions.Add(new ColumnDefinition { Width = width });
        var plan = AddRow(PlanGlyph, "Account_Plan", null, copyable: false);
        var planUntil = AddRow(PlanUntilGlyph, "Account_PlanUntil", null, copyable: false);
        AddRow(RoleGlyph, "Account_Role", JwtClaimReader.GetRoleFromBearerToken(token), copyable: false);
        AddRow(UserIdGlyph, "Account_UserId", JwtClaimReader.GetNumericUserIdFromBearerToken(token));
        AddRow(DeviceGlyph, "Account_DeviceId", Try(DeviceInfo.GetOrCreateDeviceId));
        AddRow(VersionGlyph, "Account_Version", Try(AppVersion));

        var copyAll = new HyperlinkButton
        {
            Content = IconText(CopyGlyph, Loc.T("Account_CopyAll")),
            Padding = new Thickness(0, 4, 0, 4),
        };
        copyAll.Click += (_, _) => Copy(string.Join(Environment.NewLine,
            _fields.Where(f => f.Text is not null).Select(f => $"{f.Label}: {f.Text}")));

        var report = ActionButton(ReportGlyph, Loc.T("Home_ReportIssue"));
        var logout = ActionButton(LogoutGlyph, Loc.T("Settings_Logout"));
        var danger = new SolidColorBrush(theme == ElementTheme.Light
            ? Microsoft.UI.Colors.Firebrick
            : Microsoft.UI.Colors.LightCoral);
        logout.Foreground = danger;
        foreach (var key in new[] { "ButtonForegroundPointerOver", "ButtonForegroundPressed" })
            logout.Resources[key] = danger;

        var actions = new Grid { ColumnSpacing = 8, Margin = new Thickness(0, 4, 0, 0) };
        actions.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        actions.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetColumn(logout, 1);
        actions.Children.Add(report);
        actions.Children.Add(logout);

        var panel = new StackPanel { Width = Width, Spacing = 10 };
        panel.Children.Add(header);
        panel.Children.Add(Divider());
        panel.Children.Add(_details);
        panel.Children.Add(copyAll);
        panel.Children.Add(Divider());
        panel.Children.Add(actions);

        // No title or button bar: the header says whose window this is, and its cross (or Esc) closes it.
        // No ScrollViewer either: the content fits the smallest window, and one only flashed scrollbars.
        var dialog = new ContentDialog
        {
            Content = panel,
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
        };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(dialog, Loc.T("Account_Title"));

        // Only one ContentDialog may be open, so the caller shows the next one after this closes.
        var action = AccountAction.None;
        void CloseWith(AccountAction next)
        {
            action = next;
            dialog.Hide();
        }
        close.Click += (_, _) => CloseWith(AccountAction.None);
        report.Click += (_, _) => CloseWith(AccountAction.ReportProblem);
        logout.Click += (_, _) => CloseWith(AccountAction.Logout);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var loading = LoadPlanAsync(plan, planUntil, cts.Token);
        await dialog.ShowAsync();
        cts.Cancel();
        await loading;
        return action;
    }

    private static async Task LoadPlanAsync(Field plan, Field until, CancellationToken ct)
    {
        Show(plan, true);
        plan.Value.Text = "…";
        try
        {
            var token = await App.Session.GetValidAccessTokenAsync(ct);
            var info = await new UserVpnAccessClient(App.AuthedApiHttp).FetchAsync(token, ct);
            Set(plan, info.PlanName);
            Set(until, info.EffectiveTo);
        }
        catch (Exception ex)
        {
            if (!ct.IsCancellationRequested)
                CrashReporter.ReportNonFatal(ex, "AccountDialog.LoadPlan");
            Set(plan, null);
            Set(until, null);
        }
    }

    private FrameworkElement CreateHeader(
        Button close, string? name, string? email, ImageSource? avatar, string initials)
    {
        var picture = new Grid { Width = 48, Height = 48, VerticalAlignment = VerticalAlignment.Center };
        if (avatar is null)
        {
            picture.Children.Add(new Ellipse { Fill = new SolidColorBrush(Microsoft.UI.Colors.Gray), Opacity = 0.35 });
            picture.Children.Add(new TextBlock
            {
                Text = initials,
                FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
            });
        }
        else
        {
            picture.Children.Add(new Ellipse
            {
                Fill = new ImageBrush { ImageSource = avatar, Stretch = Stretch.UniformToFill },
            });
        }

        var identity = new Grid
        {
            ColumnSpacing = 6,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Left,
        };
        identity.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        identity.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        AddIdentity(identity, "Account_Name", null, name, 18);
        AddIdentity(identity, "Home_ReportEmail", EmailGlyph, email, 13);

        var header = new Grid { ColumnSpacing = 12 };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(identity, 1);
        Grid.SetColumn(close, 2);
        header.Children.Add(picture);
        header.Children.Add(identity);
        header.Children.Add(close);
        return header;
    }

    private void AddIdentity(Grid identity, string labelKey, string? glyph, string? value, double fontSize)
    {
        var label = Loc.T(labelKey);
        // Long names and addresses take a second line; beyond that they are cut and shown in a tooltip.
        var text = new TextBlock
        {
            FontSize = fontSize,
            TextWrapping = TextWrapping.Wrap,
            MaxLines = 2,
            TextTrimming = TextTrimming.CharacterEllipsis,
            IsTextSelectionEnabled = true,
            VerticalAlignment = VerticalAlignment.Center,
            // The email line also holds its icon.
            MaxWidth = glyph is null ? IdentityTextWidth : IdentityTextWidth - 19,
        };
        if (!string.IsNullOrWhiteSpace(value))
            ToolTipService.SetToolTip(text, value.Trim());
        if (glyph is null)
            text.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
        FrameworkElement content = text;
        if (glyph is not null)
        {
            var line = new Grid { ColumnSpacing = 6, Opacity = 0.75 };
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Grid.SetColumn(text, 1);
            line.Children.Add(Icon(glyph, 13));
            line.Children.Add(text);
            content = line;
        }

        var row = identity.RowDefinitions.Count;
        identity.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var field = new Field { Label = label, Value = text };
        field.Elements.Add(content);
        field.Elements.Add(CopyButton(field));
        Grid.SetRow(content, row);
        Grid.SetRow(field.Elements[1], row);
        Grid.SetColumn(field.Elements[1], 1);
        identity.Children.Add(content);
        identity.Children.Add(field.Elements[1]);
        _fields.Add(field);
        Set(field, value);
    }

    private Field AddRow(string glyph, string labelKey, string? value, bool copyable = true)
    {
        var label = Loc.T(labelKey);
        var icon = Icon(glyph, 15);
        icon.Opacity = 0.7;
        var caption = new TextBlock { Text = label, Opacity = 0.7, VerticalAlignment = VerticalAlignment.Center };
        // Wraps rather than trims: translated captions can leave less room, and the value must stay whole.
        var text = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = true,
            VerticalAlignment = VerticalAlignment.Center,
        };
        var field = new Field { Label = label, Value = text };
        field.Elements.AddRange([icon, caption, text]);
        if (copyable)
            field.Elements.Add(CopyButton(field));

        // Rows are Auto-sized, so a hidden field leaves no gap.
        var row = _details.RowDefinitions.Count;
        _details.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (var column = 0; column < field.Elements.Count; column++)
        {
            var element = field.Elements[column];
            element.Margin = new Thickness(0, 1, 0, 1);
            Grid.SetRow(element, row);
            Grid.SetColumn(element, column);
            _details.Children.Add(element);
        }

        // Keeps rows without a copy button as tall as the others.
        var spacer = new Border { Height = RowHeight, Width = 0 };
        field.Elements.Add(spacer);
        Grid.SetRow(spacer, row);
        _details.Children.Add(spacer);

        _fields.Add(field);
        Set(field, value);
        return field;
    }

    private static Button CopyButton(Field field)
    {
        var button = IconButton(CopyGlyph, $"{Loc.T("Home_History_Copy")}: {field.Label}");
        button.Click += (_, _) => Copy(field.Text ?? "");
        return button;
    }

    private static Button IconButton(string glyph, string name)
    {
        var button = new Button
        {
            Content = Icon(glyph, 14),
            Width = 28,
            Height = 28,
            MinWidth = 0,
            Padding = new Thickness(0),
            Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent),
            BorderThickness = new Thickness(0),
        };
        ToolTipService.SetToolTip(button, name);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, name);
        return button;
    }

    /// <summary>Looks like the close button of the main window and sits in the dialog's corner.</summary>
    private static Button CaptionCloseButton(string name)
    {
        // ContentDialog pads its content; the negative margin takes the button back to the edge.
        var padding = Application.Current.Resources.TryGetValue("ContentDialogPadding", out var value)
                      && value is Thickness thickness
            ? thickness
            : new Thickness(24);
        var button = new Button
        {
            Content = new FontIcon
            {
                Glyph = "\uE8BB", // ChromeClose, the system caption glyph
                FontFamily = (FontFamily)Application.Current.Resources["SymbolThemeFontFamily"],
                FontSize = 10,
            },
            Width = 46,
            Height = 48, // matches the tall title bar
            MinWidth = 0,
            Padding = new Thickness(0),
            Margin = new Thickness(0, -padding.Top, -padding.Right, 0),
            VerticalAlignment = VerticalAlignment.Top,
            CornerRadius = new CornerRadius(0, 7, 0, 0),
            Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent),
            BorderThickness = new Thickness(0),
        };
        var red = Windows.UI.Color.FromArgb(0xFF, 0xC4, 0x2B, 0x1C);
        button.Resources["ButtonBackgroundPointerOver"] = new SolidColorBrush(red);
        button.Resources["ButtonBackgroundPressed"] = new SolidColorBrush(red) { Opacity = 0.9 };
        button.Resources["ButtonForegroundPointerOver"] = new SolidColorBrush(Microsoft.UI.Colors.White);
        button.Resources["ButtonForegroundPressed"] = new SolidColorBrush(Microsoft.UI.Colors.White);
        ToolTipService.SetToolTip(button, name);
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(button, name);
        return button;
    }

    private static Button ActionButton(string glyph, string text) => new()
    {
        Content = IconText(glyph, text),
        HorizontalAlignment = HorizontalAlignment.Stretch,
        VerticalAlignment = VerticalAlignment.Stretch,
    };

    private static StackPanel IconText(string glyph, string text)
    {
        var content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        content.Children.Add(Icon(glyph, 14));
        content.Children.Add(new TextBlock
        {
            Text = text,
            TextWrapping = TextWrapping.Wrap,
            MaxWidth = 150,
            VerticalAlignment = VerticalAlignment.Center,
        });
        return content;
    }

    private static FontIcon Icon(string glyph, double size) => new()
    {
        Glyph = glyph,
        FontFamily = (FontFamily)Application.Current.Resources["IconFont"],
        FontSize = size,
        VerticalAlignment = VerticalAlignment.Center,
    };

    private static Border Divider() => new()
    {
        Height = 1,
        Background = new SolidColorBrush(Microsoft.UI.Colors.Gray),
        Opacity = 0.3,
    };

    private static void Show(Field field, bool visible)
    {
        foreach (var element in field.Elements)
            element.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
    }

    private static void Set(Field field, string? value)
    {
        field.Text = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
        field.Value.Text = field.Text ?? "";
        Show(field, field.Text is not null);
    }

    private static void Copy(string text)
    {
        if (text.Length == 0) return;
        try
        {
            var data = new DataPackage();
            data.SetText(text);
            Clipboard.SetContent(data);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "AccountDialog.Copy");
        }
    }

    private static string AppVersion()
    {
        var assembly = System.Reflection.Assembly.GetExecutingAssembly();
        return ReleaseVersionParser.FormatForDisplay(AppUpdatePolicy.ResolveCurrentAppVersion(
            assembly.Location, assembly.GetName().Version, AppContext.BaseDirectory));
    }

    private static string? Try(Func<string> read)
    {
        try
        {
            return read();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "AccountDialog.Read");
            return null;
        }
    }
}
