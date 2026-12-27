using System.Net.Http;
using System.Reflection;
using DataGateWin.Configuration;
using DataGateWin.CrashReporting;
using DataGateWin.Localization;
using DataGateWin.Services.Auth;
using DataGateWin.Services.Logging;
using DataGateWin.Services.Ui;
using DataGateWin.Services.Update;
using DataGateWin.Views;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace DataGateWin.Pages;

/// <summary>
/// Settings UI is code-built (no page XAML / LoadComponent). Theme brushes come from
/// <see cref="UiThemeBrushes"/> — never ThemeResource markup, which FailFasts unpackaged WinUI.
/// </summary>
public sealed class SettingsPage : Page
{
    private readonly AuthStateStore _authState;
    private bool _suppressLanguageCombo;
    private bool _suppressIpListsToggle;
    private bool _suppressThemeToggle;
    private bool _languageHookAttached;

    private TextBlock _titleText = null!;
    private TextBlock _languageHeader = null!;
    private TextBlock _languageHint = null!;
    private ComboBox _languageCombo = null!;
    private TextBlock _appearanceHeader = null!;
    private TextBlock _appearanceHint = null!;
    private ToggleSwitch _themeToggle = null!;
    private ToggleSwitch _newYearToggle = null!;
    private TextBlock _newYearHint = null!;
    private Canvas? _logoutHat;
    private bool _suppressNewYearToggle;
    private TextBlock _ipListsHeader = null!;
    private TextBlock _ipListsHint = null!;
    private ToggleSwitch _ipListsMainToggle = null!;
    private TextBlock _ipListsConfigureButtonText = null!;
    private TextBlock _versionHeader = null!;
    private Button _checkUpdatesButton = null!;
    private int _versionRequest;
    private TextBlock _currentVersionText = null!;
    private TextBlock _latestVersionText = null!;
    private TextBlock _aboutButtonText = null!;
    private TextBlock _accountHeader = null!;
    private TextBlock _accountHint = null!;
    private TextBlock _logoutButtonText = null!;
    private TextBlock _logsHeader = null!;
    private TextBlock _logsHint = null!;
    private ToggleSwitch _logsToggle = null!;
    private TextBlock _logsRetentionLabel = null!;
    private ComboBox _logsRetentionCombo = null!;
    private TextBlock _logsLocationText = null!;
    private TextBlock _logsStatsText = null!;
    private TextBlock _logsOpenFolderText = null!;
    private TextBlock _logsOpenLatestText = null!;
    private bool _suppressLogsUi;

    private static readonly int[] LogRetentionChoices = [1, 3, 7, 14];

    public SettingsPage(AuthStateStore authState)
    {
        _authState = authState;
        try
        {
            Content = BuildContent();
            ApplyLocalizedChrome();

            _suppressThemeToggle = true;
            _themeToggle.IsOn = !string.Equals(App.Settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
            _suppressThemeToggle = false;

            LoadVersionInfo();
            WinUiLanguageService.LanguageChanged += OnUiLanguageChanged;
            _languageHookAttached = true;
            Loaded += SettingsPage_OnLoaded;
        }
        catch (Exception ex)
        {
            Content = UiErrorPanel.FromException("SettingsPage.Ctor", ex);
        }
    }

    /// <summary>Construct settings for <see cref="SafeUiContent"/> — never call from XAML LoadComponent.</summary>
    public static UIElement Create(AuthStateStore authState)
        => new SettingsPage(authState);

    private void OnUiLanguageChanged(object? sender, EventArgs e)
        => DispatcherQueue.TryEnqueue(ApplyOnShown);

    public void ApplyOnShown()
    {
        try
        {
            ApplyLocalizedChrome();
            PopulateLanguageComboSelection();
            LoadVersionInfo();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.ApplyOnShown");
        }
    }

    private void ApplyLocalizedChrome()
    {
        _checkUpdatesButton.Content = Loc.T("Settings_CheckUpdates");
        _titleText.Text = Loc.T("Settings_Title");
        _languageHeader.Text = Loc.T("Settings_Language");
        _languageHint.Text = Loc.T("Settings_LanguageHint");
        _appearanceHeader.Text = Loc.T("Settings_Appearance");
        _appearanceHint.Text = Loc.T("Settings_AppearanceHint");
        _themeToggle.Header = Loc.T("Settings_DarkMode");
        _newYearToggle.Header = Loc.T("Settings_NewYearTheme");
        _newYearHint.Text = Loc.T("Settings_NewYearThemeHint");
        _suppressNewYearToggle = true;
        _newYearToggle.IsOn = App.Settings.NewYearThemeEnabled;
        _suppressNewYearToggle = false;
        ApplyLogoutHat();
        _ipListsHeader.Text = Loc.T("Settings_IpLists");
        _ipListsHint.Text = Loc.T("Settings_IpLists_Subtitle");
        _ipListsMainToggle.Header = Loc.T("Settings_IpLists_Enable");
        _ipListsConfigureButtonText.Text = Loc.T("Settings_IpLists_Open");
        _versionHeader.Text = Loc.T("Settings_Application");
        _aboutButtonText.Text = Loc.T("Settings_About");
        _accountHeader.Text = Loc.T("Settings_Account");
        _accountHint.Text = Loc.T("Settings_AccountHint");
        _logoutButtonText.Text = Loc.T("Settings_Logout");
        _logsHeader.Text = Loc.T("Settings_Logs");
        _logsHint.Text = Loc.T("Settings_LogsHint");
        _logsToggle.Header = Loc.T("Settings_LogsEnable");
        _logsRetentionLabel.Text = Loc.T("Settings_LogsRetention");
        _logsOpenFolderText.Text = Loc.T("Settings_LogsOpenFolder");
        _logsOpenLatestText.Text = Loc.T("Settings_LogsOpenLatest");
        RefreshLogsUi();
    }

    private void RefreshLogsUi()
    {
        _suppressLogsUi = true;
        try
        {
            var s = App.Settings;
            _logsToggle.IsOn = s.FileLoggingEnabled;
            _logsRetentionCombo.IsEnabled = s.FileLoggingEnabled;

            // Fill once, then only relabel (same FailFast-safe rule as the language combo).
            if (_logsRetentionCombo.Items.Count == 0)
            {
                foreach (var d in LogRetentionChoices)
                    _logsRetentionCombo.Items.Add(new ComboBoxItem { Tag = d, Content = Loc.T("Settings_LogsRetentionDaysFmt", d) });
            }
            else
            {
                foreach (ComboBoxItem item in _logsRetentionCombo.Items)
                    if (item.Tag is int d)
                        item.Content = Loc.T("Settings_LogsRetentionDaysFmt", d);
            }

            var days = FileLogStore.ClampRetention(s.LogRetentionDays);
            var idx = Array.IndexOf(LogRetentionChoices, days);
            if (idx < 0)
            {
                _logsRetentionCombo.Items.Add(new ComboBoxItem { Tag = days, Content = Loc.T("Settings_LogsRetentionDaysFmt", days) });
                idx = _logsRetentionCombo.Items.Count - 1;
            }
            _logsRetentionCombo.SelectedIndex = idx;

            var info = FileLogStore.Default.GetInfo();
            _logsLocationText.Text = Loc.T("Settings_LogsLocationFmt", info.Directory);
            if (!s.FileLoggingEnabled && info.FileCount == 0)
                _logsStatsText.Text = Loc.T("Settings_LogsDisabled");
            else if (info.FileCount == 0)
                _logsStatsText.Text = Loc.T("Settings_LogsEmpty");
            else
                _logsStatsText.Text = Loc.T(
                    "Settings_LogsStatsFmt",
                    info.FileCount,
                    FormatBytes(info.TotalBytes),
                    info.OldestDay?.ToString("d") ?? "-",
                    info.NewestDay?.ToString("d") ?? "-");
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.RefreshLogsUi");
        }
        finally
        {
            _suppressLogsUi = false;
        }
    }

    private static string FormatBytes(long bytes)
        => bytes switch
        {
            < 1024 => $"{bytes} B",
            < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
            _ => $"{bytes / (1024.0 * 1024.0):0.#} MB",
        };

    private void LogsToggle_OnToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressLogsUi)
            return;
        try
        {
            App.Settings.FileLoggingEnabled = _logsToggle.IsOn;
            AppSettingsStore.SaveSafe(App.Settings);
            FileLogStore.Default.Configure(App.Settings.FileLoggingEnabled, App.Settings.LogRetentionDays);
            _logsRetentionCombo.IsEnabled = _logsToggle.IsOn;
            RefreshLogsUi();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.LogsToggle");
        }
    }

    private void LogsRetentionCombo_OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressLogsUi || _logsRetentionCombo.SelectedItem is not ComboBoxItem { Tag: int days })
            return;
        try
        {
            App.Settings.LogRetentionDays = FileLogStore.ClampRetention(days);
            AppSettingsStore.SaveSafe(App.Settings);
            FileLogStore.Default.Configure(App.Settings.FileLoggingEnabled, App.Settings.LogRetentionDays);
            RefreshLogsUi();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.LogsRetention");
        }
    }

    private void LogsOpenFolder_OnClick(object sender, RoutedEventArgs e)
        => OpenLogPath(null);

    private void LogsOpenLatest_OnClick(object sender, RoutedEventArgs e)
        => OpenLogPath(FileLogStore.Default.GetInfo().LatestFilePath);

    private void OpenLogPath(string? file)
    {
        try
        {
            var dir = FileLogStore.Default.Directory;
            System.IO.Directory.CreateDirectory(dir);
            var target = file is not null && System.IO.File.Exists(file) ? file : dir;
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(target) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.OpenLogs");
            _logsStatsText.Text = Loc.T("Settings_LogsOpenFailed");
        }
    }

    private void SettingsPage_OnLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!_languageHookAttached)
            {
                WinUiLanguageService.LanguageChanged += OnUiLanguageChanged;
                _languageHookAttached = true;
            }

            ApplyOnShown();
            ApplyIpListsToggleFromStore();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.OnLoaded");
        }
    }

    private void ApplyIpListsToggleFromStore()
    {
        _suppressIpListsToggle = true;
        try
        {
            _ipListsMainToggle.IsOn = IpListStore.LoadSettings().CidrListsEnabled;
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.ApplyIpListsToggle");
        }
        finally
        {
            _suppressIpListsToggle = false;
        }
    }

    private void IpListsMainToggle_OnToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressIpListsToggle)
            return;
        try
        {
            var s = IpListStore.LoadSettings();
            s.CidrListsEnabled = _ipListsMainToggle.IsOn;
            IpListStore.SaveSettings(s);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.IpListsToggle");
        }
    }

    private async void IpListsConfigure_OnClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var wnd = new IpListSettingsWindow();
            await wnd.ShowAsync();
            ApplyIpListsToggleFromStore();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.IpListsConfigure");
        }
    }

    private void PopulateLanguageComboSelection()
    {
        var pref = WinUiLanguageService.GetStoredLanguagePreference();
        _suppressLanguageCombo = true;
        try
        {
            // Never Items.Clear() while this ComboBox may still be inside SelectionChanged —
            // unpackaged WinUI FailFasts (0xC000027B / 0x80070490). Update labels in place.
            if (_languageCombo.Items.Count == 0)
            {
                _languageCombo.Items.Add(new ComboBoxItem
                {
                    Tag = WinUiLanguageService.SystemPreference,
                    Content = WinUiLanguageService.GetLanguageDisplayName(WinUiLanguageService.SystemPreference),
                });
                foreach (var code in WinUiLanguageService.GetLanguagePickerCodes())
                {
                    _languageCombo.Items.Add(new ComboBoxItem
                    {
                        Tag = code,
                        Content = WinUiLanguageService.GetLanguageDisplayName(code),
                    });
                }
            }
            else
            {
                foreach (ComboBoxItem item in _languageCombo.Items)
                {
                    if (item.Tag is string tag)
                        item.Content = WinUiLanguageService.GetLanguageDisplayName(tag);
                }
            }

            ComboBoxItem? match = null;
            foreach (ComboBoxItem item in _languageCombo.Items)
            {
                if (item.Tag is string t && string.Equals(t, pref, StringComparison.OrdinalIgnoreCase))
                {
                    match = item;
                    break;
                }
            }

            var selected = match ?? _languageCombo.Items[0] as ComboBoxItem;
            if (!ReferenceEquals(_languageCombo.SelectedItem, selected))
                _languageCombo.SelectedItem = selected;
        }
        finally
        {
            _suppressLanguageCombo = false;
        }
    }

    private void LanguageCombo_OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressLanguageCombo)
            return;
        if (_languageCombo.SelectedItem is not ComboBoxItem { Tag: string code })
            return;
        try
        {
            // Only persist + reload strings here. Do not rebuild this ComboBox / chrome until
            // LanguageChanged runs on a later dispatcher tick (see WinUiLanguageService.Apply).
            WinUiLanguageService.Apply(code, persist: true);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.LanguageChange");
            try
            {
                Content = UiErrorPanel.FromException("SettingsPage.LanguageChange", ex);
            }
            catch (Exception panelEx)
            {
                CrashReporter.ReportNonFatal(panelEx, "SettingsPage.LanguageChange.ErrorPanel");
            }
        }
    }

    private void LoadVersionInfo()
    {
        try
        {
            var version = AppUpdatePolicy.ResolveCurrentAppVersion(
                Assembly.GetExecutingAssembly().Location,
                Assembly.GetExecutingAssembly().GetName().Version,
                AppContext.BaseDirectory);
            _currentVersionText.Text = Loc.T("Settings_CurrentVersion") + " " +
                                       ReleaseVersionParser.FormatForDisplay(version);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.LoadVersionInfo");
            _currentVersionText.Text = Loc.T("Settings_CurrentVersion") + " " + Loc.T("Settings_UnknownVersion");
        }

        _ = LoadLatestVersionAsync();
    }

    private async Task LoadLatestVersionAsync()
    {
        var request = ++_versionRequest;
        string text;
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
            var checker = new GitHubUpdateChecker(http, "IMKolganov", "DataGateWin");
            var latest = await checker.TryGetLatestReleaseVersionForDisplayAsync(CancellationToken.None);
            text = latest is null
                ? Loc.T("Settings_LatestVersionUnavailable")
                : Loc.T("Settings_LatestVersion") + " " + latest;
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.LoadLatestVersion");
            text = Loc.T("Settings_LatestVersionUnavailable");
        }

        DispatcherQueue.TryEnqueue(() =>
        {
            try { if (request == _versionRequest) _latestVersionText.Text = text; }
            catch (Exception ex) { CrashReporter.ReportNonFatal(ex, "SettingsPage.LatestVersionUi"); }
        });
    }

    private void ApplyLogoutHat()
    {
        if (_logoutHat is not null)
            _logoutHat.Visibility = NewYearTheme.IsActive ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void NewYearToggle_OnToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressNewYearToggle)
            return;

        try
        {
            var enabled = _newYearToggle.IsOn;
            NewYearTheme.SetEnabled(enabled);
            ApplyLogoutHat();
            // Out of season nothing disappears, so there is nothing to grumble about.
            if (!enabled && NewYearSeason.IsSeason(DateTime.Now.Month))
                await ShowNewYearGrumpAsync();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.NewYearToggle");
        }
    }

    private async Task ShowNewYearGrumpAsync()
    {
        var content = new StackPanel { Spacing = 12 };
        content.Children.Add(NewYearDecor.Grump());
        content.Children.Add(new TextBlock
        {
            Text = Loc.T("NewYear_OffText"),
            TextAlignment = TextAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
        });
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            RequestedTheme = ActualTheme,
            Title = Loc.T("NewYear_OffTitle"),
            Content = content,
            PrimaryButtonText = Loc.T("NewYear_OffRestore"),
            CloseButtonText = Loc.T("NewYear_OffKeep"),
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
            _newYearToggle.IsOn = true;
    }

    private void ThemeToggle_OnToggled(object sender, RoutedEventArgs e)
    {
        if (_suppressThemeToggle)
            return;

        try
        {
            var dark = _themeToggle.IsOn;
            App.Settings.Theme = dark ? "Dark" : "Light";
            AppSettingsStore.SaveSafe(App.Settings);
            App.ApplyElementTheme(dark ? ElementTheme.Dark : ElementTheme.Light);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.ThemeToggle");
        }
    }

    private async void LogoutButton_OnClick(object sender, RoutedEventArgs e)
    {
        if (XamlRoot is not null)
            await LogoutFlow.RunAsync(XamlRoot, _authState);
    }

    private async void AboutButton_OnClick(object sender, RoutedEventArgs e)
    {
        if (XamlRoot is null)
            return;
        try
        {
            await new AboutDialog().ShowAsync(XamlRoot);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "SettingsPage.About");
        }
    }

    private UIElement BuildContent()
    {
        _titleText = new TextBlock { FontSize = 18, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _languageHeader = new TextBlock { FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _languageHint = new TextBlock { FontSize = 12, Opacity = 0.7, TextWrapping = TextWrapping.Wrap };
        _languageCombo = new ComboBox { MinWidth = 280 };
        _languageCombo.SelectionChanged += LanguageCombo_OnSelectionChanged;

        _appearanceHeader = new TextBlock { FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _appearanceHint = new TextBlock { FontSize = 12, Opacity = 0.7, TextWrapping = TextWrapping.Wrap };
        _themeToggle = new ToggleSwitch();
        _themeToggle.Toggled += ThemeToggle_OnToggled;

        _newYearToggle = new ToggleSwitch();
        _newYearToggle.Toggled += NewYearToggle_OnToggled;
        _newYearHint = new TextBlock { FontSize = 12, Opacity = 0.7, TextWrapping = TextWrapping.Wrap };

        _ipListsHeader = new TextBlock { FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _ipListsHint = new TextBlock { FontSize = 12, Opacity = 0.7, TextWrapping = TextWrapping.Wrap };
        _ipListsMainToggle = new ToggleSwitch();
        _ipListsMainToggle.Toggled += IpListsMainToggle_OnToggled;
        _ipListsConfigureButtonText = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        var ipListsBtn = new Button();
        ipListsBtn.Content = Row(IconButtonContent.Settings, _ipListsConfigureButtonText, 14);
        ipListsBtn.Click += IpListsConfigure_OnClick;

        _versionHeader = new TextBlock { FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _currentVersionText = new TextBlock();
        _latestVersionText = new TextBlock { Opacity = 0.75 };
        _checkUpdatesButton = new Button { Content = Loc.T("Settings_CheckUpdates") };
        _checkUpdatesButton.Click += async (_, _) =>
        {
            ++_versionRequest;
            _checkUpdatesButton.IsEnabled = false;
            _latestVersionText.Text = Loc.T("Settings_CheckingUpdates");
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
                var checker = new GitHubUpdateChecker(http, "IMKolganov", "DataGateWin", new WinUiUpdatePrompter());
                var result = await checker.CheckForUpdateAsync(CancellationToken.None, manual: true);
                _latestVersionText.Text = result.Status switch
                {
                    UpdateCheckStatus.UpToDate => Loc.T("Settings_UpToDate"),
                    UpdateCheckStatus.UpdateAvailable => Loc.T("Settings_LatestVersion") + " " + ReleaseVersionParser.FormatForDisplay(result.LatestVersion!),
                    UpdateCheckStatus.Busy => Loc.T("Settings_UpdateCheckBusy"),
                    _ => Loc.T("Settings_LatestVersionUnavailable")
                };
            }
            finally { _checkUpdatesButton.IsEnabled = true; }
        };
        _aboutButtonText = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        var aboutBtn = new Button();
        aboutBtn.Content = Row(IconButtonContent.Info, _aboutButtonText, 14);
        aboutBtn.Click += AboutButton_OnClick;

        _accountHeader = new TextBlock { FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _accountHint = new TextBlock { FontSize = 12, Opacity = 0.7, TextWrapping = TextWrapping.Wrap };
        _logoutButtonText = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        var logoutBtn = new Button();
        logoutBtn.Content = Row(IconButtonContent.SignOut, _logoutButtonText, 14);
        logoutBtn.Click += LogoutButton_OnClick;

        _logsHeader = new TextBlock { FontSize = 14, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _logsHint = new TextBlock { FontSize = 12, Opacity = 0.7, TextWrapping = TextWrapping.Wrap };
        _logsToggle = new ToggleSwitch();
        _logsToggle.Toggled += LogsToggle_OnToggled;
        _logsRetentionLabel = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        _logsRetentionCombo = new ComboBox { MinWidth = 140 };
        _logsRetentionCombo.SelectionChanged += LogsRetentionCombo_OnSelectionChanged;
        var retentionRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
        retentionRow.Children.Add(_logsRetentionLabel);
        retentionRow.Children.Add(_logsRetentionCombo);
        _logsLocationText = new TextBlock { FontSize = 12, Opacity = 0.8, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
        _logsStatsText = new TextBlock { FontSize = 12, Opacity = 0.8, TextWrapping = TextWrapping.Wrap };
        _logsOpenFolderText = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        _logsOpenLatestText = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        var logsFolderBtn = new Button { Content = Row(IconButtonContent.Info, _logsOpenFolderText, 14) };
        logsFolderBtn.Click += LogsOpenFolder_OnClick;
        var logsLatestBtn = new Button { Content = Row(IconButtonContent.Info, _logsOpenLatestText, 14) };
        logsLatestBtn.Click += LogsOpenLatest_OnClick;
        var logsButtons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        logsButtons.Children.Add(logsFolderBtn);
        logsButtons.Children.Add(logsLatestBtn);

        var root = new StackPanel { Margin = new Thickness(32, 24, 32, 32), Spacing = 20, HorizontalAlignment = HorizontalAlignment.Stretch };
        root.Children.Add(Row("\uF6AA", _titleText, 20));
        root.Children.Add(Card(
            Row("\uF834", _languageHeader, 18),
            _languageHint,
            _languageCombo));
        root.Children.Add(Card(
            Row("\uF2F6", _appearanceHeader, 18),
            _appearanceHint,
            _themeToggle,
            _newYearToggle,
            _newYearHint));
        root.Children.Add(Card(
            Row("\uF45B", _ipListsHeader, 18),
            _ipListsHint,
            _ipListsMainToggle,
            ipListsBtn));
        root.Children.Add(Card(
            Row("\uF4EE", _logsHeader, 18),
            _logsHint,
            _logsToggle,
            retentionRow,
            _logsStatsText,
            _logsLocationText,
            logsButtons));
        root.Children.Add(Card(
            Row("\uF4A4", _versionHeader, 18),
            _currentVersionText,
            _latestVersionText,
            _checkUpdatesButton,
            aboutBtn));
        root.Children.Add(Card(
            Row("\uF5BE", _accountHeader, 18),
            _accountHint,
            logoutBtn));

        var layout = new Grid { HorizontalAlignment = HorizontalAlignment.Stretch };
        layout.Children.Add(root);
        _logoutHat = NewYearDecor.AttachHat(logoutBtn);
        ApplyLogoutHat();
        return new ScrollViewer
        {
            Content = layout,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Top,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        };
    }

    private static Border Card(params UIElement[] children)
    {
        var panel = new StackPanel { Spacing = 10 };
        foreach (var child in children)
            panel.Children.Add(child);

        var card = new Border
        {
            Padding = new Thickness(20),
            CornerRadius = new CornerRadius(12),
            Child = panel,
        };
        UiThemeBrushes.ApplyCardBackground(card);
        return card;
    }

    private static StackPanel Row(string glyph, FrameworkElement label, double iconSize)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        row.Children.Add(new FontIcon
        {
            FontFamily = IconButtonContent.IconFont,
            Glyph = glyph,
            FontSize = iconSize,
            VerticalAlignment = VerticalAlignment.Center,
        });
        label.VerticalAlignment = VerticalAlignment.Center;
        row.Children.Add(label);
        return row;
    }
}
