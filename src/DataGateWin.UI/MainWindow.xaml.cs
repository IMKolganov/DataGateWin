using System.Net.Http;
using DataGateWin.Controllers;
using DataGateWin.CrashReporting;
using DataGateWin.Localization;
using DataGateWin.Pages;
using DataGateWin.Pages.Home;
using DataGateWin.Services.Auth;
using DataGateWin.Services.Identity;
using DataGateWin.Services.Profiles;
using DataGateWin.Services.Security;
using DataGateWin.Services.Support;
using DataGateWin.Services.Tray;
using DataGateWin.Services.Ui;
using DataGateWin.Views;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;

namespace DataGateWin;

public sealed partial class MainWindow : Window
{
    private readonly FreeTierAccessApiClient _freeTierAccessApi;
    private readonly HttpClient _authedApiHttp;
    private bool _isOnboardingDialogOpen;
    private DateTimeOffset _lastOnboardingCheckUtc = DateTimeOffset.MinValue;
    private readonly AuthStateStore _authState;
    private readonly HomeController _homeController = new();
    private HomePage? _homePage;
    private AccessPage? _accessPage;
    private ImportPage? _importPage;
    private StatisticsPage? _statisticsPage;
    private UIElement? _settingsContent;
    private readonly TorrentClientMonitor _torrentClientMonitor;

    public MainWindow(AuthStateStore authState, HttpClient authedApiHttp)
    {
        InitializeComponent();
        UiThemeBrushes.ApplyNeutralBackground(ShellRoot);
        AppIcon.TryAssignBrandMark(TitleBarBrandMark, decodePixelWidth: 40);
        UiThemeBrushes.ApplyCardBackground(UserAvatarBorder);
        WinUiLanguageService.ApplyFlowDirection(Content as FrameworkElement);
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        WindowChrome.ApplyDefault(this, width: 980, height: 620, minWidth: 900, minHeight: 560);

        NewYearSnow.Attach(ShellRoot, this);
        NewYearTheme.Changed += OnNewYearThemeChanged;
        Activated += OnActivated;

        _authState = authState;
        _authedApiHttp = authedApiHttp;
        _homeController.PromptOpenVpnAuthAsync = PromptOpenVpnAuthOnUiAsync;
        _freeTierAccessApi = new FreeTierAccessApiClient(authedApiHttp);
        _torrentClientMonitor = new TorrentClientMonitor(
            DispatcherQueue,
            () => Content is FrameworkElement fe ? fe.XamlRoot : null);

        ApplyNavLabels();
        UpdatePaneFooterLayout();
        WinUiLanguageService.LanguageChanged += OnLanguageChanged;
        Closed += (_, _) =>
        {
            WinUiLanguageService.LanguageChanged -= OnLanguageChanged;
            NewYearTheme.Changed -= OnNewYearThemeChanged;
            _torrentClientMonitor.Dispose();
            _homeController.Dispose();
        };

        DispatcherQueue.TryEnqueue(async () =>
        {
            _torrentClientMonitor.Start();
            NavigateTo("home");
            await ApplyUserPaneFooterAsync();
            UpdatePaneFooterLayout();
            await CheckAndShowFreeTierOnboardingIfNeededAsync(force: true);
        });
    }

    private void OnLanguageChanged(object? sender, EventArgs e)
        => DispatcherQueue.TryEnqueue(() =>
        {
            ApplyNavLabels();
            UpdatePaneFooterLayout();
            WinUiLanguageService.ApplyFlowDirection(Content as FrameworkElement);
            RefreshVisiblePageLanguage();
        });

    private void OnNewYearThemeChanged()
    {
        AppIcon.TryAssignBrandMark(TitleBarBrandMark, decodePixelWidth: 40);
        // Pages keep their decorations between visits, so repaint them now (after the app-wide colors changed).
        DispatcherQueue.TryEnqueue(() =>
        {
            _homePage?.RefreshNewYear();
            if (NavFrame.Content is SettingsPage settings)
                settings.ApplyOnShown();
        });
    }

    private void OnActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState != WindowActivationState.Deactivated && NavFrame.Content == _homePage)
            _homePage?.RefreshAnnouncements();
    }

    private void RefreshVisiblePageLanguage()
    {
        switch (NavFrame.Content)
        {
            case SettingsPage settings:
                settings.ApplyOnShown();
                break;
            case AccessPage access:
                access.ApplyLanguage();
                break;
            case ImportPage import:
                import.ApplyOnShown();
                break;
            case StatisticsPage stats:
                stats.ApplyOnShown();
                break;
        }
    }

    private void ApplyNavLabels()
    {
        Title = Loc.T("App_Title");
        AppTitleBar.Title = Loc.T("App_Title");
        NavHome.Content = Loc.T("Nav_Home");
        NavAccess.Content = Loc.T("Nav_Access");
        NavImport.Content = Loc.T("Nav_Import");
        NavStatistics.Content = Loc.T("Nav_Statistics");
        NavSettings.Content = Loc.T("Nav_Settings");
        TelegramRowText.Text = Loc.T("Nav_Telegram");
        ReportRowText.Text = Loc.T("Home_ReportIssue");
        ToolTipService.SetToolTip(TelegramRowButton, Loc.T("Telegram_SubscribeHint"));
        ToolTipService.SetToolTip(ReportRowButton, Loc.T("Home_ReportIssue"));
        ToolTipService.SetToolTip(UserProfileButton, Loc.T("Account_Title"));
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(UserProfileButton, Loc.T("Account_Title"));
    }

    // Re-layout when the animation starts: the Opened/Closed events arrive after it, visibly late.
    private void NavView_PaneOpening(NavigationView sender, object args)
        => UpdatePaneFooterLayout(expanded: true);

    private void NavView_PaneClosing(NavigationView sender, NavigationViewPaneClosingEventArgs args)
        => UpdatePaneFooterLayout(expanded: false);

    private void UpdatePaneFooterLayout() => UpdatePaneFooterLayout(NavView.IsPaneOpen);

    private void UpdatePaneFooterLayout(bool expanded)
    {
        TelegramRowText.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        ReportRowText.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        var rowAlign = expanded ? HorizontalAlignment.Left : HorizontalAlignment.Center;
        TelegramRowButton.HorizontalContentAlignment = rowAlign;
        ReportRowButton.HorizontalContentAlignment = rowAlign;
        UserIdentityPanel.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        UserAvatarBorder.HorizontalAlignment = expanded ? HorizontalAlignment.Left : HorizontalAlignment.Center;
        if (expanded)
            Grid.SetColumnSpan(UserAvatarBorder, 1);
        else
            Grid.SetColumnSpan(UserAvatarBorder, 2);
        PaneFooterRoot.Margin = expanded ? new Thickness(8, 4, 8, 8) : new Thickness(0, 4, 0, 8);
        // The footer sizes to its content; pin it to the compact pane so icons centre under the menu icons.
        PaneFooterRoot.Width = expanded ? double.NaN : NavView.CompactPaneLength;
        PaneFooterRoot.HorizontalAlignment = expanded ? HorizontalAlignment.Stretch : HorizontalAlignment.Left;
    }

    private async Task ApplyUserPaneFooterAsync()
    {
        void ShowUserAvatarFallback()
        {
            UserAvatarBrush.ImageSource = null;
            UserAvatarInitials.Visibility = Visibility.Visible;
        }

        var token = App.Session.Current?.Token;
        var displayName = AccountDisplay.TryResolveDisplayName(token) ?? Loc.T("Common_Unknown");
        UserDisplayName.Text = displayName;
        var email = JwtClaimReader.GetEmailFromBearerToken(token);
        UserEmail.Text = email ?? string.Empty;
        UserEmail.Visibility = string.IsNullOrWhiteSpace(email) ? Visibility.Collapsed : Visibility.Visible;
        UserAvatarInitials.Text = AccountDisplay.GetInitials(displayName);

        var picUrl = JwtClaimReader.GetProfileImageUrlFromBearerToken(token);
        if (string.IsNullOrWhiteSpace(picUrl))
        {
            ShowUserAvatarFallback();
            return;
        }

        var userId = JwtClaimReader.GetNumericUserIdFromBearerToken(token);

        try
        {
            var path = await UserAvatarCache.TryEnsureCachedPathAsync(picUrl, userId, CancellationToken.None)
                .ConfigureAwait(false);

            DispatcherQueue.TryEnqueue(() =>
            {
                try
                {
                    if (path is null)
                    {
                        ShowUserAvatarFallback();
                        return;
                    }

                    var bmp = UserAvatarCache.CreateBitmapFromFile(path);
                    if (bmp is null || !UiSafeImage.TryAssignBrush(UserAvatarBrush, bmp, "MainWindow.ApplyUserPaneFooter.ApplyImage"))
                    {
                        ShowUserAvatarFallback();
                        return;
                    }

                    UserAvatarInitials.Visibility = Visibility.Collapsed;
                }
                catch (Exception ex)
                {
                    CrashReporter.ReportNonFatal(ex, "MainWindow.ApplyUserPaneFooter.ApplyImage");
                    ShowUserAvatarFallback();
                }
            });
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "MainWindow.ApplyUserPaneFooter");
            DispatcherQueue.TryEnqueue(ShowUserAvatarFallback);
        }
    }

    private void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is NavigationViewItem item)
            NavigateTo(item.Tag?.ToString());
    }

    public void NavigateToHome()
    {
        if (!ReferenceEquals(NavView.SelectedItem, NavHome))
            NavHome.IsSelected = true;
        else
            NavigateTo("home");
    }

    private async Task<OpenVpnAuthCredentials?> PromptOpenVpnAuthOnUiAsync(OpenVpnAuthRequirement requirement)
    {
        var tcs = new TaskCompletionSource<OpenVpnAuthCredentials?>();
        if (!DispatcherQueue.TryEnqueue(async () =>
            {
                try
                {
                    AppWindow.Show();
                    Activate();
                    NavigateToHome();
                    var root = (Content as FrameworkElement)?.XamlRoot;
                    if (root is null)
                    {
                        tcs.TrySetResult(null);
                        return;
                    }

                    tcs.TrySetResult(await OpenVpnAuthDialog.ShowAsync(root, requirement));
                }
                catch (Exception ex)
                {
                    CrashReporter.ReportNonFatal(ex, "MainWindow.PromptOpenVpnAuth");
                    tcs.TrySetResult(null);
                }
            }))
        {
            tcs.TrySetResult(null);
        }

        return await tcs.Task.ConfigureAwait(false);
    }

    private void NavigateTo(string? tag)
    {
        // Architecture: every nav target is built through SafeUiContent. Managed failures
        // become a visible error panel — never silent return and never an uncaught path
        // that leaves the shell looking "broken" with no explanation.
        var key = tag ?? "home";
        try
        {
            switch (key)
            {
                case "access":
                    NavFrame.Content = SafeUiContent.Create(() =>
                    {
                        _accessPage ??= new AccessPage();
                        return _accessPage;
                    }, "AccessPage");
                    _accessPage?.RefreshOnShown();
                    break;
                case "import":
                    NavFrame.Content = SafeUiContent.Create(() =>
                    {
                        _importPage ??= new ImportPage(_homeController);
                        return _importPage;
                    }, "ImportPage");
                    _importPage?.ApplyOnShown();
                    break;
                case "statistics":
                    NavFrame.Content = SafeUiContent.Create(() =>
                    {
                        _statisticsPage ??= new StatisticsPage(_authedApiHttp, App.Session);
                        return _statisticsPage;
                    }, "StatisticsPage");
                    _statisticsPage?.ApplyOnShown();
                    break;
                case "settings":
                    NavFrame.Content = SafeUiContent.Create(() =>
                    {
                        _settingsContent ??= SettingsPage.Create(authState: _authState);
                        return _settingsContent;
                    }, "SettingsPage");
                    if (_settingsContent is SettingsPage settings)
                        settings.ApplyOnShown();
                    break;
                default:
                    key = "home";
                    NavFrame.Content = SafeUiContent.Create(() =>
                    {
                        _homePage ??= new HomePage(_homeController);
                        return _homePage;
                    }, "HomePage");
                    if (_homePage is not null)
                        _ = _homePage.RefreshOnShownAsync();
                    break;
            }
        }
        catch (Exception ex)
        {
            NavFrame.Content = UiErrorPanel.FromException("MainWindow.NavigateTo:" + key, ex);
            return;
        }

        UiCompact.Attach(NavFrame.Content as FrameworkElement);

        if (key is "home" or "access")
            _ = CheckAndShowFreeTierOnboardingIfNeededAsync(force: false);
    }

    private async Task CheckAndShowFreeTierOnboardingIfNeededAsync(bool force)
    {
        if (_isOnboardingDialogOpen)
            return;

        // Android parity: Admin / paid plans never see Telegram compliance UX.
        var token = App.Session.Current?.Token;
        if (FreeTierOnboardingPolicy.ShouldSkipClientChecks(
                isAdmin: JwtClaimReader.IsAdmin(token),
                knownPlanName: null))
            return;

        if (!force && !FreeTierOnboardingPolicy.ShouldRefreshOnPoll(_lastOnboardingCheckUtc, DateTimeOffset.UtcNow))
            return;

        _lastOnboardingCheckUtc = DateTimeOffset.UtcNow;

        try
        {
            var resp = await _freeTierAccessApi.GetStatusAsync(CancellationToken.None);
            var status = resp.Data;
            if (!FreeTierOnboardingPolicy.ShouldShow(status) || status == null)
                return;

            _isOnboardingDialogOpen = true;
            if (Content is FrameworkElement fe && fe.XamlRoot is not null)
            {
                var wnd = new FreeTierOnboardingWindow(_freeTierAccessApi, status);
                await wnd.ShowAsync(fe.XamlRoot);
                App.ScheduleUpdateCheck();
            }
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "MainWindow.CheckFreeTierOnboarding");
        }
        finally
        {
            _isOnboardingDialogOpen = false;
        }
    }

    private async void ReportIssue_OnClick(object sender, RoutedEventArgs e)
    {
        if (Content is FrameworkElement fe)
            await new ReportIssueDialog().ShowAsync(fe.XamlRoot);
    }

    private async void UserProfile_OnClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (Content is not FrameworkElement fe || fe.XamlRoot is null)
                return;
            switch (await new AccountDialog().ShowAsync(
                fe.XamlRoot, fe.ActualTheme, UserAvatarBrush.ImageSource, UserAvatarInitials.Text))
            {
                case AccountAction.ReportProblem:
                    await new ReportIssueDialog().ShowAsync(fe.XamlRoot);
                    break;
                case AccountAction.Logout:
                    await LogoutFlow.RunAsync(fe.XamlRoot, _authState);
                    break;
            }
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "MainWindow.AccountDialog");
        }
    }

    public Task<bool> DisconnectForLogoutAsync() => _homeController.DisconnectForLogoutAsync();

    private void TelegramChannel_OnClick(object sender, RoutedEventArgs e)
        => TelegramChannel.OpenPublicChannel();

    /// <summary>Tray: balloons + enable/disable Connect/Disconnect.</summary>
    public void BindTray(TrayService tray)
    {
        _homeController.UiStateChanged += tray.OnVpnUiState;
        tray.OnVpnUiState(_homeController.LastUiState, _homeController.LastStatusText);
    }

    /// <summary>Tray menu: connect using last Home auto/manual preference.</summary>
    public void RequestConnectFromTray()
    {
        DispatcherQueue.TryEnqueue(async () =>
        {
            try
            {
                var importedId = App.Settings.HomeVpnImportedProfileId;
                if (importedId is Guid profileId && profileId != Guid.Empty)
                {
                    var profile = _homeController.ListImportedProfiles().FirstOrDefault(p => p.Id == profileId);
                    if (profile is null
                        || (profile.Protocol == ImportedVpnProtocol.OpenVpn
                            && OpenVpnAuthDetector.ForConnect(profile).NeedsPrompt))
                    {
                        AppWindow.Show();
                        Activate();
                        NavigateToHome();
                        return;
                    }

                    var okImported = await _homeController.ConnectImportedProfileAsync(profileId).ConfigureAwait(true);
                    if (!okImported)
                    {
                        AppWindow.Show();
                        Activate();
                        NavigateToHome();
                    }

                    return;
                }

                var auto = App.Settings.HomeVpnAutoPickServer;
                int? manualId = auto ? null : App.Settings.HomeVpnManualServerId;
                if (!auto && (manualId is null or <= 0))
                {
                    AppWindow.Show();
                    Activate();
                    NavigateToHome();
                    return;
                }

                var ok = await _homeController.ConnectAsync(auto, manualId).ConfigureAwait(true);
                if (!ok)
                {
                    AppWindow.Show();
                    Activate();
                    NavigateToHome();
                }
            }
            catch (Exception ex)
            {
                CrashReporter.ReportNonFatal(ex, "MainWindow.RequestConnectFromTray");
                AppWindow.Show();
                Activate();
                NavigateToHome();
            }
        });
    }

    /// <summary>Tray menu: disconnect active session.</summary>
    public void RequestDisconnectFromTray()
    {
        DispatcherQueue.TryEnqueue(async () =>
        {
            try
            {
                await _homeController.DisconnectAsync().ConfigureAwait(true);
            }
            catch (Exception ex)
            {
                CrashReporter.ReportNonFatal(ex, "MainWindow.RequestDisconnectFromTray");
                AppWindow.Show();
                Activate();
                NavigateTo("home");
            }
        });
    }
}
