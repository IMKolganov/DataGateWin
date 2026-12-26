using DataGateWin.CrashReporting;
using DataGateWin.Localization;
using DataGateWin.Services.Auth;
using DataGateWin.Services.Ui;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace DataGateWin.Views;

/// <summary>Confirmed sign-out, shared by Settings and the account window. Disconnects the VPN first.</summary>
public static class LogoutFlow
{
    public static async Task RunAsync(XamlRoot xamlRoot, AuthStateStore authState)
    {
        try
        {
            var confirm = new ContentDialog
            {
                Title = Loc.T("Msg_LogoutTitle"),
                Content = Loc.T("Msg_LogoutConfirm"),
                PrimaryButtonText = Loc.T("Action_Yes"),
                CloseButtonText = Loc.T("Action_No"),
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = xamlRoot,
            };
            if (await confirm.ShowAsync() != ContentDialogResult.Primary)
                return;

            // Stay signed in if the VPN would keep running: the user needs the app to stop it.
            if (App.CurrentMainWindow is MainWindow main && !await main.DisconnectForLogoutAsync())
                throw new InvalidOperationException("StopSession incomplete");

            await App.Session.LogoutAsync(CancellationToken.None);
            authState.Clear();
            if (Application.Current is App app)
                app.ShowLogin(authState);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "LogoutFlow.Logout");
            try
            {
                await new ContentDialog
                {
                    Title = Loc.T("Msg_ErrorTitle"),
                    Content = Loc.T("Msg_LogoutFailedFmt", VpnUserFacingError.FromException(ex)),
                    CloseButtonText = Loc.T("Action_Ok"),
                    XamlRoot = xamlRoot,
                }.ShowAsync();
            }
            catch (Exception showEx)
            {
                CrashReporter.ReportNonFatal(showEx, "LogoutFlow.Dialog");
            }
        }
    }
}
