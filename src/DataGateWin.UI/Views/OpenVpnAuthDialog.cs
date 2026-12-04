using DataGateWin.Localization;
using DataGateWin.Services.Profiles;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace DataGateWin.Views;

internal static class OpenVpnAuthDialog
{
    public static async Task<(bool Proceed, OpenVpnAuthCredentials? Credentials)> TryPromptAsync(
        XamlRoot? xamlRoot,
        ImportedVpnProfile profile)
    {
        if (profile.Protocol != ImportedVpnProtocol.OpenVpn)
            return (true, null);

        var requirement = OpenVpnAuthDetector.ForConnect(profile);
        if (!requirement.NeedsPrompt)
            return (true, null);

        if (xamlRoot is null)
            return (false, null);

        var creds = await ShowAsync(xamlRoot, requirement);
        return (creds is not null, creds);
    }

    public static async Task<OpenVpnAuthCredentials?> ShowAsync(XamlRoot xamlRoot, OpenVpnAuthRequirement requirement)
    {
        var stack = new StackPanel { Spacing = 12, MinWidth = 320 };

        if (!string.IsNullOrWhiteSpace(requirement.ErrorMessage))
        {
            stack.Children.Add(new InfoBar
            {
                Severity = InfoBarSeverity.Error,
                IsClosable = false,
                IsOpen = true,
                Message = requirement.ErrorMessage,
            });
        }

        TextBox? userBox = null;
        PasswordBox? passBox = null;
        CheckBox? rememberBox = null;
        if (requirement.NeedUsernamePassword)
        {
            userBox = new TextBox
            {
                Header = Loc.T("Import_Auth_User"),
                Text = requirement.PrefillUsername ?? "",
                IsSpellCheckEnabled = false,
            };
            passBox = new PasswordBox
            {
                Header = Loc.T("Import_Auth_Password"),
                Password = requirement.PrefillPassword ?? "",
            };
            rememberBox = new CheckBox
            {
                Content = Loc.T("Import_Auth_RememberPassword"),
                IsChecked = requirement.PrefillRemember ?? requirement.HasSavedPassword,
            };
            var warning = new InfoBar
            {
                Severity = InfoBarSeverity.Warning,
                IsClosable = false,
                IsOpen = rememberBox.IsChecked == true,
                Message = Loc.T("Import_Auth_RememberWarning"),
            };
            rememberBox.Checked += (_, _) => warning.IsOpen = true;
            rememberBox.Unchecked += (_, _) => warning.IsOpen = false;
            stack.Children.Add(userBox);
            stack.Children.Add(passBox);
            stack.Children.Add(rememberBox);
            stack.Children.Add(warning);
        }

        var otpHeader = string.IsNullOrWhiteSpace(requirement.ChallengePrompt)
            ? Loc.T("Import_Auth_Otp")
            : requirement.ChallengePrompt;
        var hideOtp = requirement.NeedChallenge && !requirement.ChallengeEcho;
        TextBox? otpBox = null;
        PasswordBox? otpPassBox = null;
        if (requirement.NeedChallenge)
        {
            if (hideOtp)
            {
                otpPassBox = new PasswordBox { Header = otpHeader };
                stack.Children.Add(otpPassBox);
            }
            else
            {
                otpBox = new TextBox
                {
                    Header = otpHeader,
                    IsSpellCheckEnabled = false,
                    PlaceholderText = Loc.T("Import_Auth_OtpHint"),
                };
                stack.Children.Add(otpBox);
            }
        }

        string ReadOtp()
            => (otpPassBox?.Password ?? otpBox?.Text ?? "").Trim();

        var dialog = new ContentDialog
        {
            Title = Loc.T("Import_Auth_Title"),
            PrimaryButtonText = Loc.T("Import_Auth_Connect"),
            CloseButtonText = Loc.T("Login_Cancel"),
            DefaultButton = ContentDialogButton.Primary,
            Content = stack,
            XamlRoot = xamlRoot,
        };

        // Username + password already known: only the 2FA code is left, so focus it.
        var credsReady = !requirement.NeedUsernamePassword
            || (!string.IsNullOrWhiteSpace(userBox?.Text) && !string.IsNullOrEmpty(passBox?.Password));
        if (requirement.NeedChallenge && credsReady)
        {
            dialog.Opened += (_, _) =>
            {
                if (otpPassBox is not null)
                    otpPassBox.Focus(FocusState.Programmatic);
                else
                    otpBox?.Focus(FocusState.Programmatic);
            };
        }

        dialog.Closing += (_, e) =>
        {
            if (e.Result != ContentDialogResult.Primary)
                return;
            var user = userBox?.Text?.Trim() ?? "";
            var pass = passBox?.Password ?? "";
            var otp = ReadOtp();
            if (requirement.NeedUsernamePassword && (user.Length == 0 || pass.Length == 0))
                e.Cancel = true;
            else if (requirement.NeedChallenge && otp.Length == 0)
                e.Cancel = true;
        };

        var result = await dialog.ShowAsync();
        if (result != ContentDialogResult.Primary)
            return null;

        var user = userBox?.Text?.Trim() ?? "";
        var pass = passBox?.Password ?? "";
        var otp = ReadOtp();

        if (requirement.NeedUsernamePassword && (user.Length == 0 || pass.Length == 0))
            return null;

        if (requirement.NeedChallenge && otp.Length == 0)
            return null;

        return new OpenVpnAuthCredentials
        {
            Username = requirement.NeedUsernamePassword
                ? user
                : (requirement.PrefillUsername ?? user),
            Password = pass,
            Response = otp,
            DynamicChallengeCookie = requirement.DynamicChallengeCookie,
            RememberPassword = rememberBox is null ? null : rememberBox.IsChecked == true,
        };
    }
}
