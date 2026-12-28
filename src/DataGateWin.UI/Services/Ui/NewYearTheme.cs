using DataGateWin.Configuration;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace DataGateWin.Services.Ui;

/// <summary>
/// The holiday look: whether it is on and its palette. Fir green stays on "connect" actions so that
/// they never read as errors; holiday red and gold are for decoration.
/// </summary>
internal static class NewYearTheme
{
    public static readonly Color Fir = Rgb(0x12, 0x68, 0x3F);
    public static readonly Color FirHover = Rgb(0x1A, 0x7F, 0x4F);
    public static readonly Color FirPressed = Rgb(0x0D, 0x4F, 0x30);
    public static readonly Color Mint = Rgb(0x8A, 0xD7, 0xAC);
    public static readonly Color Red = Rgb(0xC6, 0x28, 0x33);
    public static readonly Color Gold = Rgb(0xD3, 0x9A, 0x14);

    private static readonly string[] AccentKeys =
        ["AccentButtonBackground", "AccentButtonBackgroundPointerOver", "AccentButtonBackgroundPressed"];

    private static readonly string[] AccentForegroundKeys =
        ["AccentButtonForeground", "AccentButtonForegroundPointerOver", "AccentButtonForegroundPressed"];

    public static bool IsActive =>
        App.Settings.NewYearThemeEnabled && NewYearSeason.IsSeason(DateTime.Now.Month);

    /// <summary>Raised on the UI thread after the user switches the setting.</summary>
    public static event Action? Changed;

    public static void SetEnabled(bool enabled)
    {
        App.Settings.NewYearThemeEnabled = enabled;
        AppSettingsStore.SaveSafe(App.Settings);
        Changed?.Invoke();
    }

    public static Color Background(ElementTheme theme)
        => theme == ElementTheme.Dark ? Rgb(0x0B, 0x14, 0x24) : Rgb(0xF4, 0xF9, 0xFB);

    public static Color Card(ElementTheme theme)
        => theme == ElementTheme.Dark ? Rgb(0x14, 0x1F, 0x32) : Rgb(0xFF, 0xFF, 0xFF);

    public static Color Stroke(ElementTheme theme)
        => theme == ElementTheme.Dark ? Rgb(0x3B, 0x47, 0x5A) : Rgb(0xBF, 0xC9, 0xC4);

    /// <summary>
    /// Green accent button while the holiday look is on. <paramref name="usual"/> is the button's own
    /// background outside the season; null leaves it to the accent style.
    /// </summary>
    public static void PaintPrimaryButton(Button button, Brush? usual = null)
    {
        if (IsActive)
        {
            button.Background = new SolidColorBrush(Fir);
            button.Foreground = new SolidColorBrush(Colors.White);
            Color[] states = [Fir, FirHover, FirPressed];
            for (var i = 0; i < AccentKeys.Length; i++)
            {
                button.Resources[AccentKeys[i]] = new SolidColorBrush(states[i]);
                button.Resources[AccentForegroundKeys[i]] = new SolidColorBrush(Colors.White);
            }

            return;
        }

        foreach (var key in AccentKeys.Concat(AccentForegroundKeys))
            button.Resources.Remove(key);

        if (usual is null)
        {
            button.ClearValue(Control.BackgroundProperty);
            button.ClearValue(Control.ForegroundProperty);
        }
        else
        {
            button.Background = usual;
        }
    }

    private static Color Rgb(byte r, byte g, byte b) => ColorHelper.FromArgb(255, r, g, b);
}
