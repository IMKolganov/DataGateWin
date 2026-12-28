using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace DataGateWin.Services.Ui;

/// <summary>
/// App-wide holiday colors for what is not painted by hand: dialogs, toggles, links and every other
/// control that takes the system accent. One dictionary is merged last while the look is on and removed
/// when it is off, so the framework defaults come back untouched.
/// </summary>
internal static class NewYearResources
{
    private static ResourceDictionary? _merged;

    /// <summary>Puts the holiday dictionary in place or takes it out, following <see cref="NewYearTheme.IsActive"/>.</summary>
    public static void Apply()
    {
        var resources = Application.Current?.Resources;
        if (resources is null)
            return;

        if (_merged is not null)
        {
            resources.MergedDictionaries.Remove(_merged);
            _merged = null;
        }

        if (!NewYearTheme.IsActive)
            return;

        _merged = Build();
        resources.MergedDictionaries.Add(_merged);
    }

    private static ResourceDictionary Build()
    {
        var dictionary = new ResourceDictionary
        {
            // The accent every control derives its brushes from; light shades are used on the dark theme.
            ["SystemAccentColor"] = Rgb(0x12, 0x68, 0x3F),
            ["SystemAccentColorDark1"] = Rgb(0x0D, 0x4F, 0x30),
            ["SystemAccentColorDark2"] = Rgb(0x0A, 0x3C, 0x24),
            ["SystemAccentColorDark3"] = Rgb(0x07, 0x29, 0x18),
            ["SystemAccentColorLight1"] = Rgb(0x1A, 0x7F, 0x4F),
            ["SystemAccentColorLight2"] = Rgb(0x2E, 0x9A, 0x63),
            ["SystemAccentColorLight3"] = Rgb(0x8A, 0xD7, 0xAC),
        };

        dictionary.ThemeDictionaries["Dark"] = Theme(ElementTheme.Dark,
            accent: Rgb(0x2E, 0x9A, 0x63), accentSecondary: Rgb(0x26, 0x86, 0x55), accentTertiary: Rgb(0x1A, 0x7F, 0x4F));
        dictionary.ThemeDictionaries["Light"] = Theme(ElementTheme.Light,
            accent: Rgb(0x12, 0x68, 0x3F), accentSecondary: Rgb(0x1A, 0x7F, 0x4F), accentTertiary: Rgb(0x0D, 0x4F, 0x30));
        return dictionary;
    }

    private static ResourceDictionary Theme(ElementTheme theme, Color accent, Color accentSecondary, Color accentTertiary) => new()
    {
        ["AccentFillColorDefaultBrush"] = new SolidColorBrush(accent),
        ["AccentFillColorSecondaryBrush"] = new SolidColorBrush(accentSecondary),
        ["AccentFillColorTertiaryBrush"] = new SolidColorBrush(accentTertiary),
        ["ContentDialogBackground"] = new SolidColorBrush(NewYearTheme.Card(theme)),
        ["ContentDialogBorderBrush"] = new SolidColorBrush(NewYearTheme.Stroke(theme)),
        ["ContentDialogSeparatorBorderBrush"] = new SolidColorBrush(NewYearTheme.Stroke(theme)),
        ["ContentDialogTopOverlay"] = new SolidColorBrush(NewYearTheme.Background(theme)),
    };

    private static Color Rgb(byte r, byte g, byte b) => ColorHelper.FromArgb(255, r, g, b);
}
