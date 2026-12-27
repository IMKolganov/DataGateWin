namespace DataGateWin.Services.Ui;

/// <summary>When the holiday look may be shown (same months as the Android app).</summary>
public static class NewYearSeason
{
    /// <summary>True in December, January and February. <paramref name="month"/> is 1-12.</summary>
    public static bool IsSeason(int month) => month is 12 or 1 or 2;
}
