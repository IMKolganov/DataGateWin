using DataGateWin.Services.VpnServers;
using Xunit;

namespace DataGateWin.Tests;

public sealed class MapLabelLayoutTests
{
    private static MapLabel Label(double x, double y, int priority) => new(x, y, 100, 32, 36, priority);

    [Fact]
    public void DistantLabels_AllKeepTheirCaptions()
        => Assert.Equal(new[] { true, true }, MapLabelLayout.Expanded([Label(0, 0, 1), Label(200, 0, 1)], 1));

    [Fact]
    public void CollidingLabels_KeepTheCaptionOfTheMoreImportantOne()
        // 80 px apart: one wide label fits next to a compact one (66 px), two wide ones (100 px) do not.
        => Assert.Equal(new[] { false, true }, MapLabelLayout.Expanded([Label(0, 0, 1), Label(80, 0, 3)], 1));

    [Fact]
    public void ZoomingIn_BringsCaptionsBack()
        => Assert.Equal(new[] { true, true }, MapLabelLayout.Expanded([Label(0, 0, 1), Label(80, 0, 3)], 2));

    [Fact]
    public void LabelsAboveAndBelowTheSameSpot_BothKeepTheirCaptions()
        => Assert.Equal(new[] { true, true }, MapLabelLayout.Expanded(
            [new MapLabel(0, 0, 100, 32, 24, 3, -20), new MapLabel(0, 0, 100, 32, 24, 4, 20)], 1));

    [Fact]
    public void LabelsOnDifferentRows_DoNotCollide()
        => Assert.Equal(new[] { true, true }, MapLabelLayout.Expanded([Label(0, 0, 1), Label(0, 40, 1)], 1));
}
