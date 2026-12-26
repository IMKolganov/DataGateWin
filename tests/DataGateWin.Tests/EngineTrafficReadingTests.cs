using DataGateWin.Services.Traffic;
using Xunit;

namespace DataGateWin.Tests;

public sealed class EngineTrafficReadingTests
{
    private static readonly DateTime Start = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Reports_GiveRates_AndANewSessionRebasesInsteadOfSpiking()
    {
        var tracker = new LiveTrafficRateTracker();
        var session = Guid.NewGuid();
        tracker.Push(new EngineTrafficReading(session, 1000, 100, Start).ToCounters(), Start);
        var tick = tracker.Push(
            new EngineTrafficReading(session, 3000, 600, Start).ToCounters(), Start.AddSeconds(1));
        Assert.Equal((2000d, 500d), (tick.InBytesPerSec, tick.OutBytesPerSec));

        var next = tracker.Push(
            new EngineTrafficReading(Guid.NewGuid(), 900000, 900000, Start).ToCounters(), Start.AddSeconds(2));
        Assert.Equal((0d, 0d), (next.InBytesPerSec, next.OutBytesPerSec));
    }

    [Fact]
    public void SilentEngine_StopsBeingFresh_SoTheChartFallsBackToTheAdapter()
    {
        var reading = new EngineTrafficReading(Guid.NewGuid(), 0, 0, Start);

        Assert.True(reading.IsFresh(Start.AddSeconds(1)));
        Assert.False(reading.IsFresh(Start + EngineTrafficReading.MaxAge));
    }
}
