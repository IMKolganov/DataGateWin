namespace DataGateWin.Services.Traffic;

/// <summary>Latest session totals reported by the engine.</summary>
public sealed record EngineTrafficReading(Guid SessionId, long BytesIn, long BytesOut, DateTime ReceivedUtc)
{
    /// <summary>The engine reports every second; after this long it is silent (or too old to report).</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(3);

    public bool IsFresh(DateTime utcNow) => utcNow - ReceivedUtc < MaxAge;

    /// <summary>Named per session, so the rate tracker rebases instead of mixing two sessions or sources.</summary>
    public VpnAdapterCounters ToCounters() => new("engine:" + SessionId, BytesIn, BytesOut, true);
}
