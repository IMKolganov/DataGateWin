using DataGateWin.Models.Ipc;
using DataGateWin.Services.Ipc;
using DataGateWin.Services.Traffic;
using Newtonsoft.Json.Linq;
using Xunit;

namespace DataGateWin.Tests;

public sealed class ConnectionJournalTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "dg-journal-" + Guid.NewGuid() + ".json");
    private DateTimeOffset _now = new(2026, 1, 1, 10, 0, 0, TimeSpan.Zero);
    private VpnAdapterCounters? _counters;

    private ConnectionJournal Create() => new(_path, () => _counters, () => _now, interval: null);

    private static VpnAdapterCounters Counters(long rx, long tx) => new("DataGate", rx, tx, true);

    public void Dispose()
    {
        File.Delete(_path);
        File.Delete(_path + ".tmp");
    }

    [Fact]
    public void Session_RecordsTimesAndTrafficSinceConnect()
    {
        var journal = Create();
        journal.Observe(true, 7, "Sweden");
        _counters = Counters(1000, 500);
        journal.Sample();
        _counters = Counters(4000, 900);
        journal.Sample();
        _counters = null;
        journal.Sample();
        var started = _now;
        _now = _now.AddMinutes(5);
        journal.Observe(false, 0, null);

        var entry = Assert.Single(journal.List("server:7"));
        Assert.Equal(started, entry.StartedUtc);
        Assert.Equal(_now, entry.EndedUtc);
        Assert.Equal(3000, entry.BytesIn);
        Assert.Equal(400, entry.BytesOut);
    }

    [Fact]
    public void CounterReset_DoesNotProduceNegativeOrHugeTotals()
    {
        var journal = Create();
        journal.Observe(true, 0, "stage");
        foreach (var rx in new long[] { 5000, 6000, 100, 300 })
        {
            _counters = Counters(rx, 0);
            journal.Sample();
        }

        Assert.Equal(1200, Assert.Single(journal.List("profile:stage")).BytesIn);
    }

    [Fact]
    public void RepeatedConnectedState_KeepsOneEntry_AndTargetChangeStartsAnother()
    {
        var journal = Create();
        journal.Observe(true, 7, "Sweden");
        journal.Observe(true, 7, "Sweden");
        journal.Observe(true, 0, null);
        journal.Observe(true, 8, "Spain");

        var all = journal.List();
        Assert.Equal(new[] { "server:8", "server:7" }, all.Select(e => e.Key));
        Assert.Null(all[0].EndedUtc);
        Assert.NotNull(all[1].EndedUtc);
    }

    [Fact]
    public void EngineTotals_ReplaceAdapterEstimate_AndFinalReportUpdatesClosedEntry()
    {
        var session = Guid.NewGuid();
        var journal = Create();
        journal.Observe(true, 7, "Sweden");
        _counters = Counters(0, 0);
        journal.Sample();
        _counters = Counters(999, 999);
        journal.Sample();
        journal.Report(session, 100, 50, final: false);
        _counters = Counters(5000, 5000);
        journal.Sample();
        journal.Observe(false, 0, null);
        journal.Report(session, 300, 80, final: true);

        var entry = Assert.Single(journal.List());
        Assert.Equal(session, entry.SessionId);
        Assert.Equal((300L, 80L), (entry.BytesIn, entry.BytesOut));
        Assert.NotNull(entry.EndedUtc);
    }

    [Fact]
    public void StaleFinalReport_DoesNotClaimTheNextSession_AndEveryEntryHasItsOwnGuid()
    {
        var journal = Create();
        journal.Observe(true, 7, "Sweden");
        journal.Observe(true, 8, "Spain");
        journal.Report(Guid.NewGuid(), 500, 500, final: true);

        var all = journal.List();
        Assert.Equal(0, all[0].BytesIn);
        Assert.DoesNotContain(all, e => e.SessionId == Guid.Empty);
        Assert.NotEqual(all[0].SessionId, all[1].SessionId);
    }

    [Fact]
    public void SameEngineSessionSeenAgain_ContinuesItsEntry()
    {
        var session = Guid.NewGuid();
        var journal = Create();
        journal.Observe(true, 7, "Sweden");
        journal.Report(session, 100, 10, final: false);
        journal.Observe(false, 0, null);
        journal.Observe(true, 7, "Sweden");
        journal.Report(session, 200, 20, final: false);

        var entry = Assert.Single(journal.List());
        Assert.Null(entry.EndedUtc);
        Assert.Equal(200, entry.BytesIn);
    }

    [Fact]
    public void TrafficEvent_IsMappedFromEnginePayload()
    {
        var session = Guid.NewGuid();
        var mapped = EngineEventMapper.Map(new IpcEvent
        {
            Type = "Traffic",
            Payload = JObject.Parse($$"""{"sessionId":"{{session}}","bytesIn":5000000000,"bytesOut":7,"final":true}"""),
        });

        Assert.NotNull(mapped);
        Assert.Equal(EngineEventKind.Traffic, mapped.Kind);
        Assert.Equal((session, 5000000000L, 7L, true), (mapped.SessionId, mapped.BytesIn, mapped.BytesOut, mapped.IsFinal));
    }

    [Fact]
    public void EntryLeftOpen_IsClosedAtLastSeenTimeAfterRestart()
    {
        var journal = Create();
        journal.Observe(true, 7, "Sweden");
        var lastSeen = _now;
        _now = _now.AddHours(3);

        var entry = Assert.Single(Create().List());
        Assert.Equal(lastSeen, entry.EndedUtc);
    }
}
