using DataGateWin.Services.Logging;
using DataGateWin.Services.Traffic;
using Xunit;

namespace DataGateWin.Tests;

public sealed class SessionLogTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("dg-session-log-").FullName;
    private DateTimeOffset _now = new(2026, 1, 1, 10, 0, 0, TimeSpan.Zero);

    public void Dispose() => Directory.Delete(_dir, true);

    private ConnectionJournal Journal() =>
        new(Path.Combine(_dir, "history.json"), () => null, () => _now, interval: null);

    private static DateTime At(int hour, int minute) => new(2026, 1, 1, hour, minute, 0);

    private void WriteLog() => File.WriteAllLines(Path.Combine(_dir, "datagate-2026-01-01.log"),
    [
        "2026-01-01 09:00:00.000 app start",
        "2026-01-01 10:00:00.000 connecting",
        "2026-01-01 10:05:00.000 boom",
        "   at Stack.Trace()",
        "2026-01-01 10:05:01.000 reason written after close",
        "2026-01-01 11:00:00.000 between",
    ]);

    [Fact]
    public void SessionAndOutsideLines_SplitTheFileWithoutLosingAny()
    {
        WriteLog();
        var window = new LogWindow(At(10, 0), At(10, 5));

        var session = SessionLogReader.Read(_dir, window);
        var outside = SessionLogReader.ReadOutside(_dir, [window]);

        Assert.Equal(4, session.Lines.Count);
        Assert.Contains("   at Stack.Trace()", session.Lines);
        Assert.Equal(2, outside.Lines.Count);
        Assert.False(session.FilesMissing);
    }

    [Fact]
    public void PeriodWithoutFile_IsReportedAsDeleted()
    {
        WriteLog();
        var log = SessionLogReader.Read(_dir, new LogWindow(At(10, 0).AddDays(-9), At(10, 5).AddDays(-9)));

        Assert.Empty(log.Lines);
        Assert.True(log.FilesMissing);
    }

    [Fact]
    public void FailedAttempt_StaysInHistory()
    {
        var journal = Journal();
        journal.BeginAttempt(7, null);
        journal.Observe(false, 7, "Sweden", pending: true);
        _now = _now.AddSeconds(30);
        journal.Observe(false, 0, null);

        var entry = Assert.Single(journal.List("server:7"));
        Assert.True(entry.NeverConnected);
        Assert.Equal("Sweden", entry.ServerName);
        Assert.Equal(_now, entry.EndedUtc);
    }

    [Fact]
    public void SuccessfulAttempt_BecomesOneSessionKeepingTheAttemptTime()
    {
        var journal = Journal();
        var requested = _now;
        journal.BeginAttempt(0, null);
        _now = _now.AddSeconds(10);
        journal.Observe(true, 8, "Spain");

        var entry = Assert.Single(journal.List());
        Assert.False(entry.NeverConnected);
        Assert.Equal("server:8", entry.Key);
        Assert.Equal(requested, entry.AttemptUtc);
        Assert.Equal(_now, entry.StartedUtc);
        Assert.Null(entry.EndedUtc);
    }
}
