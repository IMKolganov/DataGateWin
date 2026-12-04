using DataGateWin.Services.Logging;
using Xunit;

namespace DataGateWin.Tests;

public sealed class FileLogStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "dg-logs-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* ignore */ }
    }

    private static string DayFile(string dir, DateTime day)
        => Path.Combine(dir, $"datagate-{day:yyyy-MM-dd}.log");

    [Fact]
    public void Write_Flush_CreatesTodayFileWithTimestampedLine()
    {
        using var store = new FileLogStore(_dir);
        store.Write("[engine] hello");
        store.Flush();

        var text = File.ReadAllText(DayFile(_dir, DateTime.Now));
        Assert.Contains("[engine] hello", text);
    }

    [Fact]
    public void Purge_KeepsOnlyRetentionDays()
    {
        Directory.CreateDirectory(_dir);
        var today = DateTime.Now.Date;
        foreach (var offset in new[] { 0, 1, 2, 3, 10 })
            File.WriteAllText(DayFile(_dir, today.AddDays(-offset)), "x");
        File.WriteAllText(Path.Combine(_dir, "notes.txt"), "keep");

        using var store = new FileLogStore(_dir) { RetentionDays = 3 };
        var removed = store.Purge();

        Assert.Equal(2, removed);
        Assert.True(File.Exists(DayFile(_dir, today.AddDays(-2))));
        Assert.False(File.Exists(DayFile(_dir, today.AddDays(-3))));
        Assert.True(File.Exists(Path.Combine(_dir, "notes.txt")));
    }

    [Fact]
    public void Disabled_DoesNotWrite()
    {
        using var store = new FileLogStore(_dir) { Enabled = false };
        store.Write("nope");
        store.Flush();
        Assert.False(Directory.Exists(_dir));
    }

    [Fact]
    public void GetInfo_ReportsCountSizeAndLatest()
    {
        Directory.CreateDirectory(_dir);
        var today = DateTime.Now.Date;
        File.WriteAllText(DayFile(_dir, today.AddDays(-1)), "12345");
        File.WriteAllText(DayFile(_dir, today), "123");

        using var store = new FileLogStore(_dir);
        var info = store.GetInfo();

        Assert.Equal(2, info.FileCount);
        Assert.Equal(8, info.TotalBytes);
        Assert.Equal(today.AddDays(-1), info.OldestDay);
        Assert.Equal(today, info.NewestDay);
        Assert.Equal(DayFile(_dir, today), info.LatestFilePath);
    }

    [Fact]
    public void ClampRetention_StaysInRange()
    {
        Assert.Equal(1, FileLogStore.ClampRetention(0));
        Assert.Equal(30, FileLogStore.ClampRetention(999));
        Assert.Equal(3, FileLogStore.ClampRetention(3));
    }
}

public sealed class LogRedactorTests
{
    [Fact]
    public void Redact_MasksSensitiveJsonValues()
    {
        var line = "[ipc][control] recv: {\"id\":\"a\",\"type\":\"GetX\",\"payload\":{\"authPassword\":\"hunter2\",\"refreshToken\":\"abc\",\"state\":\"idle\"}}";
        var r = LogRedactor.Redact(line);

        Assert.DoesNotContain("hunter2", r);
        Assert.DoesNotContain("abc\"", r);
        Assert.Contains("\"state\":\"idle\"", r);
    }

    [Fact]
    public void Redact_MasksBearerPemAndProxyLinks()
    {
        Assert.DoesNotContain("eyJhbGci", LogRedactor.Redact("Authorization: Bearer eyJhbGci.x.y"));
        Assert.DoesNotContain("SECRETKEY", LogRedactor.Redact("-----BEGIN PRIVATE KEY-----\nSECRETKEY\n-----END PRIVATE KEY-----"));
        Assert.DoesNotContain("uuid-1", LogRedactor.Redact("link vless://uuid-1@host:443?x=y#name"));
    }

    [Fact]
    public void Redact_MasksOpenVpnStaticKey()
    {
        var line = "-----BEGIN OpenVPN Static key V1-----\nSECRETKEY\n-----END OpenVPN Static key V1-----";
        Assert.DoesNotContain("SECRETKEY", LogRedactor.Redact(line));
    }

    [Fact]
    public void Redact_TruncatesHugePayloads()
    {
        var line = "recv: {\"type\":\"StartSession\",\"payload\":{\"blob\":\"" + new string('a', 5000) + "\"}}";
        Assert.True(LogRedactor.Redact(line).Length < 700);
    }

    [Fact]
    public void Redact_LeavesPlainLinesAlone()
    {
        const string line = "[engine][dns] startup: no stale NRPT rules";
        Assert.Equal(line, LogRedactor.Redact(line));
    }
}
