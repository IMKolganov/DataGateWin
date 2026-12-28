using DataGateWin.Services;
using System.Text.Json;
using static DataGateWin.Services.DiagnosticQueue;
using Xunit;

namespace DataGateWin.Tests;

public sealed class DiagnosticQueueTests : IDisposable
{
    private readonly DirectoryInfo dir = Directory.CreateTempSubdirectory();
    public void Dispose() => dir.Delete(true);
    private static JsonElement Report(Guid id) => JsonSerializer.SerializeToElement(new { schemaVersion = 1, reportId = id });

    [Fact]
    public async Task PartialBatchSurvivesRestart()
    {
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var queue = new DiagnosticQueue(dir.FullName);
        queue.Enqueue(Report(first));
        queue.Enqueue(Report(second));
        var result = await queue.FlushAsync(50, 32768, _ => Task.FromResult(new Response(200,
            $$"""{"results":[{"reportId":"{{second}}","status":"RetryLater"},{"reportId":"{{first}}","status":"Accepted"}]}""")));
        Assert.Equal(Result.Retry, result.Result);
        var restarted = new DiagnosticQueue(dir.FullName);
        var replay = await restarted.FlushAsync(50, 32768, payload =>
        {
            using var doc = JsonDocument.Parse(payload);
            var report = Assert.Single(doc.RootElement.GetProperty("reports").EnumerateArray());
            Assert.Equal(second, report.GetProperty("reportId").GetGuid());
            return Task.FromResult(new Response(200, $$"""{"results":[{"reportId":"{{second}}","status":"Duplicate"}]}"""));
        });
        Assert.Equal(Result.Sent, replay.Result);
        Assert.Empty(dir.GetFiles());
    }

    [Fact]
    public async Task KeepOnErrorsAndClearEvenUnsentWhenDisabled()
    {
        var q = new DiagnosticQueue(dir.FullName);
        q.Enqueue(Report(Guid.NewGuid()));
        q.Enqueue(Report(Guid.NewGuid()));
        Task<Outcome> Send(Response reply, int limit = 50) => q.FlushAsync(limit, 32768, _ => Task.FromResult(reply));
        Assert.Equal(Result.Retry, (await q.FlushAsync(50, 32768, _ => throw new HttpRequestException())).Result);
        Assert.Equal(Result.Retry, (await Send(new(200, "invalid"))).Result);
        Assert.Equal(Result.Split, (await Send(new(413, ""))).Result);
        Assert.Equal(86400L, (await Send(new(404, ""))).RetryAfterSeconds);
        Assert.Equal(90L, (await Send(new(429, "", 90))).RetryAfterSeconds);
        Assert.Equal(2, dir.GetFiles().Length);
        Assert.Equal(Result.Disabled, (await Send(new(200, """{"disabled":true}"""), 1)).Result);
        Assert.Empty(dir.GetFiles());
    }

    [Fact]
    public async Task InvalidLimitsMustNotEraseQueueOrPost()
    {
        var q = new DiagnosticQueue(dir.FullName);
        q.Enqueue(Report(Guid.NewGuid()));
        foreach (var (count, bytes) in new[] { (0, 1000), (1, 0), (-1, -1) })
        {
            var result = await q.FlushAsync(count, bytes, _ => throw new InvalidOperationException());
            Assert.Equal(Result.Retry, result.Result);
            Assert.Single(dir.GetFiles());
        }
    }

    [Fact]
    public async Task CorruptExpiredAndMismatchedFilesCannotBlockValidReport()
    {
        var q = new DiagnosticQueue(dir.FullName);
        var old = Path.Combine(dir.FullName, "old.json");
        File.WriteAllText(old, "{}");
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-31));
        File.WriteAllText(Path.Combine(dir.FullName, "broken.json"), "{");
        File.WriteAllText(Path.Combine(dir.FullName, "wrong.json"), Report(Guid.NewGuid()).GetRawText());
        File.WriteAllText(Path.Combine(dir.FullName, "pending.tmp"), "partial");
        var id = Guid.NewGuid();
        q.Enqueue(Report(id));
        q.Enqueue(Report(id));
        var result = await q.FlushAsync(50, 32768, body =>
        {
            using var doc = JsonDocument.Parse(body);
            Assert.Single(doc.RootElement.GetProperty("reports").EnumerateArray());
            return Task.FromResult(new Response(200, $$"""{"results":[{"reportId":"{{id}}","status":"Rejected"}]}"""));
        });
        Assert.Equal(Result.Sent, result.Result);
        Assert.Equal(Result.Empty, (await q.FlushAsync(50, 32768, _ => throw new InvalidOperationException())).Result);
    }

    [Fact]
    public async Task DelayedAndAmbiguousRepliesPreserveReport()
    {
        var id = Guid.NewGuid();
        var q = new DiagnosticQueue(dir.FullName);
        q.Enqueue(Report(id));
        Task<Outcome> Send(Response reply) => q.FlushAsync(1, 32768, _ => Task.FromResult(reply));
        foreach (var code in new[] { 401, 403, 404 })
            Assert.Equal(Result.Legacy, (await Send(new(code, ""))).Result);
        foreach (var code in new[] { 400, 500, 503 })
            Assert.Equal(120L, (await Send(new(code, "", 120))).RetryAfterSeconds);
        var ack = $$"""{"reportId":"{{id}}","status":"Accepted"}""";
        foreach (var items in new[] { "", "null", $"{ack},{ack}", ack.Replace("Accepted", "FutureStatus"),
                     ack.Replace(id.ToString(), Guid.NewGuid().ToString()) })
        {
            var outcome = await Send(new(200, $$"""{"results":[{{items}}]}"""));
            Assert.Equal(Result.Retry, outcome.Result);
            Assert.Single(dir.GetFiles());
        }
        Assert.Equal(Result.Retry, (await q.FlushAsync(1, 32768, _ => throw new TaskCanceledException())).Result);
        Assert.Equal(Result.Sent, (await Send(new(413, ""))).Result);
        Assert.Empty(dir.GetFiles());
    }

    [Fact]
    public async Task BoundedQueueDropsOldestAndBoundsBatchBytes()
    {
        var q = new DiagnosticQueue(dir.FullName);
        for (int i = 0; i < 40; i++)
            q.Enqueue(JsonSerializer.SerializeToElement(new { schemaVersion = 1, reportId = Guid.NewGuid(), padding = new string('x', 32000) }));
        var files = dir.GetFiles();
        Assert.Equal(32, files.Length);
        Assert.True(files.Sum(f => f.Length) <= 1048576);
        string payload = "";
        await q.FlushAsync(50, 32768, body => { payload = body; return Task.FromResult(new Response(503, "")); });
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(payload) <= 524288);
        using var doc = JsonDocument.Parse(payload);
        Assert.Equal(16, doc.RootElement.GetProperty("reports").GetArrayLength());
        Assert.Equal(Result.Empty, (await q.FlushAsync(50, 1024, _ => throw new InvalidOperationException())).Result);
    }

    [Fact]
    public async Task OldestFirstAndHardCountLimits()
    {
        var q = new DiagnosticQueue(dir.FullName);
        var now = DateTime.UtcNow;
        var ids = Enumerable.Range(0, 501).Select(_ => Guid.NewGuid()).ToArray();
        for (int i = 0; i < ids.Length; i++)
        {
            var path = Path.Combine(dir.FullName, $"{ids[i]}.json");
            File.WriteAllText(path, Report(ids[i]).GetRawText());
            File.SetLastWriteTimeUtc(path, now.AddSeconds(-2 * (501 - i)));
        }
        string payload = "";
        await q.FlushAsync(100, 32768, body => { payload = body; return Task.FromResult(new Response(503, "")); });
        using var doc = JsonDocument.Parse(payload);
        var reports = doc.RootElement.GetProperty("reports");
        Assert.Equal(500, dir.GetFiles().Length);
        Assert.Equal(50, reports.GetArrayLength());
        Assert.Equal(ids[1], reports[0].GetProperty("reportId").GetGuid());
    }

    [Fact]
    public void InvalidInputIsNeverPersisted()
    {
        var q = new DiagnosticQueue(dir.FullName);
        foreach (var (schemaVersion, length) in new[] { (2, 0), (1, 32768) })
        {
            var report = JsonSerializer.SerializeToElement(new { schemaVersion, reportId = Guid.NewGuid(), padding = new string('x', length) });
            Assert.Throws<InvalidDataException>(() => q.Enqueue(report));
        }
        Assert.Empty(dir.GetFiles());
    }

    [Fact]
    public async Task MixedBatchHonorsLongestApplicableDelay()
    {
        var q = new DiagnosticQueue(dir.FullName);
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        var c = Guid.NewGuid();
        foreach (var id in new[] { a, b, c }) q.Enqueue(Report(id));
        var body = $$"""
            {"results":[
                {"reportId":"{{b}}","status":"RetryLater","retryAfterSeconds":120},
                {"reportId":"{{a}}","status":"RetryLater","retryAfterSeconds":30},
                {"reportId":"{{c}}","status":"Accepted","retryAfterSeconds":400},
                {"reportId":"{{Guid.NewGuid()}}","status":"RetryLater","retryAfterSeconds":999}
            ]}
            """;
        foreach (var header in new long?[] { null, 60, 180 })
        {
            var result = await q.FlushAsync(50, 32768, _ => Task.FromResult(new Response(200, body, header)));
            Assert.Equal(Result.Retry, result.Result);
            Assert.Equal(Math.Max(header ?? 0L, 120L), result.RetryAfterSeconds);
            Assert.Equal(2, dir.GetFiles().Length);
        }
    }

    [Fact]
    public async Task NullIdDoesNotLoseValidAcknowledgementsOrDelay()
    {
        var q = new DiagnosticQueue(dir.FullName);
        var id = Guid.NewGuid();
        q.Enqueue(Report(id));
        q.Enqueue(Report(Guid.NewGuid()));
        var outcome = await q.FlushAsync(50, 32768, _ => Task.FromResult(new Response(200,
            $$"""{"results":[{"reportId":null,"status":"Rejected"},{"reportId":"{{id}}","status":"Duplicate"}]}""", 90)));
        Assert.Equal(90L, outcome.RetryAfterSeconds);
        Assert.Single(dir.GetFiles());
    }

    [Fact]
    public async Task MalformedReceiptDoesNotOverrideHeaderOrBlockValidSiblings()
    {
        var q = new DiagnosticQueue(dir.FullName);
        var pending = Guid.NewGuid();
        q.Enqueue(Report(pending));
        foreach (var invalid in new[] { "-1", "0", "86401", "60.5", "\"900\"", "null" })
        {
            var accepted = Guid.NewGuid();
            q.Enqueue(Report(accepted));
            var body = $$"""
                {"results":[{"reportId":"bad","status":"Rejected"},
                    {"reportId":"{{accepted}}","status":"Accepted"},
                    {"reportId":"{{pending}}","status":"RetryLater","retryAfterSeconds":{{invalid}}}]}
                """;
            var outcome = await q.FlushAsync(50, 32768, _ => Task.FromResult(new Response(200, body, 15)));
            Assert.Equal(15L, outcome.RetryAfterSeconds);
            Assert.Equal($"{pending}.json", Assert.Single(dir.GetFiles()).Name);
        }
    }
}
