using DataGateWin.Services;
using DataGateWin.Services.VpnServers;
using System.Net;
using System.Text.Json;
using Xunit;

namespace DataGateWin.Tests;

public sealed class DiagnosticIntegrationTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory();
    public void Dispose() => _dir.Delete(true);
    private static readonly Uri Endpoint = new("https://example.test/api/v1/client-diagnostics/");
    private const string Policy = """
        {"schemaVersion":1,"diagnosticsEnabled":true,"connectionReportsEnabled":true,"failureReportsEnabled":true,
         "automaticFailoverEnabled":true,"sameServerRetryCount":1,"maxAlternativeServers":3,
         "maxRecoveryDurationSeconds":60,"policyCacheSeconds":3600,"successfulSessionSampleRate":1,
         "vpnHandshakeTimeoutMs":15000,"maxBatchReports":50,"maxReportBytes":32768}
        """;

    private sealed class Api : HttpMessageHandler
    {
        public HttpStatusCode Code = HttpStatusCode.OK;
        public List<string> Calls = [];
        public string? Body;
        public readonly TaskCompletionSource Posted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public string? Reply;
        public string Settings = Policy;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            Assert.Null(req.Headers.Authorization);
            Assert.True(req.Headers.Contains("X-Client-Version"));
            Calls.Add(req.RequestUri!.AbsolutePath);
            if (req.Method == HttpMethod.Get) return new(Code) { Content = new StringContent(Settings) };
            Body = await req.Content!.ReadAsStringAsync(ct);
            Posted.TrySetResult();
            if (Reply != null) return new(Code) { Content = new StringContent(Reply) };
            using var batch = JsonDocument.Parse(Body);
            var results = batch.RootElement.GetProperty("reports").EnumerateArray()
                .Select(r => new { reportId = r.GetProperty("reportId").GetGuid(), status = "Accepted" });
            return new(Code) { Content = new StringContent(JsonSerializer.Serialize(new { results })) };
        }
    }

    [Fact]
    public async Task LegacyBackendStaysOffAcrossRestart()
    {
        var api = new Api { Code = HttpStatusCode.NotFound };
        for (int i = 0; i < 2; i++)
        {
            var sender = new DiagnosticSender(_dir.FullName, Endpoint, api);
            await sender.TickAsync();
            Assert.Null(sender.Policy);
        }
        Assert.Single(api.Calls);
    }

    [Fact]
    public async Task OfflineRestartPersistsOnlyFailuresWithRecentConsent()
    {
        var api = new Api();
        await new DiagnosticSender(_dir.FullName, Endpoint, api).TickAsync();
        api.Code = HttpStatusCode.ServiceUnavailable;
        foreach (var age in new[] { 2, 192 })
        {
            File.SetLastWriteTimeUtc(Path.Combine(_dir.FullName, "policy"), DateTime.UtcNow.AddHours(-age));
            var sender = new DiagnosticSender(_dir.FullName, Endpoint, api);
            await sender.TickAsync();
            Assert.Null(sender.Policy);
            var session = new CatalogRecovery { Emit = sender.Record };
            session.Begin(true);
            session.End("ConnectionFailed", "NetworkUnavailable");
            await sender.TickAsync();
            Assert.Single(_dir.GetFiles("*.json", SearchOption.AllDirectories));
            Assert.Null(api.Body);
        }
    }

    [Fact]
    public async Task RecoverySendsCoherentSessionAndHonorsAcknowledgements()
    {
        var api = new Api();
        var sender = new DiagnosticSender(_dir.FullName, Endpoint, api);
        await sender.TickAsync();
        var session = new CatalogRecovery { Settings = () => sender.Policy, Emit = sender.Record };
        session.Begin(true);
        session.Selected(45);
        session.Lost("VpnHandshakeTimeout");
        Assert.Equal(45, session.Next([51, 45]));
        session.Selected(45);
        session.Lost("VpnHandshakeTimeout");
        Assert.Equal(51, session.Next([45, 51]));
        session.Selected(51);
        session.Connected();
        session.Connected();
        session.Cancel();
        await sender.TickAsync();
        await sender.TickAsync();
        Assert.Equal(2, api.Calls.Count);
        Assert.EndsWith("/batch", api.Calls.Last());
        using var doc = JsonDocument.Parse(api.Body!);
        var events = doc.RootElement.GetProperty("reports").EnumerateArray().ToArray();
        Assert.Single(events.Select(x => x.GetProperty("connectionSessionId").GetGuid()).Distinct());
        Assert.Equal(events.Length, events.Select(x => x.GetProperty("reportId").GetGuid()).Distinct().Count());
        var names = events.Select(x => x.GetProperty("eventType").GetString()).ToArray();
        Assert.Single(names, n => n == "ConnectionEstablished");
        Assert.Contains("FailoverSucceeded", names);
        Assert.Contains("UserDisconnected", names);
        Assert.Empty(_dir.GetFiles("*.json", SearchOption.AllDirectories));
    }

    [Fact]
    public void CancelAndManualNeverSelectAlternative()
    {
        var session = new CatalogRecovery { Settings = () => DiagnosticPolicy.Parse(Policy) };
        session.Begin(false);
        session.Selected(5);
        session.Lost("Unknown");
        Assert.Null(session.Next([7]));
        session.Begin(true);
        session.Selected(5);
        session.Lost("Unknown");
        session.Cancel();
        Assert.Null(session.Next([7]));
    }

    [Fact]
    public void UnknownFailureKeepsLegacySelection()
    {
        var session = new CatalogRecovery { Settings = () => DiagnosticPolicy.Parse(Policy) };
        session.Begin(true);
        session.Selected(5);
        session.Lost("Unknown");
        Assert.Null(session.Next([7]));
    }

    [Fact]
    public void ExhaustionIsReportedOnce()
    {
        var events = new List<string>();
        var session = new CatalogRecovery { Settings = () => DiagnosticPolicy.Parse(Policy),
            Emit = (e, _, _) => events.Add(JsonSerializer.SerializeToElement(e).GetProperty("eventType").GetString()!) };
        session.Begin(true);
        session.Selected(5);
        session.Lost("VpnHandshakeTimeout");
        Assert.Equal(7, session.Next([7]));
        session.Selected(7);
        session.Lost("VpnHandshakeTimeout");
        Assert.Equal(0, session.Next([5, 7]));
        session.End("NoEligibleServers", "NoEligibleServers");
        Assert.Equal("AllServersFailed", events.Last());
    }

    [Fact]
    public async Task SplitUsesActualSentCountAndDisabledClearsUnsent()
    {
        var api = new Api();
        var sender = new DiagnosticSender(_dir.FullName, Endpoint, api);
        await sender.TickAsync();
        var session = new CatalogRecovery { Emit = sender.Record };
        session.Begin(true);
        session.Selected(7);
        api.Code = HttpStatusCode.RequestEntityTooLarge;
        await sender.TickAsync();
        using var first = JsonDocument.Parse(api.Body!);
        Assert.Equal(2, first.RootElement.GetProperty("reports").GetArrayLength());
        api.Code = HttpStatusCode.OK;
        api.Reply = """{"disabled":true}""";
        await sender.TickAsync();
        using var second = JsonDocument.Parse(api.Body!);
        Assert.Equal(1, second.RootElement.GetProperty("reports").GetArrayLength());
        Assert.Null(sender.Policy);
        Assert.Empty(_dir.GetFiles("*.json", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task RetrySurvivesProcessRestartThenLegacyStopsSender()
    {
        var api = new Api();
        var sender = new DiagnosticSender(_dir.FullName, Endpoint, api);
        await sender.TickAsync();
        new CatalogRecovery { Emit = sender.Record }.Begin(true);
        api.Code = HttpStatusCode.ServiceUnavailable;
        await sender.TickAsync();
        Assert.Single(_dir.GetFiles("*.json", SearchOption.AllDirectories));
        var restarted = new DiagnosticSender(_dir.FullName, Endpoint, api);
        await restarted.TickAsync();
        Assert.NotNull(restarted.Policy);
        Assert.Equal(2, api.Calls.Count);
        File.WriteAllText(Path.Combine(_dir.FullName, "retry"), "0");
        api.Code = HttpStatusCode.NotFound;
        restarted = new DiagnosticSender(_dir.FullName, Endpoint, api);
        await restarted.TickAsync();
        Assert.Null(restarted.Policy);
        Assert.Empty(_dir.GetFiles("*.json", SearchOption.AllDirectories));
        Assert.Equal(3, api.Calls.Count);
    }

    [Fact]
    public async Task BrokenCacheAndRateLimitNeverTurnOnRecovery()
    {
        var api = new Api();
        await new DiagnosticSender(_dir.FullName, Endpoint, api).TickAsync();
        File.WriteAllText(Path.Combine(_dir.FullName, "policy"), "{");
        api.Code = HttpStatusCode.TooManyRequests;
        var sender = new DiagnosticSender(_dir.FullName, Endpoint, api);
        await sender.TickAsync();
        await sender.TickAsync();
        Assert.Null(sender.Policy);
        Assert.Equal(2, api.Calls.Count);
    }

    [Theory]
    [InlineData(true, "NoEligibleServers")]
    [InlineData(false, "RecoveryBudgetExhausted")]
    public void EmptyAndExhaustedRecoveryTerminateOnce(bool empty, string expected)
    {
        var settings = DiagnosticPolicy.Parse(Policy.Replace("\"maxAlternativeServers\":3", "\"maxAlternativeServers\":1"));
        var events = new List<string>();
        var session = new CatalogRecovery { Settings = () => settings,
            Emit = (e, _, _) => events.Add(JsonSerializer.SerializeToElement(e).GetProperty("eventType").GetString()!) };
        session.Begin(true);
        session.Selected(5);
        session.Lost("VpnHandshakeTimeout");
        if (!empty)
        {
            Assert.Equal(7, session.Next([7]));
            session.Selected(7);
            session.Lost("VpnHandshakeTimeout");
        }
        Assert.Equal(0, session.Next(empty ? [] : [8]));
        Assert.Null(session.Next([9]));
        Assert.Equal(expected, events.Last());
        Assert.Single(events, name => name == expected);
    }

    [Fact]
    public async Task SenderWakesOnRecordAndFinishesAcknowledgementBeforeShutdown()
    {
        var api = new Api();
        var sender = new DiagnosticSender(_dir.FullName, Endpoint, api);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var loop = sender.RunAsync(stop.Token);
        try
        {
            while (sender.Policy == null) await Task.Delay(10, stop.Token);
            new CatalogRecovery { Emit = sender.Record }.Begin(true);
            await api.Posted.Task.WaitAsync(stop.Token);
        }
        finally
        {
            stop.Cancel();
            await loop.WaitAsync(TimeSpan.FromSeconds(2));
        }
        Assert.Equal(2, api.Calls.Count);
        Assert.Empty(_dir.GetFiles("*.json", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task StorageFailureDoesNotSpinOrBlockShutdown()
    {
        var file = Path.Combine(_dir.FullName, "not-a-directory");
        File.WriteAllText(file, "existing");
        var api = new Api();
        var sender = new DiagnosticSender(file, Endpoint, api);
        using var stop = new CancellationTokenSource();
        var loop = sender.RunAsync(stop.Token);
        stop.Cancel();
        await loop.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Empty(api.Calls);
        Assert.Equal("existing", File.ReadAllText(file));
    }
}
