using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using DataGateWin.CrashReporting;
using DataGateWin.Services.VpnServers;

namespace DataGateWin.Services;

internal sealed record DiagnosticPolicy(bool Enabled, bool Connections, bool Failures, int Batch, int Bytes,
    int Ttl, double Sample, RecoveryPlanner.Policy Recovery, int HandshakeMs)
{
    internal static DiagnosticPolicy Parse(string body)
    {
        using var doc = JsonDocument.Parse(body);
        var j = doc.RootElement;
        int Number(string key, int min, int max)
        {
            var value = j.GetProperty(key).GetInt32();
            return value >= min && value <= max ? value : throw new InvalidDataException(key);
        }
        bool Flag(string key) => j.GetProperty(key).GetBoolean();
        Number("schemaVersion", 1, 1);
        var enabled = Flag("diagnosticsEnabled");
        var sample = j.GetProperty("successfulSessionSampleRate").GetDouble();
        if (sample is not (>= 0 and <= 1)) throw new InvalidDataException();
        return new(enabled, Flag("connectionReportsEnabled"), Flag("failureReportsEnabled"),
            Number("maxBatchReports", 1, 50), Number("maxReportBytes", 1024, 32768),
            Number("policyCacheSeconds", 60, 86400), sample,
            new(Enabled: enabled && Flag("automaticFailoverEnabled"),
                Retries: Number("sameServerRetryCount", 0, 10),
                Alternatives: Number("maxAlternativeServers", 0, 10),
                BudgetMs: Number("maxRecoveryDurationSeconds", 5, 600) * 1000L),
            Number("vpnHandshakeTimeoutMs", 1000, 120000));
    }
}

// One process-wide sender. No auth handler or crash reporting on this path.
public static class ClientDiagnostics
{
    private static DiagnosticSender? _sender;
    internal static DiagnosticPolicy? Policy => _sender?.Policy;
    internal static void Record(object report, bool failure, double sample) => _sender?.Record(report, failure, sample);

    public static void Start(string baseUrl)
    {
        if (!Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri) || uri.Scheme != "https") return;
        var endpoint = new Uri(uri, "/api/v1/client-diagnostics/");
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DataGateWin", "Diagnostics", endpoint.IdnHost + "-" + endpoint.Port);
        var sender = new DiagnosticSender(directory, endpoint);
        if (Interlocked.CompareExchange(ref _sender, sender, null) == null)
            _ = Task.Run(() => sender.RunAsync(CancellationToken.None));
    }
}

internal sealed class DiagnosticSender(string directory, Uri endpoint, HttpMessageHandler? handler = null)
{
    private readonly DiagnosticQueue _queue = new(Path.Combine(directory, "reports"));
    private readonly Channel<object> _events = Channel.CreateBounded<object>(500);
    private readonly HttpClient _http = new(handler ?? new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        { Timeout = TimeSpan.FromSeconds(8), MaxResponseContentBufferSize = 131072 };
    private volatile DiagnosticPolicy? _policy;
    private long _refresh, _send, _failuresUntil;
    private int _batch = 50, _backoff = 30;
    private string? _installation;
    private string Cache => Path.Combine(directory, "policy");
    private string CacheVersion => Path.Combine(directory, "policy-version");
    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    internal DiagnosticPolicy? Policy => Now < Interlocked.Read(ref _refresh) && _policy is { Enabled: true } p ? p : null;

    internal void Record(object report, bool failure, double sample)
    {
        if (failure ? Now >= Interlocked.Read(ref _failuresUntil)
            : Policy is not { Connections: true } p || sample >= p.Sample) return;
        _events.Writer.TryWrite(report);
    }

    private async Task<DiagnosticQueue.Response> RequestAsync(string path, string? body = null)
    {
        using var request = new HttpRequestMessage(body == null ? HttpMethod.Get : HttpMethod.Post, new Uri(endpoint, path));
        ClientIdentity.Apply(request);
        if (body != null) request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        using var response = await _http.SendAsync(request).ConfigureAwait(false);
        var retry = response.Headers.RetryAfter;
        var delta = retry?.Delta ?? retry?.Date - DateTimeOffset.UtcNow;
        return new((int)response.StatusCode, await response.Content.ReadAsStringAsync().ConfigureAwait(false),
            delta.HasValue ? (long)Math.Ceiling(delta.Value.TotalSeconds) : null);
    }

    private void Disable(long until)
    {
        _policy = null;
        _refresh = until;
        Interlocked.Exchange(ref _failuresUntil, 0);
        File.Delete(Cache);
        File.WriteAllText(Path.Combine(directory, "legacy"), until.ToString());
        while (_events.Reader.TryRead(out _)) { }
        _queue.Clear();
    }

    private long ReadDeadline(string name) =>
        File.Exists(Path.Combine(directory, name)) && long.TryParse(File.ReadAllText(Path.Combine(directory, name)), out var n) ? n : 0;

    internal async Task TickAsync()
    {
        Directory.CreateDirectory(directory);
        if (_refresh == 0)
        {
            _send = ReadDeadline("retry");
            _refresh = ReadDeadline("legacy");
            if (File.Exists(Cache) && File.Exists(CacheVersion) && File.ReadAllText(CacheVersion) == ClientIdentity.Version)
            {
                try
                {
                    var p = DiagnosticPolicy.Parse(File.ReadAllText(Cache));
                    var saved = new DateTimeOffset(File.GetLastWriteTimeUtc(Cache)).ToUnixTimeSeconds();
                    if (p.Enabled && p.Failures && saved <= Now && Now >= _refresh)
                        Interlocked.Exchange(ref _failuresUntil, saved + 604800);
                    if (saved <= Now && Now < saved + p.Ttl && Now >= _refresh)
                    {
                        _refresh = saved + p.Ttl;
                        _policy = p;
                    }
                }
                catch (Exception) { File.Delete(Cache); }
            }
        }
        if (Now >= _refresh)
        {
            _policy = null;
            _refresh = Now + 900;
            var reply = await RequestAsync("policy").ConfigureAwait(false);
            if (reply.Code is 401 or 403 or 404) { Disable(Now + 86400); return; }
            if (reply.Code == 429) { _refresh = Now + Math.Clamp(reply.RetryAfterSeconds ?? 900, 1, 86400); return; }
            if (reply.Code != 200) return;
            Interlocked.Exchange(ref _failuresUntil, 0);
            File.Delete(CacheVersion);
            var parsed = DiagnosticPolicy.Parse(reply.Body);
            if (!parsed.Enabled) { Disable(Now + parsed.Ttl); return; }
            File.WriteAllText(Cache, reply.Body);
            File.WriteAllText(CacheVersion, ClientIdentity.Version);
            if (parsed.Failures) Interlocked.Exchange(ref _failuresUntil, Now + 604800);
            _refresh = Now + parsed.Ttl;
            _policy = parsed;
        }
        if (!_events.Reader.TryPeek(out _) && Policy == null) return;
        if (_installation == null)
        {
            var file = Path.Combine(directory, "installation");
            if (!File.Exists(file) || !Guid.TryParse(File.ReadAllText(file), out var id))
            {
                id = Guid.NewGuid();
                File.WriteAllText(file, id.ToString());
            }
            _installation = id.ToString();
        }
        while (_events.Reader.TryRead(out var report))
        {
            var node = JsonSerializer.SerializeToNode(report)!.AsObject();
            node["installationId"] = _installation;
            _queue.Enqueue(JsonSerializer.SerializeToElement(node));
        }
        if (Policy is not { } policy || Now < _send) return;
        var limit = Math.Min(policy.Batch, _batch);
        var outcome = await _queue.FlushAsync(limit, policy.Bytes, body => RequestAsync("batch", body)).ConfigureAwait(false);
        switch (outcome.Result)
        {
            case DiagnosticQueue.Result.Disabled: Disable(Now + policy.Ttl); break;
            case DiagnosticQueue.Result.Legacy: Disable(Now + 86400); break;
            case DiagnosticQueue.Result.Split: _batch = outcome.SplitLimit; break;
            case DiagnosticQueue.Result.Retry:
                _send = Now + Math.Clamp(outcome.RetryAfterSeconds ?? (long)(_backoff * (0.8 + Random.Shared.NextDouble() * 0.4)), 1, 86400);
                File.WriteAllText(Path.Combine(directory, "retry"), _send.ToString());
                _backoff = Math.Min(900, _backoff * 2);
                break;
            default: _backoff = 30; break;
        }
    }

    internal async Task RunAsync(CancellationToken stopping)
    {
        while (!stopping.IsCancellationRequested)
        {
            try { await TickAsync().ConfigureAwait(false); }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine("Diagnostics unavailable " + ex.GetType().Name);
                try { await Task.Delay(5000, stopping).ConfigureAwait(false); }
                catch (OperationCanceledException) when (stopping.IsCancellationRequested) { return; }
                continue;
            }
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            wait.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                await _events.Reader.WaitToReadAsync(wait.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { }
        }
    }
}
