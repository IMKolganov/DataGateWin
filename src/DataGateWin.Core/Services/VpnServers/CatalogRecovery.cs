using DataGateWin.CrashReporting;

namespace DataGateWin.Services.VpnServers;

/// <summary>One coordinator per HomeController. Catalog selection remains inside the engine start lock.</summary>
public sealed class CatalogRecovery
{
    private readonly object _gate = new();
    private Guid? _session, _attempt;
    private int? _server, _from;
    private string? _protocol;
    private int _original, _retries, _sequence;
    private long _since, _connected;
    private bool _transport, _auto, _pending, _established;
    private double _sample;
    private readonly HashSet<int> _failed = [];
    internal Func<DiagnosticPolicy?> Settings { get; init; } = () => ClientDiagnostics.Policy;
    internal Action<object, bool, double> Emit { get; init; } = ClientDiagnostics.Record;

    public int? HandshakeMs
    {
        get
        {
            lock (_gate)
                return _auto && _session != null && _server != null && Settings() is { Recovery.Enabled: true } p
                    ? p.HandshakeMs : null;
        }
    }

    private void Report(string type, string? reason = null, long? duration = null)
    {
        if (!_session.HasValue) return;
        var user = reason == "UserCancelled";
        var failure = reason != null && !user;
        Emit(new
        {
            schemaVersion = 1, reportId = Guid.NewGuid(), connectionSessionId = _session,
            attemptId = _attempt, sequenceNumber = ++_sequence, occurredAtUtc = DateTimeOffset.UtcNow,
            eventType = type, severity = failure ? "Warning" : "Info",
            client = new { platform = "Windows", version = ClientIdentity.Version, osVersion = Environment.OSVersion.Version.ToString() },
            connection = new { serverId = _server, protocol = _protocol, selectionMode = _auto ? "Automatic" : "Manual", connectedDurationMs = duration },
            failure = reason == null ? null : new { reason, userInitiated = user },
            recovery = _from.HasValue ? new { originalServerId = _from, newServerId = _server, recovered = type == "FailoverSucceeded" } : null
        }, failure, _sample);
    }

    public void Begin(bool automatic)
    {
        lock (_gate)
        {
            Cancel();
            _auto = automatic;
            _session = Guid.NewGuid();
            _sample = Random.Shared.NextDouble();
            _sequence = _original = _retries = 0;
            _since = _connected = 0;
            _server = _from = null;
            _protocol = null;
            _attempt = null;
            _established = _pending = false;
            _failed.Clear();
            Report("ConnectionRequested");
        }
    }

    public void Selected(int id, bool xray = false)
    {
        lock (_gate)
        {
            if (_session == null) return;
            if (_original == 0) _original = id;
            _server = id;
            _protocol = xray ? "Xray" : "OpenVPN";
            _pending = false;
            _attempt = Guid.NewGuid();
            Report("ConnectionAttemptStarted");
        }
    }

    public void Connected()
    {
        lock (_gate)
        {
            if (_session == null || _connected != 0) return;
            _connected = Environment.TickCount64;
            Report(_established ? "ReconnectSucceeded" : "ConnectionEstablished");
            if (_from.HasValue) Report("FailoverSucceeded");
            _established = true;
            _pending = false;
            _from = null;
            _original = _server ?? 0;
            _since = _retries = 0;
            _failed.Clear();
        }
    }

    public void Lost(string reason)
    {
        lock (_gate)
        {
            if (_session == null || _pending || !_server.HasValue) return;
            var now = Environment.TickCount64;
            if (_connected != 0) Report("ConnectionLost", reason, Math.Clamp(now - _connected, 0, 2592000000L));
            else Report("ConnectionAttemptFailed", reason);
            if (_from.HasValue) Report("FailoverFailed", reason);
            _from = null;
            _connected = 0;
            if (_since == 0) _since = now;
            _transport = reason is "VpnHandshakeTimeout" or "BridgeDisconnected" or "ConnectionReset" or "TcpTimeout";
            _pending = true;
        }
    }

    // Null delegates to legacy selection. Zero terminates a completed recovery cycle.
    internal int? Next(IReadOnlyList<int> eligible)
    {
        lock (_gate)
        {
            if (!_pending || !_transport || HandshakeMs == null || Settings() is not { Recovery.Enabled: true } p) return null;
            var decision = RecoveryPlanner.Decide(p.Recovery, new(_original, RecoveryPlanner.Mode.Auto,
                RecoveryPlanner.Failure.Transport, true, true, Environment.TickCount64 - _since, _retries, _failed), eligible);
            if (decision.ServerId is not int id)
            {
                var outcome = decision.Action switch
                {
                    RecoveryPlanner.Action.AllServersFailed => "AllServersFailed",
                    RecoveryPlanner.Action.NoEligibleServers => "NoEligibleServers",
                    _ => "RecoveryBudgetExhausted"
                };
                End(outcome, outcome);
                return 0;
            }
            if (id == _original) _retries++;
            else _failed.Add(id);
            if (_server != id)
            {
                _from = _server;
                _server = id;
                Report("FailoverStarted");
            }
            else Report("ReconnectStarted");
            _pending = false;
            return id;
        }
    }

    public void Cancel()
    {
        lock (_gate) End(_connected != 0 ? "UserDisconnected" : "UserCancelled", "UserCancelled");
    }

    public void End(string type, string reason)
    {
        lock (_gate)
        {
            Report(type, reason);
            _session = null;
        }
    }
}
