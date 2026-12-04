using System.Text.Json;
using DataGateWin.CrashReporting;

namespace DataGateWin.Services.Traffic;

/// <summary>One established VPN session. <see cref="EndedUtc"/> is null while it is still up.</summary>
public sealed class ConnectionJournalEntry
{
    /// <summary>The engine's session GUID; a locally generated one until the engine reports.</summary>
    public Guid SessionId { get; set; } = Guid.NewGuid();
    /// <summary>Totals come from the engine; adapter counters are only the fallback.</summary>
    public bool EngineCounted { get; set; }
    public string Key { get; set; } = "";
    public string ServerName { get; set; } = "";
    public DateTimeOffset StartedUtc { get; set; }
    public DateTimeOffset? EndedUtc { get; set; }
    /// <summary>Last time the session was seen alive; closes entries left open by a crash or kill.</summary>
    public DateTimeOffset LastSeenUtc { get; set; }
    public long BytesIn { get; set; }
    public long BytesOut { get; set; }

    public ConnectionJournalEntry Clone() => (ConnectionJournalEntry)MemberwiseClone();
}

/// <summary>
/// Persistent history of VPN sessions. Lives as long as the app (not the Home page),
/// so traffic is counted while the user is on another page or the window is in the tray.
/// </summary>
public sealed class ConnectionJournal : IDisposable
{
    public const int MaxEntries = 500;
    private const int SamplesPerSave = 10;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly object _gate = new();
    private readonly string _path;
    private readonly Func<VpnAdapterCounters?> _sample;
    private readonly Func<DateTimeOffset> _clock;
    private readonly TimeSpan? _interval;
    private readonly List<ConnectionJournalEntry> _entries;
    private ConnectionJournalEntry? _active;
    private VpnAdapterCounters? _last;
    private Timer? _timer;
    private int _sampling;
    private int _unsavedSamples;

    /// <summary>Raised on any change, possibly from a background thread.</summary>
    public event Action? Changed;

    /// <param name="interval">Null disables the timer; callers then drive <see cref="Sample"/> themselves.</param>
    public ConnectionJournal(
        string path,
        Func<VpnAdapterCounters?> sample,
        Func<DateTimeOffset> clock,
        TimeSpan? interval)
    {
        _path = path;
        _sample = sample;
        _clock = clock;
        _interval = interval;
        _entries = Load();
    }

    public static ConnectionJournal CreateDefault()
    {
        var sampler = new VpnAdapterTrafficSampler();
        return new ConnectionJournal(
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "DataGateWin",
                "connection-history.json"),
            () => sampler.TryRead().Counters,
            () => DateTimeOffset.UtcNow,
            TimeSpan.FromSeconds(1));
    }

    /// <summary>Identity of a connection target: catalog servers by id, imported profiles by name.</summary>
    public static string KeyFor(int serverId, string? serverName)
        => serverId > 0 ? "server:" + serverId : "profile:" + (serverName ?? "").Trim();

    /// <summary>Safe to call repeatedly with the same state.</summary>
    public void Observe(bool connected, int serverId, string? serverName)
    {
        var changed = false;
        lock (_gate)
        {
            if (!connected)
            {
                changed = CloseActive();
            }
            else
            {
                var known = serverId > 0 || !string.IsNullOrWhiteSpace(serverName);
                var key = KeyFor(serverId, serverName);
                // Missing identity during an open session is not a new connection.
                if (_active is null || (known && _active.Key != key))
                {
                    CloseActive();
                    var now = _clock();
                    _active = new ConnectionJournalEntry
                    {
                        Key = key,
                        ServerName = serverName?.Trim() ?? "",
                        StartedUtc = now,
                        LastSeenUtc = now,
                    };
                    _entries.Add(_active);
                    if (_entries.Count > MaxEntries)
                        _entries.RemoveRange(0, _entries.Count - MaxEntries);
                    _last = null;
                    Save();
                    if (_interval is { } interval)
                        _timer = new Timer(_ => Sample(), null, TimeSpan.Zero, interval);
                    changed = true;
                }
            }
        }

        if (changed) Changed?.Invoke();
    }

    public void Sample()
    {
        if (Interlocked.Exchange(ref _sampling, 1) != 0) return;
        try
        {
            ConnectionJournalEntry? target;
            lock (_gate) target = _active;
            if (target is null) return;

            var now = _sample();
            lock (_gate)
            {
                if (!ReferenceEquals(_active, target)) return;
                if (now is { } counters && !target.EngineCounted)
                {
                    // A different adapter or a counter reset only moves the baseline.
                    if (_last is { } last && string.Equals(last.Name, counters.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        target.BytesIn += Math.Max(0, counters.BytesReceived - last.BytesReceived);
                        target.BytesOut += Math.Max(0, counters.BytesSent - last.BytesSent);
                    }

                    _last = counters;
                }

                target.LastSeenUtc = _clock();
                if (++_unsavedSamples >= SamplesPerSave)
                    Save();
            }

            Changed?.Invoke();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "ConnectionJournal.Sample");
        }
        finally
        {
            Volatile.Write(ref _sampling, 0);
        }
    }

    /// <summary>
    /// Engine totals for one session. They replace the adapter estimate, and the final report
    /// may arrive after the UI has already closed the entry.
    /// </summary>
    public void Report(Guid sessionId, long bytesIn, long bytesOut, bool final)
    {
        lock (_gate)
        {
            var entry = _entries.LastOrDefault(e => e.EngineCounted && e.SessionId == sessionId);
            if (entry is null)
            {
                // Only a live report may claim the open entry; a stale final one must not.
                if (final || _active is null || _active.EngineCounted) return;
                entry = _active;
                entry.SessionId = sessionId;
                entry.EngineCounted = true;
                Save();
            }
            else if (!final && _active is { EngineCounted: false } && !ReferenceEquals(entry, _active))
            {
                // The same engine session showed up again (UI reconnected to it): continue its entry.
                _entries.Remove(_active);
                entry.EndedUtc = null;
                _active = entry;
                Save();
            }

            entry.BytesIn = Math.Max(0, bytesIn);
            entry.BytesOut = Math.Max(0, bytesOut);
            if (ReferenceEquals(entry, _active))
            {
                entry.LastSeenUtc = _clock();
                if (final || ++_unsavedSamples >= SamplesPerSave)
                    Save();
            }
            else
            {
                Save();
            }
        }

        Changed?.Invoke();
    }

    /// <summary>Newest first. A null key returns every connection.</summary>
    public IReadOnlyList<ConnectionJournalEntry> List(string? key = null)
    {
        lock (_gate)
            return _entries
                .Where(e => key is null || e.Key == key)
                .Reverse()
                .Select(e => e.Clone())
                .ToList();
    }

    public void Dispose()
    {
        lock (_gate)
            CloseActive();
    }

    private bool CloseActive()
    {
        _timer?.Dispose();
        _timer = null;
        _last = null;
        if (_active is null) return false;
        _active.EndedUtc = _active.LastSeenUtc = _clock();
        _active = null;
        Save();
        return true;
    }

    private List<ConnectionJournalEntry> Load()
    {
        try
        {
            if (!File.Exists(_path)) return [];
            var list = JsonSerializer.Deserialize<List<ConnectionJournalEntry>>(File.ReadAllText(_path), JsonOptions)
                       ?? [];
            list.RemoveAll(e => e is null);
            foreach (var entry in list)
                entry.EndedUtc ??= entry.LastSeenUtc;
            return list;
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "ConnectionJournal.Load");
            return [];
        }
    }

    private void Save()
    {
        _unsavedSamples = 0;
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var temp = _path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(_entries, JsonOptions));
            File.Move(temp, _path, overwrite: true);
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "ConnectionJournal.Save");
        }
    }
}
