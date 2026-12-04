using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Text;

namespace DataGateWin.Services.Logging;

/// <summary>Summary of what is currently stored on disk (for the Settings page).</summary>
public sealed record LogStorageInfo(
    string Directory,
    int FileCount,
    long TotalBytes,
    DateTime? OldestDay,
    DateTime? NewestDay,
    string? LatestFilePath);

/// <summary>
/// Persists the application + engine journal to one file per day
/// (<c>datagate-yyyy-MM-dd.log</c>) and drops files older than <see cref="RetentionDays"/>.
/// UI-free; writes are queued and flushed by a background timer so log floods never block callers.
/// </summary>
public sealed class FileLogStore : IDisposable
{
    public const int DefaultRetentionDays = 3;
    public const int MinRetentionDays = 1;
    public const int MaxRetentionDays = 30;

    private const string FilePrefix = "datagate-";
    private const string FileExt = ".log";
    private const string DayFormat = "yyyy-MM-dd";
    private const int MaxQueuedLines = 20_000;
    private const long MaxFileBytes = 50L * 1024 * 1024;

    private readonly ConcurrentQueue<(DateTime At, string Line)> _queue = new();
    private readonly object _ioLock = new();
    private Timer? _timer;
    private int _queued;
    private DateTime _lastPurgeDay = DateTime.MinValue;
    private bool _disposed;

    public FileLogStore(string directory)
    {
        Directory = directory;
    }

    public static string DefaultDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "DataGateWin",
        "logs");

    /// <summary>Process-wide store used by the UI.</summary>
    public static FileLogStore Default { get; } = CreateDefault();

    public string Directory { get; }

    public bool Enabled { get; set; } = true;

    public int RetentionDays { get; set; } = DefaultRetentionDays;

    public static int ClampRetention(int days)
        => Math.Clamp(days, MinRetentionDays, MaxRetentionDays);

    public void Configure(bool enabled, int retentionDays)
    {
        Enabled = enabled;
        RetentionDays = ClampRetention(retentionDays);
        if (enabled)
            Purge();
    }

    /// <summary>Queue one line. Never throws.</summary>
    public void Write(string? line)
    {
        if (!Enabled || _disposed || string.IsNullOrEmpty(line))
            return;

        try
        {
            if (Interlocked.Increment(ref _queued) > MaxQueuedLines)
            {
                Interlocked.Decrement(ref _queued);
                return;
            }

            _queue.Enqueue((DateTime.Now, LogRedactor.Redact(line)));
            _timer ??= new Timer(_ => Flush(), null, 1000, 1000);
        }
        catch
        {
            // logging must never break the app
        }
    }

    /// <summary>Write queued lines to disk (also called on process exit).</summary>
    public void Flush()
    {
        lock (_ioLock)
        {
            try
            {
                if (_queue.IsEmpty)
                    return;

                System.IO.Directory.CreateDirectory(Directory);
                PurgeIfNewDay();

                string? currentPath = null;
                StreamWriter? writer = null;
                try
                {
                    while (_queue.TryDequeue(out var item))
                    {
                        Interlocked.Decrement(ref _queued);
                        var path = PathForDay(item.At);
                        if (!string.Equals(path, currentPath, StringComparison.Ordinal))
                        {
                            writer?.Dispose();
                            writer = null;
                            currentPath = path;
                            if (File.Exists(path) && new FileInfo(path).Length > MaxFileBytes)
                                continue;
                            writer = new StreamWriter(
                                new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite),
                                new UTF8Encoding(false));
                        }

                        writer?.WriteLine(
                            item.At.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture) + " " + item.Line);
                    }
                }
                finally
                {
                    writer?.Dispose();
                }
            }
            catch
            {
                // disk full / locked: drop silently
            }
        }
    }

    /// <summary>Delete daily files older than <see cref="RetentionDays"/> (today counts as day 1).</summary>
    public int Purge()
    {
        lock (_ioLock)
        {
            return PurgeCore(DateTime.Now);
        }
    }

    public LogStorageInfo GetInfo()
    {
        Flush();
        lock (_ioLock)
        {
            var count = 0;
            long bytes = 0;
            DateTime? oldest = null, newest = null;
            string? latest = null;
            try
            {
                if (System.IO.Directory.Exists(Directory))
                {
                    foreach (var file in System.IO.Directory.EnumerateFiles(Directory, FilePrefix + "*" + FileExt))
                    {
                        if (!TryParseDay(file, out var day))
                            continue;
                        count++;
                        try { bytes += new FileInfo(file).Length; } catch { /* ignore */ }
                        if (oldest is null || day < oldest) oldest = day;
                        if (newest is null || day > newest) { newest = day; latest = file; }
                    }
                }
            }
            catch
            {
                // report what we have
            }

            return new LogStorageInfo(Directory, count, bytes, oldest, newest, latest);
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        try { _timer?.Dispose(); } catch { /* ignore */ }
        Flush();
        _disposed = true;
    }

    private void PurgeIfNewDay()
    {
        var today = DateTime.Now.Date;
        if (today == _lastPurgeDay)
            return;
        PurgeCore(DateTime.Now);
    }

    private int PurgeCore(DateTime now)
    {
        _lastPurgeDay = now.Date;
        var removed = 0;
        try
        {
            if (!System.IO.Directory.Exists(Directory))
                return 0;

            var oldestKept = now.Date.AddDays(-(ClampRetention(RetentionDays) - 1));
            foreach (var file in System.IO.Directory.EnumerateFiles(Directory, FilePrefix + "*" + FileExt))
            {
                if (!TryParseDay(file, out var day) || day >= oldestKept)
                    continue;
                try
                {
                    File.Delete(file);
                    removed++;
                }
                catch
                {
                    // in use: next pass
                }
            }
        }
        catch
        {
            // ignore
        }

        return removed;
    }

    private string PathForDay(DateTime at)
        => Path.Combine(Directory, FilePrefix + at.ToString(DayFormat, CultureInfo.InvariantCulture) + FileExt);

    private static bool TryParseDay(string path, out DateTime day)
    {
        var name = Path.GetFileNameWithoutExtension(path);
        if (name.StartsWith(FilePrefix, StringComparison.Ordinal)
            && DateTime.TryParseExact(
                name[FilePrefix.Length..],
                DayFormat,
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out day))
            return true;

        day = default;
        return false;
    }

    private static FileLogStore CreateDefault()
    {
        var store = new FileLogStore(DefaultDirectory);
        AppDomain.CurrentDomain.ProcessExit += (_, _) => store.Flush();
        return store;
    }
}
