using System.Globalization;
using System.IO;
using System.Text;

namespace DataGateWin.Services.Logging;

public sealed record LogWindow(DateTime From, DateTime To);

/// <param name="Truncated">Older matching lines were left out.</param>
/// <param name="FilesMissing">No log file covers the requested period any more.</param>
public sealed record SessionLog(IReadOnlyList<string> Lines, bool Truncated, bool FilesMissing);

/// <summary>Cuts the daily files of <see cref="FileLogStore"/> by time (local, as written there).</summary>
public static class SessionLogReader
{
    public const int MaxLines = 2000;

    /// <summary>The line explaining a failure may be written just after the session is closed.</summary>
    public static readonly TimeSpan Tail = TimeSpan.FromSeconds(2);

    private const string FilePrefix = "datagate-";
    private const string TimeFormat = "yyyy-MM-dd HH:mm:ss.fff";

    /// <summary>Lines of one session.</summary>
    public static SessionLog Read(string directory, LogWindow window)
    {
        var to = window.To + Tail;
        var files = Files(directory)
            .Where(f => f.Day >= window.From.Date && f.Day <= to.Date)
            .ToList();
        return Collect(files, at => at >= window.From && at <= to, files.Count == 0);
    }

    /// <summary>Lines that belong to none of the sessions.</summary>
    public static SessionLog ReadOutside(string directory, IEnumerable<LogWindow> windows)
    {
        var sessions = windows.Select(w => w with { To = w.To + Tail }).ToList();
        return Collect(Files(directory), at => !sessions.Any(w => at >= w.From && at <= w.To), false);
    }

    private static List<(DateTime Day, string Path)> Files(string directory)
    {
        var files = new List<(DateTime Day, string Path)>();
        if (!Directory.Exists(directory)) return files;
        foreach (var path in Directory.EnumerateFiles(directory, FilePrefix + "*.log"))
        {
            var name = Path.GetFileNameWithoutExtension(path);
            if (DateTime.TryParseExact(name[FilePrefix.Length..], "yyyy-MM-dd",
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
                files.Add((day, path));
        }

        files.Sort((a, b) => a.Day.CompareTo(b.Day));
        return files;
    }

    private static SessionLog Collect(
        IReadOnlyList<(DateTime Day, string Path)> files, Func<DateTime, bool> wanted, bool filesMissing)
    {
        var lines = new Queue<string>();
        var truncated = false;
        foreach (var file in files)
        {
            using var reader = new StreamReader(
                new FileStream(file.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete),
                Encoding.UTF8);
            var keep = false;
            while (reader.ReadLine() is { } line)
            {
                // A line without a timestamp continues the previous one (stack traces).
                if (line.Length >= TimeFormat.Length && DateTime.TryParseExact(line[..TimeFormat.Length], TimeFormat,
                        CultureInfo.InvariantCulture, DateTimeStyles.None, out var at))
                    keep = wanted(at);
                if (!keep) continue;
                lines.Enqueue(line);
                if (lines.Count <= MaxLines) continue;
                lines.Dequeue();
                truncated = true;
            }
        }

        return new SessionLog(lines.ToList(), truncated, filesMissing);
    }
}
