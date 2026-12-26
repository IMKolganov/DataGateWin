using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using DataGateWin.Configuration;
using DataGateWin.CrashReporting;

namespace DataGateWin.Services.Installation;

/// <summary>
/// Stable per-installation id used in the OpenVPN/Xray client common name (<c>wdg-{server}-{googleId}-{id}</c>).
/// A new id means a new certificate on every server, so the id must survive restarts and must never be
/// regenerated just because another component rewrote or could not read <c>settings.json</c>.
/// </summary>
/// <remarks>
/// The id lives in its own file (<c>%LOCALAPPDATA%\DataGateWin\installation.id</c>), written atomically and never
/// overwritten once it holds a valid id. <c>AppSettings.InstallationId</c> is only read once to migrate ids issued
/// by older builds; the stale in-memory <c>App.Settings</c> object saved on exit used to wipe it.
/// </remarks>
public sealed class InstallationIdService
{
    internal const string FileName = "installation.id";
    internal const int MaxLength = 64;
    private const int ReadAttempts = 3;

    // Per-file cache + lock: several InstallationIdService instances (HomeController, payload builders)
    // must agree on one id even if the file cannot be written.
    private static readonly ConcurrentDictionary<string, string> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object Gate = new();

    private readonly string _path;
    private readonly Func<string?> _legacyIdReader;

    public InstallationIdService()
        : this(DefaultPath(), ReadLegacyIdFromSettings)
    {
    }

    internal InstallationIdService(string path, Func<string?> legacyIdReader)
    {
        _path = path;
        _legacyIdReader = legacyIdReader;
    }

    public string GetOrCreate()
    {
        if (Cache.TryGetValue(_path, out var cached))
            return cached;

        lock (Gate)
        {
            if (Cache.TryGetValue(_path, out cached))
                return cached;

            var id = ResolveId();
            Cache[_path] = id;
            return id;
        }
    }

    /// <summary>Drops the process-wide cache (tests simulate an app restart with it).</summary>
    internal static void ResetCacheForTests() => Cache.Clear();

    private string ResolveId()
    {
        var read = TryReadFile(out var existing);
        if (read == ReadResult.Valid)
            return existing!;

        // Reached only when the file is missing, empty/garbage, or temporarily unreadable.
        var migrated = ReadLegacyId();
        var id = migrated ?? NewId();

        // Do not clobber a file we merely failed to read: the id inside it may be perfectly good.
        if (read != ReadResult.Unreadable)
            TryWriteAtomic(id);

        return id;
    }

    private enum ReadResult { Missing, Invalid, Unreadable, Valid }

    private ReadResult TryReadFile(out string? id)
    {
        id = null;
        for (var attempt = 0; attempt < ReadAttempts; attempt++)
        {
            try
            {
                if (!File.Exists(_path))
                    return ReadResult.Missing;

                var text = File.ReadAllText(_path, Encoding.UTF8).Trim();
                if (!IsValid(text))
                    return ReadResult.Invalid;

                id = text;
                return ReadResult.Valid;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt < ReadAttempts - 1)
                {
                    Thread.Sleep(25);
                    continue;
                }

                CrashReporter.ReportNonFatal(ex, "InstallationIdService.Read");
                return ReadResult.Unreadable;
            }
            catch (Exception ex)
            {
                CrashReporter.ReportNonFatal(ex, "InstallationIdService.Read");
                return ReadResult.Unreadable;
            }
        }

        return ReadResult.Unreadable;
    }

    private string? ReadLegacyId()
    {
        try
        {
            var legacy = _legacyIdReader()?.Trim();
            return IsValid(legacy) ? legacy : null;
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "InstallationIdService.Legacy");
            return null;
        }
    }

    private void TryWriteAtomic(string id)
    {
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var tmp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(tmp, id, new UTF8Encoding(false));
                File.Move(tmp, _path, overwrite: true);
            }
            finally
            {
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }
        }
        catch (Exception ex)
        {
            // The in-memory cache still keeps the id stable for this process.
            CrashReporter.ReportNonFatal(ex, "InstallationIdService.Write");
        }
    }

    internal static bool IsValid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxLength)
            return false;

        foreach (var c in value)
        {
            var ok = c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_';
            if (!ok)
                return false;
        }

        return true;
    }

    private static string DefaultPath() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DataGateWin",
            FileName);

    private static string? ReadLegacyIdFromSettings() => AppSettingsStore.LoadSafe().InstallationId;

    private static string NewId() => RandomTokenUrlSafe(22);

    private static string RandomTokenUrlSafe(int length)
    {
        while (true)
        {
            var byteLen = (int)Math.Ceiling(length * 0.75);
            var bytes = RandomNumberGenerator.GetBytes(byteLen);

            var s = Convert.ToBase64String(bytes)
                .Replace("+", "-")
                .Replace("/", "_")
                .TrimEnd('=');

            if (s.Length < length)
                continue;

            s = s[..length];

            if (!s.EndsWith("-", StringComparison.Ordinal))
                return s;
        }
    }
}
