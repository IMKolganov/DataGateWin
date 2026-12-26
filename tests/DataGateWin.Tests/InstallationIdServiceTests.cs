using System.IO;
using DataGateWin.Configuration;
using DataGateWin.Services.Installation;
using Xunit;

namespace DataGateWin.Tests;

/// <summary>
/// Regression: the Windows client used to lose its installation id (stale <c>App.Settings</c> saved on exit, unreadable
/// settings.json), so every launch produced a new <c>wdg-…</c> common name and a new certificate on every server.
/// </summary>
public sealed class InstallationIdServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "dg-installid-" + Guid.NewGuid().ToString("N"));
    private string IdPath => Path.Combine(_dir, InstallationIdService.FileName);

    public InstallationIdServiceTests()
    {
        Directory.CreateDirectory(_dir);
        InstallationIdService.ResetCacheForTests();
    }

    public void Dispose()
    {
        InstallationIdService.ResetCacheForTests();
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    /// <summary>Simulates a new process: the in-memory cache is gone, only files remain.</summary>
    private InstallationIdService Restart(Func<string?>? legacy = null)
    {
        InstallationIdService.ResetCacheForTests();
        return new InstallationIdService(IdPath, legacy ?? (() => null));
    }

    [Fact]
    public void Id_IsStable_AcrossRestarts()
    {
        var first = Restart().GetOrCreate();
        var ids = Enumerable.Range(0, 5).Select(_ => Restart().GetOrCreate()).ToList();

        Assert.All(ids, id => Assert.Equal(first, id));
        Assert.True(InstallationIdService.IsValid(first));
        Assert.Equal(22, first.Length);
    }

    [Fact]
    public void StaleSettingsSavedOnExit_CannotLoseTheId()
    {
        // App.xaml.cs: App.Settings loaded at start (no id), id created during the session, FinishExit saves
        // the stale settings object. The id must live outside settings.json, so nothing in it can wipe it.
        var staleAppSettings = new AppSettings { InstallationId = null };
        var id = Restart(() => staleAppSettings.InstallationId).GetOrCreate();

        staleAppSettings.InstallationId = null; // what SaveSafe(App.Settings) writes back

        Assert.Equal(id, Restart(() => staleAppSettings.InstallationId).GetOrCreate());
    }

    [Fact]
    public void LegacyIdFromSettings_IsMigrated_SoExistingCertificatesStayValid()
    {
        const string legacy = "LegacyIdFromOldBuild01";

        var id = Restart(() => legacy).GetOrCreate();

        Assert.Equal(legacy, id);
        Assert.Equal(legacy, File.ReadAllText(IdPath).Trim());
        // Later the legacy field is wiped by an old-style save; the migrated file keeps the id.
        Assert.Equal(legacy, Restart(() => null).GetOrCreate());
    }

    [Fact]
    public void ExistingFile_WinsOverLegacySettings()
    {
        File.WriteAllText(IdPath, "FileIdWins0123456789ab");

        Assert.Equal("FileIdWins0123456789ab", Restart(() => "SomethingElseInSettings1").GetOrCreate());
    }

    [Fact]
    public void FileLockedForReading_DoesNotRegenerateOrOverwriteTheId()
    {
        const string original = "OriginalIdKeptOnLock01";
        File.WriteAllText(IdPath, original);

        string whileLocked;
        using (new FileStream(IdPath, FileMode.Open, FileAccess.Read, FileShare.None))
            whileLocked = Restart(() => null).GetOrCreate();

        // Not asserting the id returned during the lock; the file on disk must be untouched.
        Assert.False(string.IsNullOrWhiteSpace(whileLocked));
        Assert.Equal(original, File.ReadAllText(IdPath).Trim());
        Assert.Equal(original, Restart(() => null).GetOrCreate());
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("has space")]
    [InlineData("bad/slash")]
    public void GarbageFile_IsReplaced_ByValidId(string content)
    {
        File.WriteAllText(IdPath, content);

        var id = Restart().GetOrCreate();

        Assert.True(InstallationIdService.IsValid(id));
        Assert.Equal(id, File.ReadAllText(IdPath).Trim());
    }

    [Fact]
    public void UnwritableLocation_StillKeepsOneIdPerProcess()
    {
        // Parent "directory" is a file, so the id can never be persisted.
        var blocker = Path.Combine(_dir, "blocker");
        File.WriteAllText(blocker, "x");
        var svcPath = Path.Combine(blocker, InstallationIdService.FileName);
        InstallationIdService.ResetCacheForTests();

        var a = new InstallationIdService(svcPath, () => null).GetOrCreate();
        var b = new InstallationIdService(svcPath, () => null).GetOrCreate();

        Assert.Equal(a, b);
    }

    [Fact]
    public void ConcurrentCallers_GetTheSameId()
    {
        InstallationIdService.ResetCacheForTests();

        var ids = Enumerable.Range(0, 16).AsParallel()
            .Select(_ => new InstallationIdService(IdPath, () => null).GetOrCreate())
            .ToList();

        Assert.Single(ids.Distinct());
    }
}
