namespace DataGateWin.Configuration;

public sealed class AppSettings
{
    public string Theme { get; set; } = "Dark";

    /// <summary>UI language: <c>system</c> (follow Windows display language) or a supported code from <see cref="Localization.UiLocale"/> (same list as the Android app).</summary>
    public string UiLanguage { get; set; } = "system";

    /// <summary>
    /// Legacy. The installation id now lives in <c>%LOCALAPPDATA%\DataGateWin\installation.id</c>
    /// (<c>InstallationIdService</c>); this value is only read once to migrate ids issued by older builds.
    /// Saving a stale <see cref="AppSettings"/> must not be able to lose the id.
    /// </summary>
    public string? InstallationId { get; set; }

    /// <summary>Home: pick best WSS server automatically (Linux default).</summary>
    public bool HomeVpnAutoPickServer { get; set; } = true;

    /// <summary>Home: when <see cref="HomeVpnAutoPickServer"/> is false, OpenVPN server id from get-all-with-status.</summary>
    public int HomeVpnManualServerId { get; set; }

    /// <summary>Home server map is unfolded; the user may hide it.</summary>
    public bool HomeServerMapExpanded { get; set; } = true;

    /// <summary>Home: imported profile selected in “Imported profile…” mode.</summary>
    public Guid? HomeVpnImportedProfileId { get; set; }

    /// <summary>Home: show the engine journal under the live traffic graph. Hidden by default.</summary>
    public bool HomeShowEngineLogs { get; set; }

    /// <summary>Save the application + engine journal to disk (<c>%LOCALAPPDATA%\DataGateWin\logs</c>).</summary>
    public bool FileLoggingEnabled { get; set; } = true;

    /// <summary>How many days of log files to keep (today counts as day 1).</summary>
    public int LogRetentionDays { get; set; } = 3;

    /// <summary>Holiday look in December, January and February; on unless the user turns it off.</summary>
    public bool NewYearThemeEnabled { get; set; } = true;

    /// <summary>Newest announcement the user has opened on this PC.</summary>
    public int AnnouncementsLastSeenId { get; set; }
}
