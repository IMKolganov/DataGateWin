// AppSettingsStore.cs

using System.IO;
using System.Text.Json;
using DataGateWin.CrashReporting;

namespace DataGateWin.Configuration;

public static class AppSettingsStore
{
    private static readonly string Dir =
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "DataGate"
        );

    private static readonly string FilePath =
        Path.Combine(Dir, "settings.json");

    public static AppSettings LoadSafe()
    {
        try
        {
            if (!File.Exists(FilePath))
                return new AppSettings();

            var json = File.ReadAllText(FilePath);
            var settings = JsonSerializer.Deserialize<AppSettings>(json);

            return settings ?? new AppSettings();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "AppSettingsStore.LoadSafe");
            return new AppSettings();
        }
    }

    public static void SaveSafe(AppSettings settings)
    {
        try
        {
            Directory.CreateDirectory(Dir);

            var json = JsonSerializer.Serialize(
                settings,
                new JsonSerializerOptions { WriteIndented = true }
            );

            // Atomic replace: a concurrent LoadSafe must never see a half-written file.
            var tmp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(tmp, json);
                File.Move(tmp, FilePath, overwrite: true);
            }
            finally
            {
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "AppSettingsStore.SaveSafe");
            // Intentionally ignored.
        }
    }
}