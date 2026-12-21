using Xunit;

namespace DataGateWin.Tests;

/// <summary>
/// Wiring of the Wintun traffic counters patch (server-pushed "inactive" disconnected busy sessions).
/// CI does not build the engine; the behavior itself is tested by engine/tests/WintunStatsTests.cpp.
/// </summary>
public sealed class WintunStatsOverlayContractTests
{
    [Fact]
    public void EngineBuild_PutsPatchedHeaderBeforeSubmodule()
    {
        var cmake = ReadRepoFile("engine", "CMakeLists.txt");

        Assert.Contains("cmake/WintunStatsOverlay.cmake", cmake, StringComparison.Ordinal);
        Assert.Contains("datagate_generate_wintun_stats_overlay(\"${O3_DIR}\" \"${O3_OVERLAY_DIR}\")", cmake, StringComparison.Ordinal);
        Assert.Contains("target_include_directories(ovpn3-core BEFORE PUBLIC \"${O3_OVERLAY_DIR}\")", cmake, StringComparison.Ordinal);
        Assert.Contains("add_test(NAME wintun_stats ", cmake, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("TUN_BYTES_IN")]
    [InlineData("TUN_BYTES_OUT")]
    [InlineData("TUN_PACKETS_IN")]
    [InlineData("TUN_PACKETS_OUT")]
    public void Patch_CountsEveryTunnelStatistic(string stat)
    {
        var patch = ReadRepoFile("engine", "cmake", "WintunStatsOverlay.cmake");

        Assert.Contains($"config->stats->inc_stat(SessionStats::{stat}, ", patch, StringComparison.Ordinal);
    }

    [Fact]
    public void Patch_FailsConfigureInsteadOfBuildingUnpatched()
    {
        var patch = ReadRepoFile("engine", "cmake", "WintunStatsOverlay.cmake");

        // Anchor missing or ambiguous, and upstream already counting.
        Assert.Equal(2, patch.Split("message(FATAL_ERROR").Length - 1);
        Assert.Contains("_first EQUAL -1 OR NOT _first EQUAL _last", patch, StringComparison.Ordinal);
        Assert.Contains("_header MATCHES \"TUN_BYTES\"", patch, StringComparison.Ordinal);
    }

    private static string ReadRepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "DataGateWin.sln")))
            dir = dir.Parent;

        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine([dir.FullName, .. parts]));
    }
}
