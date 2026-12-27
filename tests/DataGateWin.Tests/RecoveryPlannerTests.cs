using Xunit;
using static DataGateWin.Services.VpnServers.RecoveryPlanner;
using Action = DataGateWin.Services.VpnServers.RecoveryPlanner.Action;

namespace DataGateWin.Tests;

public sealed class RecoveryPlannerTests
{
    private readonly int[] ids = [45, 51, 62];
    private readonly Policy on = new(Enabled: true);
    private readonly Policy onManual = new(Enabled: true, AllowManual: true);
    private readonly Cycle cycle = new(45, Mode.Auto, Failure.Transport, true, true, 1000, 2, new HashSet<int>());

    [Fact]
    public void MissingPolicyKeepsLegacy()
    {
        Assert.Equal(new Decision(Action.Legacy), Decide(null, cycle, ids));
    }

    [Fact]
    public void DisabledByDefault()
    {
        Assert.Equal(new Decision(Action.Legacy), Decide(new Policy(), cycle, ids));
    }

    [Fact]
    public void ImportedNeverSwitches()
    {
        var input = cycle with { Mode = Mode.Imported };
        Assert.Equal(new Decision(Action.Legacy), Decide(on, input, ids));
    }

    [Fact]
    public void ManualNeedsUserConsent()
    {
        var input = cycle with { Mode = Mode.Manual };
        Assert.Equal(new Decision(Action.Legacy), Decide(onManual, input, ids));
    }

    [Fact]
    public void ManualNeedsBackendPermission()
    {
        var input = cycle with { Mode = Mode.Manual, ManualOptIn = true };
        Assert.Equal(new Decision(Action.Legacy), Decide(on, input, ids));
    }

    [Fact]
    public void ManualWithBothPermissions()
    {
        var input = cycle with { Mode = Mode.Manual, ManualOptIn = true };
        Assert.Equal(new Decision(Action.TryAlternative, 51), Decide(onManual, input, ids));
    }

    [Fact]
    public void Cancelled()
    {
        var input = cycle with { Desired = false };
        Assert.Equal(new Decision(Action.Ignore), Decide(on, input, ids));
    }

    [Fact]
    public void OldCallback()
    {
        var input = cycle with { Stale = true };
        Assert.Equal(new Decision(Action.Ignore), Decide(on, input, ids));
    }

    [Fact]
    public void EngineOwnsRetry()
    {
        var input = cycle with { InFlight = true };
        Assert.Equal(new Decision(Action.Ignore), Decide(on, input, ids));
    }

    [Fact]
    public void AccessRevokedEvenWhileOffline()
    {
        var input = cycle with { Failure = Failure.AccessDenied, NetworkAvailable = false };
        Assert.Equal(new Decision(Action.Stop), Decide(on, input, ids));
    }

    [Fact]
    public void AuthChallenge()
    {
        var input = cycle with { Failure = Failure.Auth };
        Assert.Equal(new Decision(Action.Stop), Decide(on, input, ids));
    }

    [Fact]
    public void AdapterFailure()
    {
        var input = cycle with { Failure = Failure.Local };
        Assert.Equal(new Decision(Action.Stop), Decide(on, input, ids));
    }

    [Fact]
    public void UnknownFailure()
    {
        var input = cycle with { Failure = Failure.Unknown };
        Assert.Equal(new Decision(Action.Legacy), Decide(on, input, ids));
    }

    [Fact]
    public void WaitOffline()
    {
        var input = cycle with { NetworkAvailable = false };
        Assert.Equal(new Decision(Action.WaitNetwork), Decide(on, input, null));
    }

    [Fact]
    public void ResumeAfterNetworkLoss()
    {
        var input = cycle with { Failure = Failure.NetworkLost, OriginalRetries = 0 };
        Assert.Equal(new Decision(Action.RetryOriginal, 45), Decide(on, input, ids));
    }

    [Fact]
    public void LastSameServerRetry()
    {
        var input = cycle with { OriginalRetries = 1 };
        Assert.Equal(new Decision(Action.RetryOriginal, 45), Decide(on, input, ids));
    }

    [Fact]
    public void SwitchAfterRetries()
    {
        Assert.Equal(new Decision(Action.TryAlternative, 51), Decide(on, cycle, ids));
    }

    [Fact]
    public void SkipUnavailableOriginal()
    {
        var input = cycle with { OriginalRetries = 0 };
        Assert.Equal(new Decision(Action.TryAlternative, 62), Decide(on, input, [62]));
    }

    [Fact]
    public void CatalogFetchFailed()
    {
        Assert.Equal(new Decision(Action.CatalogUnavailable), Decide(on, cycle, null));
    }

    [Fact]
    public void NoAccessToAnyServer()
    {
        Assert.Equal(new Decision(Action.NoEligibleServers), Decide(on, cycle, []));
    }

    [Fact]
    public void SkipRepeatedAndReorderedServers()
    {
        var input = cycle with { FailedAlternatives = new HashSet<int> { 51 } };
        Assert.Equal(new Decision(Action.TryAlternative, 62), Decide(on, input, [51, 51, 45, 62]));
    }

    [Fact]
    public void EveryAvailableServerFailed()
    {
        var input = cycle with { FailedAlternatives = new HashSet<int> { 51, 62 } };
        Assert.Equal(new Decision(Action.AllServersFailed), Decide(on, input, ids));
    }

    [Fact]
    public void MoreServersRemainAfterLimit()
    {
        var input = cycle with { FailedAlternatives = new HashSet<int> { 51, 62, 70 } };
        Assert.Equal(new Decision(Action.BudgetExhausted), Decide(on, input, [45, 51, 62, 70, 81]));
    }

    [Fact]
    public void AtTimeLimit()
    {
        var input = cycle with { ActiveElapsedMs = 60000 };
        Assert.Equal(new Decision(Action.BudgetExhausted), Decide(on, input, ids));
    }

    [Fact]
    public void NoAlternativesAllowed()
    {
        Assert.Equal(new Decision(Action.BudgetExhausted), Decide(new Policy(Enabled: true, Alternatives: 0), cycle, ids));
    }

    [Fact]
    public void FullCycleSkipsFailedServersEvenWhenLoadChanges()
    {
        var input = cycle with { OriginalRetries = 0 };
        for (int i = 0; i < 2; i++)
        {
            Assert.Equal(new Decision(Action.RetryOriginal, 45), Decide(on, input, ids));
            input = input with { OriginalRetries = input.OriginalRetries + 1 };
        }
        foreach (var next in new[] { 51, 62 })
        {
            Assert.Equal(new Decision(Action.TryAlternative, next), Decide(on, input, [51, 45, 51, 62]));
            input = input with { FailedAlternatives = input.FailedAlternatives.Append(next).ToHashSet() };
        }
        Assert.Equal(new Decision(Action.AllServersFailed), Decide(on, input, ids.Reverse().ToArray()));
        Assert.Equal(new Decision(Action.Ignore), Decide(on, input with { Desired = false }, ids));
    }

    [Fact]
    public void TimeBudgetAndRetryBoundaries()
    {
        var noRetry = on with { Retries = 0 };
        var input = cycle with { OriginalRetries = 0, ActiveElapsedMs = on.BudgetMs - 1 };
        Assert.Equal(new Decision(Action.TryAlternative, 51), Decide(noRetry, input, ids));
        var expired = input with { ActiveElapsedMs = on.BudgetMs };
        Assert.Equal(new Decision(Action.BudgetExhausted), Decide(on, expired, ids));
        Assert.Equal(new Decision(Action.Stop), Decide(on, expired with { Failure = Failure.Auth }, ids));
    }
}
