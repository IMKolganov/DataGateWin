namespace DataGateWin.Services.VpnServers;

/// <summary>Pure decision after a failed attempt. Never starts an engine or requests a profile.</summary>
internal static class RecoveryPlanner
{
    internal enum Mode { Auto, Manual, Imported }
    internal enum Failure { Transport, NetworkLost, AccessDenied, Auth, Local, Unknown }
    internal enum Action
    {
        Legacy, Ignore, Stop, WaitNetwork, RetryOriginal, TryAlternative,
        CatalogUnavailable, NoEligibleServers, AllServersFailed, BudgetExhausted
    }

    // Only a supported, validated, unexpired policy may reach the planner. Otherwise pass null.
    internal sealed record Policy(bool Enabled = false, bool AllowManual = false,
        int Retries = 2, int Alternatives = 3, long BudgetMs = 60_000);

    internal sealed record Cycle(int OriginalId, Mode Mode, Failure Failure, bool Desired,
        bool NetworkAvailable, long ActiveElapsedMs, int OriginalRetries,
        IReadOnlySet<int> FailedAlternatives, bool InFlight = false, bool Stale = false,
        bool ManualOptIn = false);

    internal readonly record struct Decision(Action Action, int? ServerId = null);

    // Eligible IDs are ranked by the existing selector. Null means the catalog could not be read.
    internal static Decision Decide(Policy? policy, Cycle cycle, IReadOnlyList<int>? eligibleIds)
    {
        if (cycle.Stale || !cycle.Desired || cycle.InFlight) return new(Action.Ignore);
        if (policy is not { Enabled: true } || cycle.Mode == Mode.Imported ||
            (cycle.Mode == Mode.Manual && !(policy.AllowManual && cycle.ManualOptIn)))
            return new(Action.Legacy);
        if (cycle.Failure is Failure.AccessDenied or Failure.Auth or Failure.Local) return new(Action.Stop);
        if (cycle.Failure is not (Failure.Transport or Failure.NetworkLost)) return new(Action.Legacy);
        if (!cycle.NetworkAvailable) return new(Action.WaitNetwork);
        if (cycle.ActiveElapsedMs >= policy.BudgetMs) return new(Action.BudgetExhausted);
        if (eligibleIds is null) return new(Action.CatalogUnavailable);
        if (eligibleIds.Count == 0) return new(Action.NoEligibleServers);
        if (cycle.FailedAlternatives.Count == 0 && cycle.OriginalRetries < policy.Retries &&
            eligibleIds.Contains(cycle.OriginalId))
            return new(Action.RetryOriginal, cycle.OriginalId);
        foreach (var id in eligibleIds)
        {
            if (id == cycle.OriginalId || cycle.FailedAlternatives.Contains(id)) continue;
            if (cycle.FailedAlternatives.Count >= policy.Alternatives) return new(Action.BudgetExhausted);
            return new(Action.TryAlternative, id);
        }
        return new(Action.AllServersFailed);
    }
}
