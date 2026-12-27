namespace DataGateWin.Services;

internal sealed record DiagnosticReceipt(Guid ReportId, DiagnosticReceipt.Status Result)
{
    internal enum Status { Accepted, Duplicate, Rejected, RetryLater, Unknown }
    internal enum Disposition { Remove, Retain }

    // Resolve one persisted report against its own batch response. Empty for transport failures.
    internal static Disposition Resolve(Guid id, IReadOnlyList<DiagnosticReceipt> receipts)
    {
        Status? status = null;
        foreach (var receipt in receipts)
        {
            if (receipt.ReportId != id) continue;
            if (status.HasValue) return Disposition.Retain;
            status = receipt.Result;
        }
        return status switch
        {
            Status.Accepted or Status.Duplicate or Status.Rejected => Disposition.Remove,
            _ => Disposition.Retain
        };
    }
}
