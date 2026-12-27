using DataGateWin.Services;
using static DataGateWin.Services.DiagnosticReceipt;
using Xunit;

namespace DataGateWin.Tests;

public sealed class DiagnosticReceiptTests
{
    private readonly Guid id = Guid.NewGuid();
    private readonly Guid other = Guid.NewGuid();

    [Fact]
    public void PartialBatchUsesIdsRegardlessOfOrder()
    {
        DiagnosticReceipt[] batch = [new(other, Status.Accepted), new(id, Status.RetryLater)];
        Assert.Equal(Disposition.Retain, Resolve(id, batch));
        Assert.Equal(Disposition.Remove, Resolve(other, batch));
        Assert.Equal(Disposition.Retain, Resolve(Guid.NewGuid(), batch));
    }

    [Fact]
    public void LostResponseThenReplay()
    {
        Assert.Equal(Disposition.Retain, Resolve(id, []));
        Assert.Equal(Disposition.Remove, Resolve(id, [new(id, Status.Duplicate)]));
    }

    [Fact]
    public void AmbiguousOrUnsupportedReplyCannotDelete()
    {
        Assert.Equal(Disposition.Retain, Resolve(id, [new(id, Status.Accepted), new(id, Status.Rejected)]));
        Assert.Equal(Disposition.Retain, Resolve(id, [new(id, Status.Unknown)]));
        Assert.Equal(Disposition.Remove, Resolve(id, [new(id, Status.Rejected)]));
    }
}
