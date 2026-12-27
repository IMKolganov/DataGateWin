using DataGateWin.Services.Announcements;
using DataGateWin.Services.Ui;
using Xunit;

namespace DataGateWin.Tests;

public sealed class AnnouncementsCenterTests
{
    private sealed class FakeApi : IAnnouncementsApiClient
    {
        public List<Announcement> Items { get; } = [];
        public List<int[]> Marked { get; } = [];
        public bool FailMarking { get; set; }
        public TaskCompletionSource? Hold { get; set; }

        public async Task<IReadOnlyList<Announcement>> GetLatestAsync(CancellationToken ct)
        {
            if (Hold is not null)
                await Hold.Task;
            return Items.ToList();
        }

        public Task MarkReadAsync(IReadOnlyList<int> ids, CancellationToken ct)
        {
            if (FailMarking)
                throw new InvalidOperationException("offline");
            Marked.Add(ids.ToArray());
            return Task.CompletedTask;
        }
    }

    private static Announcement Item(int id, bool? isRead) => new(id, "t", "m", "", isRead);

    [Fact]
    public async Task Unread_IgnoresServerReadAndLocallySeen()
    {
        var api = new FakeApi();
        api.Items.AddRange([Item(3, false), Item(2, true), Item(1, null)]);
        var center = new AnnouncementsCenter(api, lastSeenId: 1, _ => { });

        await center.RefreshAsync();

        Assert.Equal(1, center.State.UnreadCount);
    }

    [Fact]
    public async Task MarkAllSeen_SavesNewestAndTellsServerOnce()
    {
        var api = new FakeApi();
        api.Items.AddRange([Item(5, false), Item(4, true)]);
        var saved = 0;
        var center = new AnnouncementsCenter(api, 0, id => saved = id);

        await center.RefreshAsync();
        await center.MarkAllSeenAsync();
        await center.RefreshAsync();

        Assert.Equal(5, saved);
        Assert.Equal(0, center.State.UnreadCount);
        Assert.Equal([5], Assert.Single(api.Marked));
    }

    [Fact]
    public async Task FailedMark_IsSentOnNextRefresh()
    {
        var api = new FakeApi { FailMarking = true };
        api.Items.Add(Item(7, false));
        var center = new AnnouncementsCenter(api, 0, _ => { });
        await center.RefreshAsync();
        await center.MarkAllSeenAsync();

        api.FailMarking = false;
        await center.RefreshAsync();

        Assert.Equal([7], Assert.Single(api.Marked));
    }

    [Fact]
    public async Task Reset_DiscardsRefreshStillInFlight()
    {
        var api = new FakeApi { Hold = new TaskCompletionSource() };
        api.Items.Add(Item(1, false));
        var center = new AnnouncementsCenter(api, 0, _ => { });
        var refresh = center.RefreshAsync();

        center.Reset();
        api.Hold.SetResult();
        await refresh;

        Assert.Empty(center.State.Items);
    }

    [Fact]
    public void Parse_SkipsBrokenEntriesAndKeepsDateText()
    {
        var items = AnnouncementsApiClient.Parse(
            """{"data":{"items":[{"id":1,"title":null,"message":" hi ","createdAt":"2026-12-28T10:00:00+03:00"},{"id":0,"title":"x"},7,{"id":2,"title":"b","isRead":true}]}}""");

        Assert.Equal([2, 1], items.Select(a => a.Id));
        Assert.True(items[0].IsRead);
        Assert.Null(items[1].IsRead);
        Assert.Equal("hi", items[1].Message);
        Assert.Equal("2026-12-28T10:00:00+03:00", items[1].CreatedAt);
    }

    [Theory]
    [InlineData(11, false)]
    [InlineData(12, true)]
    [InlineData(2, true)]
    [InlineData(3, false)]
    public void Season_IsWinterOnly(int month, bool expected)
        => Assert.Equal(expected, NewYearSeason.IsSeason(month));
}
