using DataGateWin.Services.Logging;

namespace DataGateWin.Services.Announcements;

/// <param name="Error">Why the last refresh failed; null when it did not.</param>
public sealed record AnnouncementsState(
    IReadOnlyList<Announcement> Items,
    int LastSeenId,
    bool IsLoading = false,
    Exception? Error = null)
{
    public int UnreadCount => Items.Count(IsUnread);

    public bool IsUnread(Announcement item) => item.IsRead != true && item.Id > LastSeenId;
}

/// <summary>
/// Latest announcements and which of them the user has already opened. The server keeps the marks;
/// the newest opened id is also stored locally, for older backends and until the server has been told.
/// </summary>
public sealed class AnnouncementsCenter
{
    /// <summary>The most the server accepts in one mark-as-read request.</summary>
    public const int MaxReadIds = 100;

    private readonly IAnnouncementsApiClient _api;
    private readonly Action<int> _saveLastSeenId;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _sync = new();

    /// <summary>Ids the server has accepted as read since sign in.</summary>
    private readonly HashSet<int> _sent = [];

    /// <summary>Bumped on sign out so that a call still in flight cannot bring the old account back.</summary>
    private int _account;

    public AnnouncementsCenter(IAnnouncementsApiClient api, int lastSeenId, Action<int> saveLastSeenId)
    {
        _api = api;
        _saveLastSeenId = saveLastSeenId;
        State = new AnnouncementsState([], lastSeenId);
    }

    public AnnouncementsState State { get; private set; }

    /// <summary>May be raised on any thread.</summary>
    public event Action? Changed;

    /// <summary>On failure the previously loaded list stays on screen.</summary>
    public async Task RefreshAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var account = _account;
            Update(account, s => s with { IsLoading = true, Error = null });
            try
            {
                var items = await _api.GetLatestAsync(ct).ConfigureAwait(false);
                Update(account, s => s with { Items = items, IsLoading = false });
                await SendReadMarksAsync(account, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                Update(account, s => s with { IsLoading = false });
                throw;
            }
            catch (Exception ex)
            {
                // Being offline is ordinary: a log line, not a crash report.
                FileLogStore.Default.Write("[announcements] refresh failed: " + ex.Message);
                Update(account, s => s with { IsLoading = false, Error = ex });
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task MarkAllSeenAsync(CancellationToken ct = default)
    {
        var account = _account;
        if (State.Items.Count == 0)
            return;

        var newest = State.Items.Max(a => a.Id);
        if (newest > State.LastSeenId && Update(account, s => s with { LastSeenId = newest }))
            _saveLastSeenId(newest);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await SendReadMarksAsync(account, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Forget everything on sign out, so one account's marks are never sent for another.</summary>
    public void Reset()
    {
        lock (_sync)
        {
            _account++;
            _sent.Clear();
            State = new AnnouncementsState([], 0);
        }

        _saveLastSeenId(0);
        Changed?.Invoke();
    }

    /// <summary>
    /// Tells the server about what was opened here and it does not know yet. That covers marks made
    /// before the server kept them, and a failed call: the next refresh sends the same ids again.
    /// </summary>
    private async Task SendReadMarksAsync(int account, CancellationToken ct)
    {
        List<int> ids;
        lock (_sync)
        {
            if (account != _account)
                return;
            ids = State.Items
                .Where(a => a.IsRead == false && a.Id <= State.LastSeenId && !_sent.Contains(a.Id))
                .Select(a => a.Id)
                .ToList();
        }

        try
        {
            foreach (var chunk in ids.Chunk(MaxReadIds))
            {
                if (account != _account)
                    return;
                await _api.MarkReadAsync(chunk, ct).ConfigureAwait(false);
                lock (_sync)
                {
                    if (account == _account)
                        _sent.UnionWith(chunk);
                }
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            FileLogStore.Default.Write("[announcements] read marks not sent: " + ex.Message);
        }
    }

    private bool Update(int account, Func<AnnouncementsState, AnnouncementsState> change)
    {
        lock (_sync)
        {
            if (account != _account)
                return false;
            State = change(State);
        }

        Changed?.Invoke();
        return true;
    }
}
