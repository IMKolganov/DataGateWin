using DataGateWin.CrashReporting;
using DataGateWin.Localization;
using DataGateWin.Services.Traffic;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace DataGateWin.Pages.Home;

public sealed partial class HomePage
{
    private const int HistoryRowLimit = 50;
    private bool _historyAttached;
    private int _historyRefreshQueued;

    private void AttachHistory()
    {
        if (!_historyAttached)
        {
            _controller.Journal.Changed += OnJournalChanged;
            _historyAttached = true;
        }

        RefreshHistory();
    }

    private void DetachHistory()
    {
        if (!_historyAttached) return;
        _controller.Journal.Changed -= OnJournalChanged;
        _historyAttached = false;
    }

    private void OnJournalChanged()
    {
        if (Interlocked.Exchange(ref _historyRefreshQueued, 1) != 0) return;
        if (!DispatcherQueue.TryEnqueue(() =>
            {
                Volatile.Write(ref _historyRefreshQueued, 0);
                RefreshHistory();
            }))
            Volatile.Write(ref _historyRefreshQueued, 0);
    }

    private void HistoryCard_OnExpanding(Expander sender, ExpanderExpandingEventArgs args) => RefreshHistory(true);

    /// <summary>Key of the picked server or profile; null (auto mode, nothing picked) shows every connection.</summary>
    private string? SelectedHistoryKey()
    {
        if (ServerModeCombo.SelectedIndex == 1)
            return ManualServerCombo.SelectedItem is HomeVpnServerListItem { Id: > 0 } server
                ? ConnectionJournal.KeyFor(server.Id, null)
                : null;

        if (ServerModeCombo.SelectedIndex != 2
            || ImportedProfileCombo.SelectedItem is not HomeImportedProfileListItem item)
            return null;

        var profile = _controller.ListImportedProfiles().FirstOrDefault(p => p.Id == item.Id);
        return profile is null ? null : ConnectionJournal.KeyFor(0, profile.Name);
    }

    private void RefreshHistory() => RefreshHistory(HistoryCard.IsExpanded);

    private void RefreshHistory(bool expanded)
    {
        try
        {
            HistoryHeaderText.Text = Loc.T("Home_History_Title");
            if (!expanded) return;

            var entries = _controller.Journal.List(SelectedHistoryKey()).Take(HistoryRowLimit).ToList();
            HistoryEmptyText.Text = Loc.T("Home_History_Empty");
            HistoryEmptyText.Visibility = entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            HistoryColumns.Visibility = entries.Count == 0 ? Visibility.Collapsed : Visibility.Visible;

            FillHistoryRow(HistoryColumns, 0.6,
                Loc.T("Home_History_Server"),
                Loc.T("Home_History_Connected"),
                Loc.T("Home_History_Disconnected"),
                Loc.T("Home_History_Received"),
                Loc.T("Home_History_Sent"));

            HistoryRows.Children.Clear();
            foreach (var entry in entries)
            {
                var row = new Grid { ColumnSpacing = 12 };
                FillHistoryRow(row, 1,
                    string.IsNullOrWhiteSpace(entry.ServerName) ? Loc.T("Common_Unknown") : entry.ServerName,
                    entry.StartedUtc.ToLocalTime().ToString("g"),
                    entry.EndedUtc?.ToLocalTime().ToString("g") ?? Loc.T("Home_History_Active"),
                    LiveTrafficFormatting.FormatBytes(entry.BytesIn),
                    LiveTrafficFormatting.FormatBytes(entry.BytesOut));
                HistoryRows.Children.Add(row);
            }
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "HomePage.RefreshHistory");
        }
    }

    private static void FillHistoryRow(Grid row, double opacity, params string[] cells)
    {
        row.Children.Clear();
        row.ColumnDefinitions.Clear();
        for (var i = 0; i < cells.Length; i++)
        {
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(i == 0 ? 2 : 1, GridUnitType.Star) });
            var cell = new TextBlock
            {
                Text = cells[i],
                FontSize = 12,
                Opacity = opacity,
                TextWrapping = TextWrapping.Wrap,
            };
            Grid.SetColumn(cell, i);
            row.Children.Add(cell);
        }
    }
}
