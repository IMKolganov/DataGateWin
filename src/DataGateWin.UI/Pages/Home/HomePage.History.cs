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
            HistoryOutsideButton.Content = Loc.T("Home_History_Outside");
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

            // An active session refreshes every second. Keep the same buttons, or clicks get lost.
            var rows = HistoryRows.Children.OfType<Button>().ToList();
            var sameRows = rows.Select(b => ((ConnectionJournalEntry)b.Tag).SessionId)
                .SequenceEqual(entries.Select(e => e.SessionId));
            if (!sameRows) HistoryRows.Children.Clear();
            for (var i = 0; i < entries.Count; i++)
            {
                var entry = entries[i];
                var row = sameRows ? (Grid)rows[i].Content : new Grid { ColumnSpacing = 12 };
                FillHistoryRow(row, 1,
                    string.IsNullOrWhiteSpace(entry.ServerName) ? Loc.T("Common_Unknown") : entry.ServerName,
                    entry.StartedUtc.ToLocalTime().ToString("g"),
                    HistoryEndText(entry),
                    LiveTrafficFormatting.FormatBytes(entry.BytesIn),
                    LiveTrafficFormatting.FormatBytes(entry.BytesOut));
                if (sameRows)
                    rows[i].Tag = entry;
                else
                    HistoryRows.Children.Add(CreateHistoryButton(row, entry));
            }
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "HomePage.RefreshHistory");
        }
    }

    private static string HistoryEndText(ConnectionJournalEntry entry)
    {
        if (entry.EndedUtc is not { } ended)
            return Loc.T(entry.NeverConnected ? "Home_Status_Connecting" : "Home_History_Active");
        return entry.NeverConnected ? Loc.T("Home_History_Failed") : ended.ToLocalTime().ToString("g");
    }

    private Button CreateHistoryButton(Grid row, ConnectionJournalEntry entry)
    {
        var button = new Button
        {
            Content = row,
            Tag = entry,
            Padding = new Thickness(0, 4, 0, 4),
            BorderThickness = new Thickness(0),
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Transparent),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
        };
        ToolTipService.SetToolTip(button, Loc.T("Home_History_Logs"));
        button.Click += async (_, _) => await ShowSessionLogAsync((ConnectionJournalEntry)button.Tag);
        return button;
    }

    private static void FillHistoryRow(Grid row, double opacity, params string[] cells)
    {
        if (row.Children.Count == cells.Length)
        {
            for (var i = 0; i < cells.Length; i++)
                ((TextBlock)row.Children[i]).Text = cells[i];
            return;
        }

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
