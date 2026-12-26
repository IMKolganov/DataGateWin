using DataGateWin.CrashReporting;
using DataGateWin.Localization;
using DataGateWin.Services.Logging;
using DataGateWin.Services.Traffic;
using DataGateWin.Services.Ui;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Documents;
using Windows.ApplicationModel.DataTransfer;

namespace DataGateWin.Pages.Home;

public sealed partial class HomePage
{
    private bool _sessionLogOpen;

    private static LogWindow LogWindowOf(ConnectionJournalEntry entry) => new(
        (entry.AttemptUtc ?? entry.StartedUtc).LocalDateTime,
        entry.EndedUtc?.LocalDateTime ?? DateTime.Now);

    private Task ShowSessionLogAsync(ConnectionJournalEntry entry)
    {
        var window = LogWindowOf(entry);
        var name = string.IsNullOrWhiteSpace(entry.ServerName) ? Loc.T("Common_Unknown") : entry.ServerName;
        return ShowLogDialogAsync($"{name} · {window.From:g}",
            directory => SessionLogReader.Read(directory, window));
    }

    private async void HistoryOutsideButton_OnClick(object sender, RoutedEventArgs e)
    {
        // Every session counts here, whatever server the history list is filtered by.
        var windows = _controller.Journal.List().Select(LogWindowOf).ToList();
        await ShowLogDialogAsync(Loc.T("Home_History_Outside"),
            directory => SessionLogReader.ReadOutside(directory, windows));
    }

    private async Task ShowLogDialogAsync(string title, Func<string, SessionLog> read)
    {
        // WinUI allows one ContentDialog at a time.
        if (_sessionLogOpen || XamlRoot is null) return;
        _sessionLogOpen = true;
        try
        {
            var store = FileLogStore.Default;
            var log = await Task.Run(() =>
            {
                store.Flush();
                return read(store.Directory);
            });
            if (XamlRoot is null) return;

            var dialog = new ContentDialog
            {
                Title = title,
                Content = CreateLogView(log, store.Enabled),
                CloseButtonText = Loc.T("Home_History_Close"),
                PrimaryButtonText = log.Lines.Count > 0 ? Loc.T("Home_History_Copy") : "",
                XamlRoot = XamlRoot,
                RequestedTheme = ActualTheme,
            };
            dialog.Resources["ContentDialogMaxWidth"] = 1000d;
            dialog.PrimaryButtonClick += (_, args) =>
            {
                args.Cancel = true; // copying keeps the log open
                try
                {
                    var data = new DataPackage();
                    data.SetText(string.Join(Environment.NewLine, log.Lines));
                    Clipboard.SetContent(data);
                }
                catch (Exception ex)
                {
                    CrashReporter.ReportNonFatal(ex, "HomePage.CopySessionLog");
                }
            };
            await dialog.ShowAsync();
        }
        catch (Exception ex)
        {
            CrashReporter.ReportNonFatal(ex, "HomePage.ShowSessionLog");
        }
        finally
        {
            _sessionLogOpen = false;
        }
    }

    private FrameworkElement CreateLogView(SessionLog log, bool loggingEnabled)
    {
        if (log.Lines.Count == 0)
            return new TextBlock
            {
                Text = Loc.T(!loggingEnabled ? "Home_History_LogsDisabled"
                    : log.FilesMissing ? "Home_History_LogsExpired" : "Home_History_NoLogs"),
                TextWrapping = TextWrapping.Wrap,
            };

        var text = new RichTextBlock
        {
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"),
            FontSize = 12,
            IsTextSelectionEnabled = true,
            TextWrapping = TextWrapping.Wrap,
        };
        if (log.Truncated)
        {
            var notice = new Paragraph();
            notice.Inlines.Add(new Run { Text = Loc.T("Home_History_Truncated", log.Lines.Count) });
            text.Blocks.Add(notice);
        }

        var dark = ActualTheme == ElementTheme.Dark;
        foreach (var line in log.Lines)
            text.Blocks.Add(LogLineFormatter.CreateParagraph(line, dark));

        // Same always-present scrollbar as the live log: the built-in one auto-hides.
        var viewer = new ScrollViewer
        {
            Content = text,
            VerticalScrollBarVisibility = Microsoft.UI.Xaml.Controls.ScrollBarVisibility.Hidden,
        };
        var bar = new ScrollBar
        {
            Orientation = Orientation.Vertical,
            IndicatorMode = ScrollingIndicatorMode.MouseIndicator,
            SmallChange = 16,
            Maximum = 0,
        };
        var syncing = false;
        void Sync()
        {
            syncing = true;
            bar.Maximum = viewer.ScrollableHeight;
            bar.ViewportSize = bar.LargeChange = viewer.ViewportHeight;
            bar.Value = viewer.VerticalOffset;
            syncing = false;
        }
        viewer.ViewChanged += (_, _) => Sync();
        viewer.SizeChanged += (_, _) => DispatcherQueue.TryEnqueue(Sync);
        text.SizeChanged += (_, _) => DispatcherQueue.TryEnqueue(Sync);
        bar.ValueChanged += (_, _) =>
        {
            if (!syncing) viewer.ChangeView(null, bar.Value, null, true);
        };

        var grid = new Grid
        {
            Width = Math.Clamp(XamlRoot.Size.Width - 120, 280, 900),
            Height = Math.Clamp(XamlRoot.Size.Height - 260, 160, 600),
            ColumnSpacing = 8,
        };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(bar, 1);
        grid.Children.Add(viewer);
        grid.Children.Add(bar);
        return grid;
    }
}
