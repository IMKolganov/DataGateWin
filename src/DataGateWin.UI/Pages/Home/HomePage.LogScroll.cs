using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;

namespace DataGateWin.Pages.Home;

public sealed partial class HomePage
{
    private bool _syncingLogScrollBars;

    private void LogTextBox_OnViewChanged(object sender, ScrollViewerViewChangedEventArgs e)
        => SyncLogScrollBars();

    // The scrollable extent is updated after SizeChanged, so read it on the next dispatcher turn.
    private void LogScroll_OnSizeChanged(object sender, SizeChangedEventArgs e)
        => DispatcherQueue.TryEnqueue(SyncLogScrollBars);

    private void SyncLogScrollBars()
    {
        _syncingLogScrollBars = true;
        try
        {
            Sync(LogVerticalBar, LogTextBox.ScrollableHeight, LogTextBox.ViewportHeight, LogTextBox.VerticalOffset);
            Sync(LogHorizontalBar, LogTextBox.ScrollableWidth, LogTextBox.ViewportWidth, LogTextBox.HorizontalOffset);
        }
        finally
        {
            _syncingLogScrollBars = false;
        }

        static void Sync(ScrollBar bar, double scrollable, double viewport, double offset)
        {
            bar.Maximum = scrollable;
            bar.ViewportSize = viewport;
            bar.LargeChange = viewport;
            bar.Value = offset;
        }
    }

    private void LogScrollBar_OnValueChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (_syncingLogScrollBars) return;
        LogTextBox.ChangeView(LogHorizontalBar.Value, LogVerticalBar.Value, null, true);
    }
}
