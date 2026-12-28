using System.Numerics;
using DataGateWin.CrashReporting;
using Microsoft.UI;
using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.UI;
using Windows.UI.ViewManagement;

namespace DataGateWin.Services.Ui;

/// <summary>
/// Falling snow over a window. The flakes are moved by the compositor, so the UI thread is idle
/// between resizes. With Windows animations turned off the snow stands still.
/// </summary>
internal static class NewYearSnow
{
    private const int FlakeCount = 70;

    /// <summary>Adds the snow behind the content of <paramref name="host"/>; it never takes pointer input.</summary>
    public static void Attach(Grid host, Window window)
    {
        var canvas = new Canvas { IsHitTestVisible = false };
        Grid.SetRowSpan(canvas, Math.Max(1, host.RowDefinitions.Count));
        Grid.SetColumnSpan(canvas, Math.Max(1, host.ColumnDefinitions.Count));
        // First child = drawn first, so the snow falls behind the content, never over the text.
        host.Children.Insert(0, canvas);

        void Rebuild()
        {
            try
            {
                Fill(canvas);
            }
            catch (Exception ex)
            {
                CrashReporter.ReportNonFatal(ex, "NewYearSnow.Fill");
            }
        }

        canvas.SizeChanged += (_, _) => Rebuild();
        canvas.ActualThemeChanged += (_, _) => Rebuild();
        NewYearTheme.Changed += Rebuild;
        window.Closed += (_, _) => NewYearTheme.Changed -= Rebuild;
    }

    private static void Fill(Canvas canvas)
    {
        canvas.Children.Clear();
        var width = canvas.ActualWidth;
        var height = canvas.ActualHeight;
        if (!NewYearTheme.IsActive || width <= 0 || height <= 0)
            return;

        // White snow would be invisible on the light background.
        var color = canvas.ActualTheme == ElementTheme.Light
            ? Color.FromArgb(255, 0x8F, 0xB4, 0xD6)
            : Colors.White;
        var animate = new UISettings().AnimationsEnabled;
        var random = new Random(31);

        for (var i = 0; i < FlakeCount; i++)
        {
            var x = random.NextDouble() * width;
            var start = (float)random.NextDouble();
            var radius = 1.5 + random.NextDouble() * 2.5;
            var sway = (random.NextDouble() < 0.5 ? -1 : 1) * 10f;
            var flake = new Ellipse
            {
                Width = radius * 2,
                Height = radius * 2,
                Fill = new SolidColorBrush(color),
                // The snow lies over the content, so it is fainter than on Android.
                Opacity = 0.2 + random.NextDouble() * 0.35,
            };
            Canvas.SetLeft(flake, x);
            canvas.Children.Add(flake);

            if (!animate)
            {
                Canvas.SetTop(flake, start * height);
                continue;
            }

            Canvas.SetTop(flake, -radius * 2);
            // Screen heights per second; bigger flakes look closer, so they fall faster.
            var speed = 0.02 + radius * 0.012;
            Fall(flake, (float)height + (float)radius * 2, sway, TimeSpan.FromSeconds(1 / speed), start);
        }
    }

    private static void Fall(UIElement flake, float distance, float sway, TimeSpan duration, float start)
    {
        ElementCompositionPreview.SetIsTranslationEnabled(flake, true);
        var visual = ElementCompositionPreview.GetElementVisual(flake);
        var compositor = visual.Compositor;
        var linear = compositor.CreateLinearEasingFunction();

        var animation = compositor.CreateVector3KeyFrameAnimation();
        for (var step = 0; step <= 8; step++)
        {
            var t = step / 8f;
            animation.InsertKeyFrame(t, new Vector3(sway * MathF.Sin(t * MathF.Tau * 2), distance * t, 0), linear);
        }

        animation.Duration = duration;
        animation.IterationBehavior = AnimationIterationBehavior.Forever;
        visual.StartAnimation("Translation", animation);
        if (visual.TryGetAnimationController("Translation") is { } controller)
            controller.Progress = start;
    }
}
