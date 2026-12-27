using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using Windows.UI;
using Path = Microsoft.UI.Xaml.Shapes.Path;

namespace DataGateWin.Services.Ui;

/// <summary>
/// Holiday decorations drawn with shapes, so no image assets or XAML resources are needed.
/// None of them takes pointer input.
/// </summary>
internal static class NewYearDecor
{
    private static readonly Color HatRed = Color.FromArgb(255, 0xC6, 0x28, 0x33);
    private static readonly Color CapGold = Color.FromArgb(255, 0xD4, 0xAF, 0x37);

    /// <summary>
    /// Santa hat with its brim centered at (<paramref name="x"/>, <paramref name="y"/>) and its tip
    /// flopping to the left.
    /// </summary>
    public static Canvas Hat(double width, double x, double y, double angle)
    {
        var u = width / 54.0;
        Point P(double px, double py) => new(x + px * u, y + py * u);

        var hat = new Canvas
        {
            IsHitTestVisible = false,
            RenderTransform = new RotateTransform { Angle = angle, CenterX = x, CenterY = y },
        };
        // Crown and flap are separate fills: one self-crossing outline would leave holes.
        hat.Children.Add(Shape(HatRed, P(-25, 0),
            Quad(P(-20, -40), P(4, -40)), Quad(P(20, -36), P(25, 0))));
        hat.Children.Add(Shape(HatRed, P(4, -40),
            Quad(P(-26, -44), P(-32, -16)), Line(P(-23, -13)), Quad(P(-20, -28), P(-6, -28))));
        hat.Children.Add(Stroke(Colors.White, 11 * u, P(-25, 0), P(25, 0)));
        hat.Children.Add(Dot(Colors.White, 7 * u, P(-28, -12)));
        return hat;
    }

    /// <summary>
    /// Puts a small hat on the top left corner of a button. The button is wrapped in a grid that takes
    /// its place; the hat hides together with the button. Returns the hat so the theme can toggle it.
    /// </summary>
    public static Canvas? AttachHat(Button button)
    {
        if (button.Parent is not Panel parent)
            return null;

        var index = parent.Children.IndexOf(button);
        var wrapper = new Grid { HorizontalAlignment = button.HorizontalAlignment };
        Grid.SetRow(wrapper, Grid.GetRow(button));
        Grid.SetColumn(wrapper, Grid.GetColumn(button));
        parent.Children.RemoveAt(index);
        wrapper.Children.Add(button);
        parent.Children.Insert(index, wrapper);

        var hat = Hat(30, 20, 4, -18);
        hat.HorizontalAlignment = HorizontalAlignment.Left;
        hat.VerticalAlignment = VerticalAlignment.Top;
        wrapper.Children.Add(hat);

        wrapper.Visibility = button.Visibility;
        button.RegisterPropertyChangedCallback(UIElement.VisibilityProperty,
            (_, _) => wrapper.Visibility = button.Visibility);
        return hat;
    }

    /// <summary>Two baubles hanging on threads of different length.</summary>
    public static FrameworkElement Baubles()
    {
        var canvas = new Canvas { Width = 100, Height = 94, IsHitTestVisible = false };
        AddBauble(canvas, HatRed, centerX: 26, thread: 36, diameter: 52);
        AddBauble(canvas, NewYearTheme.Gold, centerX: 81, thread: 14, diameter: 38);
        return canvas;
    }

    /// <summary>Tree, gift, star and snowflakes flanking the connection status.</summary>
    public static FrameworkElement StatusCorners()
    {
        var root = new Grid
        {
            Width = 520,
            Height = 96,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Top,
            IsHitTestVisible = false,
        };
        void Place(FrameworkElement icon, HorizontalAlignment h, VerticalAlignment v, double side, double top)
        {
            icon.HorizontalAlignment = h;
            icon.VerticalAlignment = v;
            icon.Margin = h == HorizontalAlignment.Left
                ? new Thickness(side, top, 0, 0)
                : new Thickness(0, top, side, 0);
            root.Children.Add(icon);
        }

        Place(Snowflake(28, NewYearTheme.Fir), HorizontalAlignment.Left, VerticalAlignment.Top, 40, -12);
        Place(Tree(48), HorizontalAlignment.Left, VerticalAlignment.Bottom, 0, 0);
        Place(Snowflake(18, NewYearTheme.Gold), HorizontalAlignment.Left, VerticalAlignment.Center, 76, 28);
        Place(Star(30), HorizontalAlignment.Right, VerticalAlignment.Top, 34, -8);
        Place(Gift(40), HorizontalAlignment.Right, VerticalAlignment.Bottom, 4, 0);
        Place(Snowflake(20, NewYearTheme.Mint), HorizontalAlignment.Right, VerticalAlignment.Center, 72, 20);
        return root;
    }

    /// <summary>Our own holiday grump: a round furry ball with horns and a sly grin (160 x 160).</summary>
    public static FrameworkElement Grump()
    {
        var fur = Color.FromArgb(255, 0x6F, 0xA8, 0x3A);
        var furDark = Color.FromArgb(255, 0x4C, 0x7F, 0x27);
        var horn = Color.FromArgb(255, 0xE8, 0xD9, 0xA8);
        var ink = Color.FromArgb(255, 0x1F, 0x2A, 0x14);
        var canvas = new Canvas { Width = 160, Height = 160, HorizontalAlignment = HorizontalAlignment.Center };
        var add = canvas.Children.Add;

        add(Oval(furDark, 48, 140, 28, 15));
        add(Oval(furDark, 84, 140, 28, 15));
        add(Polygon(horn, new(34, 62), new(24, 28), new(58, 45)));
        add(Polygon(horn, new(126, 62), new(136, 28), new(102, 45)));
        for (var i = 0; i < 26; i++)
        {
            var a = i * 2 * Math.PI / 26;
            add(Dot(fur, 9, new Point(80 + Math.Cos(a) * 49, 92 + Math.Sin(a) * 49)));
        }

        add(Dot(fur, 51, new Point(80, 92)));
        add(Dot(Colors.White, 12, new Point(63, 84)));
        add(Dot(Colors.White, 12, new Point(97, 84)));
        add(Dot(ink, 5, new Point(66, 87)));
        add(Dot(ink, 5, new Point(94, 87)));
        // One thick frowning brow over half-closed eyes.
        add(Polygon(furDark, new(46, 66), new(80, 76), new(114, 66), new(112, 80), new(80, 85), new(48, 80)));
        var grin = new PathFigure { StartPoint = new Point(56, 109) };
        grin.Segments.Add(Quad(new Point(84, 130), new Point(112, 100)));
        var grinGeometry = new PathGeometry();
        grinGeometry.Figures.Add(grin);
        add(new Path
        {
            Data = grinGeometry,
            Stroke = new SolidColorBrush(ink),
            StrokeThickness = 4,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
        });
        add(Polygon(Colors.White, new(70, 117), new(81, 119), new(75, 130)));
        // Santa hat pulled low between the horns.
        add(Polygon(HatRed, new(52, 48), new(108, 48), new(92, 14), new(134, 6), new(74, 6)));
        add(Stroke(Colors.White, 12, new Point(54, 48), new Point(106, 48)));
        add(Dot(Colors.White, 8, new Point(134, 8)));
        return canvas;
    }

    private static void AddBauble(Canvas canvas, Color color, double centerX, double thread, double diameter)
    {
        var r = diameter / 2;
        var center = new Point(centerX, thread + 6 + r);
        var top = center.Y - r;
        var capWidth = r * 0.55;

        canvas.Children.Add(Stroke(Color.FromArgb(255, 0x8D, 0x98, 0xAA), 1.5, new Point(centerX, 0), new Point(centerX, top - 6)));
        canvas.Children.Add(Dot(color, r, center));

        // Zigzag band, kept inside the ball.
        var band = new Polyline { Stroke = new SolidColorBrush(Color.FromArgb(217, 255, 255, 255)), StrokeThickness = 3 };
        var step = diameter / 8;
        for (var i = 1; i <= 7; i++)
            band.Points.Add(new Point(centerX - r + i * step, center.Y + (i % 2 == 0 ? step * 0.8 : 0)));
        canvas.Children.Add(band);

        // Light from the upper left and shade on the lower right give the ball its volume.
        var shine = new RadialGradientBrush { Center = new Point(0.3, 0.3), GradientOrigin = new Point(0.3, 0.3), RadiusX = 0.85, RadiusY = 0.85 };
        shine.GradientStops.Add(new GradientStop { Color = Color.FromArgb(140, 255, 255, 255), Offset = 0 });
        shine.GradientStops.Add(new GradientStop { Color = Color.FromArgb(0, 255, 255, 255), Offset = 0.55 });
        shine.GradientStops.Add(new GradientStop { Color = Color.FromArgb(72, 0, 0, 0), Offset = 1 });
        var gloss = Dot(Colors.Transparent, r, center);
        gloss.Fill = shine;
        canvas.Children.Add(gloss);

        var cap = new Rectangle { Width = capWidth, Height = 7, Fill = new SolidColorBrush(CapGold) };
        Canvas.SetLeft(cap, centerX - capWidth / 2);
        Canvas.SetTop(cap, top - 5);
        canvas.Children.Add(cap);
    }

    private static Canvas Icon(double size) => new() { Width = size, Height = size };

    private static Canvas Snowflake(double size, Color color)
    {
        var canvas = Icon(size);
        var c = size / 2;
        for (var i = 0; i < 3; i++)
        {
            var a = i * Math.PI / 3 + Math.PI / 2;
            var dx = Math.Cos(a) * c;
            var dy = Math.Sin(a) * c;
            canvas.Children.Add(Stroke(color, Math.Max(1.5, size / 12), new Point(c - dx, c - dy), new Point(c + dx, c + dy)));
        }

        return canvas;
    }

    private static Canvas Tree(double s)
    {
        var canvas = Icon(s);
        Point P(double x, double y) => new(x * s, y * s);
        canvas.Children.Add(Polygon(NewYearTheme.Fir, P(.5, .04), P(.74, .36), P(.63, .36), P(.82, .62), P(.68, .62), P(.9, .86),
            P(.1, .86), P(.32, .62), P(.18, .62), P(.37, .36), P(.26, .36)));
        canvas.Children.Add(Polygon(Color.FromArgb(255, 0x7A, 0x52, 0x30), P(.43, .86), P(.57, .86), P(.57, 1), P(.43, 1)));
        return canvas;
    }

    private static Canvas Gift(double s)
    {
        var canvas = Icon(s);
        Point P(double x, double y) => new(x * s, y * s);
        canvas.Children.Add(Polygon(NewYearTheme.Red, P(.08, .3), P(.92, .3), P(.92, .46), P(.08, .46)));
        canvas.Children.Add(Polygon(NewYearTheme.Red, P(.14, .5), P(.86, .5), P(.86, .94), P(.14, .94)));
        canvas.Children.Add(Stroke(NewYearTheme.Gold, s * .12, P(.5, .34), P(.5, .9)));
        canvas.Children.Add(Stroke(NewYearTheme.Gold, s * .07, P(.5, .28), P(.3, .12)));
        canvas.Children.Add(Stroke(NewYearTheme.Gold, s * .07, P(.5, .28), P(.7, .12)));
        return canvas;
    }

    private static Canvas Star(double s)
    {
        var canvas = Icon(s);
        var points = new Point[10];
        for (var i = 0; i < points.Length; i++)
        {
            var a = -Math.PI / 2 + i * Math.PI / 5;
            var r = s * (i % 2 == 0 ? .5 : .22);
            points[i] = new Point(s / 2 + Math.Cos(a) * r, s / 2 + Math.Sin(a) * r);
        }

        canvas.Children.Add(Polygon(NewYearTheme.Gold, points));
        return canvas;
    }

    private static Ellipse Oval(Color color, double left, double top, double width, double height)
    {
        var oval = new Ellipse { Width = width, Height = height, Fill = new SolidColorBrush(color) };
        Canvas.SetLeft(oval, left);
        Canvas.SetTop(oval, top);
        return oval;
    }

    private static Ellipse Dot(Color color, double radius, Point center)
        => Oval(color, center.X - radius, center.Y - radius, radius * 2, radius * 2);

    private static Line Stroke(Color color, double thickness, Point from, Point to) => new()
    {
        X1 = from.X,
        Y1 = from.Y,
        X2 = to.X,
        Y2 = to.Y,
        Stroke = new SolidColorBrush(color),
        StrokeThickness = thickness,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
    };

    private static Polygon Polygon(Color color, params Point[] points)
    {
        var polygon = new Polygon { Fill = new SolidColorBrush(color) };
        foreach (var point in points)
            polygon.Points.Add(point);
        return polygon;
    }

    private static Path Shape(Color color, Point start, params PathSegment[] segments)
    {
        var figure = new PathFigure { StartPoint = start, IsClosed = true };
        foreach (var segment in segments)
            figure.Segments.Add(segment);
        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        return new Path { Data = geometry, Fill = new SolidColorBrush(color) };
    }

    private static LineSegment Line(Point to) => new() { Point = to };

    private static QuadraticBezierSegment Quad(Point control, Point to) => new() { Point1 = control, Point2 = to };
}
