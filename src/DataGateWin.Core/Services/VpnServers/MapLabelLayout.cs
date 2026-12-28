namespace DataGateWin.Services.VpnServers;

/// <summary>
/// A map label next to its location. Anchor is in map units; sizes and <see cref="OffsetY"/> (label centre
/// relative to the anchor) are in screen pixels, because labels keep their size while the map is zoomed.
/// </summary>
public readonly record struct MapLabel(double X, double Y, double FullWidth, double CompactWidth, double Height, int Priority, double OffsetY = 0);

public static class MapLabelLayout
{
    /// <summary>
    /// Decides which labels have room for their text. Every label starts compact; then, most important
    /// first, each one expands unless the wider label would cover a neighbour. Zooming in frees room.
    /// </summary>
    public static bool[] Expanded(IReadOnlyList<MapLabel> labels, double pixelsPerUnit)
    {
        var expanded = new bool[labels.Count];
        foreach (var index in Enumerable.Range(0, labels.Count).OrderByDescending(i => labels[i].Priority))
        {
            var candidate = labels[index];
            var free = true;
            for (var other = 0; free && other < labels.Count; other++)
            {
                if (other == index) continue;
                var neighbour = labels[other];
                var width = expanded[other] ? neighbour.FullWidth : neighbour.CompactWidth;
                free = Math.Abs(candidate.X - neighbour.X) * pixelsPerUnit >= (candidate.FullWidth + width) / 2
                       || Math.Abs((candidate.Y - neighbour.Y) * pixelsPerUnit + candidate.OffsetY - neighbour.OffsetY)
                       >= (candidate.Height + neighbour.Height) / 2;
            }

            expanded[index] = free;
        }

        return expanded;
    }
}
