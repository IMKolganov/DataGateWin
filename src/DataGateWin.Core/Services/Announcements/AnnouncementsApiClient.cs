using System.Net;
using System.Net.Http;
using System.Text;
using DataGateWin.CrashReporting;
using DataGateWin.Services.Auth;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace DataGateWin.Services.Announcements;

/// <param name="Id">Grows with every new announcement.</param>
/// <param name="CreatedAt">ISO-8601 with offset, as sent by the server.</param>
/// <param name="IsRead">The signed-in user's read mark, shared by their devices; null from a backend that has none.</param>
public sealed record Announcement(int Id, string Title, string Message, string CreatedAt, bool? IsRead = null);

public interface IAnnouncementsApiClient
{
    Task<IReadOnlyList<Announcement>> GetLatestAsync(CancellationToken ct);
    Task MarkReadAsync(IReadOnlyList<int> ids, CancellationToken ct);
}

/// <summary><c>api/announcements</c>: what an administrator published for all users, and marking it as read.</summary>
public sealed class AnnouncementsApiClient(HttpClient http) : IAnnouncementsApiClient
{
    public async Task<IReadOnlyList<Announcement>> GetLatestAsync(CancellationToken ct)
    {
        using var resp = await http.GetBackendAsync("api/announcements", ct).ConfigureAwait(false);

        // A backend without announcements yet: nothing to show, not an error.
        if (resp.StatusCode == HttpStatusCode.NotFound)
            return [];

        var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        EnsureSuccess(resp, json);
        return Parse(json);
    }

    /// <summary>Safe to repeat; unknown ids are ignored by the server.</summary>
    public async Task MarkReadAsync(IReadOnlyList<int> ids, CancellationToken ct)
    {
        using var content = new StringContent(JsonConvert.SerializeObject(new { ids }), Encoding.UTF8, "application/json");
        using var resp = await http.PostBackendAsync("api/announcements/read", content, ct).ConfigureAwait(false);
        EnsureSuccess(resp, await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
    }

    internal static IReadOnlyList<Announcement> Parse(string json)
    {
        // Dates stay the strings the server sent; the UI formats them.
        using var reader = new JsonTextReader(new StringReader(json)) { DateParseHandling = DateParseHandling.None };
        var items = JObject.Load(reader)["data"]?["items"] as JArray
                    ?? throw new InvalidOperationException("Announcements response has no data.items.");

        // One broken entry must not hide the rest.
        return items
            .Select(ToAnnouncement)
            .OfType<Announcement>()
            .DistinctBy(a => a.Id)
            .OrderByDescending(a => a.Id)
            .ToList();
    }

    private static Announcement? ToAnnouncement(JToken token)
    {
        if (token is not JObject item || item["id"] is not { Type: JTokenType.Integer } idToken)
            return null;

        var id = (int)idToken;
        var title = Text(item, "title");
        var message = Text(item, "message");
        if (id <= 0 || (title.Length == 0 && message.Length == 0))
            return null;

        var isRead = item["isRead"] is { Type: JTokenType.Boolean } read ? (bool?)read : null;
        return new Announcement(id, title, message, Text(item, "createdAt"), isRead);
    }

    private static string Text(JObject item, string name)
        => item[name] is { Type: JTokenType.String } value ? ((string)value!).Trim() : "";

    private static void EnsureSuccess(HttpResponseMessage resp, string body)
    {
        if (!resp.IsSuccessStatusCode)
            throw new HttpRequestException(
                $"Request failed: {(int)resp.StatusCode} {resp.ReasonPhrase}. Body: {body}", null, resp.StatusCode);
    }
}
