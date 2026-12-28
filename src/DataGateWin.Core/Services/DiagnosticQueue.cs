using System.Net.Http;
using System.IO;
using System.Text;
using System.Text.Json;

namespace DataGateWin.Services;

/// <summary>One serialized background owner per private backend directory. No VPN-thread I/O.</summary>
internal sealed class DiagnosticQueue(string directory)
{
    internal enum Result { Empty, Sent, Retry, Disabled, Legacy, Split }
    internal record Response(int Code, string Body, long? RetryAfterSeconds = null);
    internal record Outcome(Result Result, long? RetryAfterSeconds = null, int SplitLimit = 0);

    private IEnumerable<FileInfo> Files()
    {
        if (!Directory.Exists(directory)) return [];
        var files = new DirectoryInfo(directory).GetFiles("*.json").OrderBy(f => f.LastWriteTimeUtc).ToArray();
        long bytes = files.Sum(f => f.Length);
        var cutoff = DateTime.UtcNow.AddDays(-30);
        var remove = 0;
        foreach (var file in files)
        {
            if (file.LastWriteTimeUtc >= cutoff && bytes <= 1048576 && files.Length - remove <= 500) break;
            bytes -= file.Length;
            file.Delete();
            remove++;
        }
        return files.Skip(remove);
    }

    internal void Clear()
    {
        foreach (var file in Files()) file.Delete();
    }

    internal void Enqueue(JsonElement report)
    {
        var id = report.GetProperty("reportId").GetGuid();
        var bytes = JsonSerializer.SerializeToUtf8Bytes(report);
        if (bytes.Length > 32768 || report.GetProperty("schemaVersion").GetInt32() != 1)
            throw new InvalidDataException();
        Directory.CreateDirectory(directory);
        var target = Path.Combine(directory, $"{id}.json");
        if (File.Exists(target)) return;
        var tmp = Path.Combine(directory, "pending.tmp");
        using (var stream = File.Create(tmp))
        {
            stream.Write(bytes);
            stream.Flush(true);
        }
        File.Move(tmp, target);
        _ = Files();
    }

    internal async Task<Outcome> FlushAsync(int maxBatch, int maxBytes, Func<string, Task<Response>> post)
    {
        if (maxBatch <= 0 || maxBytes <= 0) return new(Result.Retry);
        var sent = new Dictionary<Guid, FileInfo>();
        var body = new StringBuilder("{\"schemaVersion\":1,\"reports\":[");
        long remaining = 512 * 1024 - body.Length - 2;
        foreach (var file in Files())
        {
            if (sent.Count >= Math.Clamp(maxBatch, 1, 50)) break;
            if (file.Length > Math.Clamp(maxBytes, 1, 32768)) { file.Delete(); continue; }
            var raw = File.ReadAllText(file.FullName);
            Guid id;
            try
            {
                using var doc = JsonDocument.Parse(raw);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("reportId", out var key)
                    || key.ValueKind != JsonValueKind.String || !key.TryGetGuid(out id) || file.Name != $"{id}.json")
                { file.Delete(); continue; }
            }
            catch (JsonException) { file.Delete(); continue; }
            if (file.Length + 1 > remaining) break;
            remaining -= file.Length + 1;
            if (sent.Count > 0) body.Append(',');
            body.Append(raw);
            sent.Add(id, file);
        }
        if (sent.Count == 0) return new(Result.Empty);
        Response reply;
        try { reply = await post(body.Append("]}").ToString()).ConfigureAwait(false); }
        catch (HttpRequestException) { return new(Result.Retry); }
        catch (OperationCanceledException) { return new(Result.Retry); }
        if (reply.Code is 401 or 403 or 404) return new(Result.Legacy, 86400);
        if (reply.Code is 400 or 413 && sent.Count > 1) return new(Result.Split, SplitLimit: sent.Count / 2);
        if (reply.Code == 413) { sent.Values.Single().Delete(); return new(Result.Sent); }
        if (reply.Code != 200) return new(Result.Retry, reply.RetryAfterSeconds);
        Batch? batch;
        try { batch = JsonSerializer.Deserialize<Batch>(reply.Body, JsonSerializerOptions.Web); }
        catch (JsonException) { return new(Result.Retry, reply.RetryAfterSeconds); }
        if (batch?.Disabled == true)
        {
            foreach (var file in Files()) file.Delete();
            return new(Result.Disabled);
        }
        if (batch?.Results is null) return new(Result.Retry, reply.RetryAfterSeconds);
        // The sender retries the batch together. Respect the longest applicable minimum delay.
        var delay = reply.RetryAfterSeconds;
        var receipts = new List<DiagnosticReceipt>();
        foreach (var item in batch.Results)
        {
            if (item is null || item.ReportId.ValueKind != JsonValueKind.String ||
                !item.ReportId.TryGetGuid(out var id) || !sent.ContainsKey(id)) continue;
            var status = item.Status switch
            {
                "Accepted" => DiagnosticReceipt.Status.Accepted,
                "Duplicate" => DiagnosticReceipt.Status.Duplicate,
                "Rejected" => DiagnosticReceipt.Status.Rejected,
                "RetryLater" => DiagnosticReceipt.Status.RetryLater,
                _ => DiagnosticReceipt.Status.Unknown
            };
            if (status == DiagnosticReceipt.Status.RetryLater &&
                item.RetryAfterSeconds.ValueKind == JsonValueKind.Number &&
                item.RetryAfterSeconds.TryGetInt64(out var seconds) && seconds is >= 1 and <= 86400)
                delay = Math.Max(delay ?? 0L, seconds);
            receipts.Add(new DiagnosticReceipt(id, status));
        }
        var retry = false;
        foreach (var (id, file) in sent)
        {
            if (DiagnosticReceipt.Resolve(id, receipts) == DiagnosticReceipt.Disposition.Remove) file.Delete();
            else retry = true;
        }
        return retry ? new(Result.Retry, delay) : new(Result.Sent);
    }

    private record Batch(bool Disabled, Item?[]? Results);
    private record Item(JsonElement ReportId, string? Status, JsonElement RetryAfterSeconds);
}
