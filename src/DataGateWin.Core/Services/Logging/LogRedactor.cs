using System.Text.RegularExpressions;

namespace DataGateWin.Services.Logging;

/// <summary>
/// Scrubs secrets from journal lines before they are written to disk. The engine echoes full IPC
/// command bodies (e.g. StartSession) to stderr, which can carry credentials and VPN configs.
/// </summary>
public static class LogRedactor
{
    public const string Mask = "***";

    private const int MaxPayloadChars = 300;

    private static readonly Regex SensitiveJsonValue = new(
        "\"(?<k>[^\"]*(?:pass|pwd|token|secret|auth|cred|private|cert|ovpn|config|link|uuid|apikey|api_key|key)[^\"]*)\"\\s*:\\s*\"(?:\\\\.|[^\"\\\\])*\"",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Bearer = new(
        @"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex ProxyLink = new(
        @"(?i)\b(?:vless|vmess|trojan|ss|hysteria2?)://\S+",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex PemBlock = new(
        // Mixed case and digits: "-----BEGIN OpenVPN Static key V1-----" (tls-auth / tls-crypt).
        @"-----BEGIN [A-Za-z0-9 \-]+-----[\s\S]*?(?:-----END [A-Za-z0-9 \-]+-----|$)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex PayloadObject = new(
        "\"payload\"\\s*:\\s*\\{",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static string Redact(string line)
    {
        if (string.IsNullOrEmpty(line))
            return line;

        var s = line;

        s = PemBlock.Replace(s, Mask);
        s = ProxyLink.Replace(s, Mask);
        s = Bearer.Replace(s, "Bearer " + Mask);
        s = SensitiveJsonValue.Replace(s, m => "\"" + m.Groups["k"].Value + "\":\"" + Mask + "\"");

        // Command bodies are never useful in full on disk: keep type/id and a bounded head of the payload.
        var payload = PayloadObject.Match(s);
        if (payload.Success && s.Length - payload.Index > MaxPayloadChars)
            s = s[..(payload.Index + MaxPayloadChars)] + $"…<truncated {s.Length - payload.Index - MaxPayloadChars} chars>";

        return s;
    }
}
