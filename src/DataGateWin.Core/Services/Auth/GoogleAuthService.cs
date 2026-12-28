using DataGateWin.CrashReporting;
using System.Collections.Specialized;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DataGateMonitor.SharedModels.DataGateMonitor.Auth.Requests;
using DataGateMonitor.SharedModels.DataGateMonitor.Auth.Responses;
using DataGateMonitor.SharedModels.Responses;

namespace DataGateWin.Services.Auth;

public sealed class GoogleAuthService(HttpClient http)
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly HttpClient _http = http ?? throw new ArgumentNullException(nameof(http));

    public async Task<ApiResponse<GoogleLoginResponse>> SignInAndLoginAsync(
        string clientId,
        int port,
        string dataGateApiBaseUrl,
        CancellationToken ct)
    {
        // Bind first: the redirect URI must carry the port that is really listening.
        using var listener = StartLoopbackListener(port, out var boundPort, ct);
        var redirectUri = $"http://127.0.0.1:{boundPort}/";
        var state = GenerateState();
        var pkce = PkcePair.CreateS256();

        var authorizationUrl = BuildAuthorizationUrl(
            clientId: clientId,
            redirectUri: redirectUri,
            state: state,
            codeChallenge: pkce.CodeChallenge
        );

        var query = await GetQueryAsync(listener, authorizationUrl, state, ct);

        var error = query["error"];
        if (IsUserCancelledError(error))
            throw new OperationCanceledException(ct);

        if (!string.IsNullOrWhiteSpace(error))
            throw new InvalidOperationException($"Google sign-in was not completed ({error}).");

        if (!string.Equals(state, query["state"], StringComparison.Ordinal))
            throw new InvalidOperationException("State validation failed.");

        var code = query["code"];
        if (string.IsNullOrWhiteSpace(code))
            throw new InvalidOperationException("Authorization code was not returned.");

        var request = new GoogleCodeLoginRequest
        {
            Code = code,
            CodeVerifier = pkce.CodeVerifier,
            RedirectUri = redirectUri
        };

        return await ExchangeCodeAsync(dataGateApiBaseUrl, request, ct);
    }

    internal async Task<ApiResponse<GoogleLoginResponse>> ExchangeCodeAsync(
        string dataGateApiBaseUrl, GoogleCodeLoginRequest request, CancellationToken ct)
    {
        var apiUrl = $"{dataGateApiBaseUrl.TrimEnd('/')}/api/auth/google-code-login";

        using var content = new StringContent(
            JsonSerializer.Serialize(request, JsonOptions),
            Encoding.UTF8,
            "application/json");

        using var resp = await _http.PostBackendAsync(apiUrl, content, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);

        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"API login failed: {(int)resp.StatusCode} {resp.ReasonPhrase}. Body: {body}");

        var apiResponse = JsonSerializer.Deserialize<ApiResponse<GoogleLoginResponse>>(body, JsonOptions);
        if (apiResponse == null)
            throw new InvalidOperationException("API response deserialization returned null.");

        return apiResponse;
    }

    private static string BuildAuthorizationUrl(string clientId, string redirectUri, string state, string codeChallenge)
    {
        var scope = Uri.EscapeDataString("openid email profile");

        return
            "https://accounts.google.com/o/oauth2/v2/auth" +
            $"?client_id={Uri.EscapeDataString(clientId)}" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
            $"&response_type=code" +
            $"&scope={scope}" +
            $"&state={Uri.EscapeDataString(state)}" +
            $"&code_challenge={Uri.EscapeDataString(codeChallenge)}" +
            $"&code_challenge_method=S256" +
            $"&access_type=offline" +
            $"&prompt=select_account";
    }

    /// <summary>
    /// Starts the loopback listener on <paramref name="preferredPort"/>. Windows can keep a port from us
    /// (Hyper-V / WSL / Docker reserve ranges that change at every boot, or another program holds it),
    /// so other ports are tried until one is free or the sign-in is cancelled.
    /// Google accepts any loopback port for installed apps.
    /// </summary>
    private static HttpListener StartLoopbackListener(int preferredPort, out int boundPort, CancellationToken ct)
    {
        const int MaxAccessDenied = 50;
        var random = new Random();
        var tried = new HashSet<int>();
        var accessDenied = 0;
        var port = preferredPort;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var listener = new HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            try
            {
                listener.Start();
                boundPort = port;
                return listener;
            }
            catch (HttpListenerException ex) when (ex.ErrorCode is 5 or 32 or 183)
            {
                listener.Close();
                // Busy ports (32 / 183) are skipped for as long as it takes. A permission error on many
                // different ports is a real problem and must not loop forever.
                if (ex.ErrorCode == 5 && ++accessDenied >= MaxAccessDenied)
                {
                    throw new InvalidOperationException(
                        $"Cannot start Google sign-in listener: access denied on {accessDenied} ports. {ex.Message}", ex);
                }
            }
            catch (HttpListenerException ex)
            {
                listener.Close();
                throw new InvalidOperationException(
                    $"Cannot start Google sign-in listener on http://127.0.0.1:{port}/. {ex.Message}", ex);
            }

            tried.Add(port);
            do
            {
                port = random.Next(49152, 65536);
            }
            while (tried.Contains(port) && tried.Count < 16000);
        }
    }

    private async Task<NameValueCollection> GetQueryAsync(
        HttpListener listener,
        string authorizationUrl,
        string state,
        CancellationToken ct)
    {
        using var reg = ct.Register(() =>
        {
            try { listener.Stop(); } catch { }
        });

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = authorizationUrl,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException("Could not open the browser for Google sign-in.", ex);
        }

        while (true)
        {
            HttpListenerContext context;
            try
            {
                context = await listener.GetContextAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (
                ct.IsCancellationRequested
                || ex is HttpListenerException
                || ex is ObjectDisposedException)
            {
                throw new OperationCanceledException(ct);
            }

            var query = context.Request.QueryString;
            var code = query["code"];
            var error = query["error"];

            // Same as DataGateLinux GoogleAuthHelper: ignore favicon / probes without OAuth params.
            if (string.IsNullOrEmpty(code) && string.IsNullOrEmpty(error))
            {
                await WriteLoopbackNoContentAsync(context.Response).ConfigureAwait(false);
                continue;
            }

            string html;
            int status;
            if (!string.IsNullOrEmpty(error))
            {
                status = 200;
                html = OAuthLoopbackHtml.GoogleErrorDocument(error, query["error_description"]);
            }
            else if (!string.Equals(state, query["state"], StringComparison.Ordinal))
            {
                status = 400;
                html = OAuthLoopbackHtml.BadRequestDocument();
            }
            else if (string.IsNullOrWhiteSpace(code))
            {
                status = 400;
                html = OAuthLoopbackHtml.BadRequestDocument();
            }
            else
            {
                status = 200;
                html = OAuthLoopbackHtml.SuccessDocument();
            }

            await WriteLoopbackHtmlAsync(context.Response, status, html).ConfigureAwait(false);
            return query;
        }
    }

    internal static bool IsUserCancelledError(string? error) =>
        string.Equals(error, "access_denied", StringComparison.OrdinalIgnoreCase)
        || string.Equals(error, "access-denied", StringComparison.OrdinalIgnoreCase)
        || string.Equals(error, "cancelled", StringComparison.OrdinalIgnoreCase)
        || string.Equals(error, "canceled", StringComparison.OrdinalIgnoreCase);

    private static Task WriteLoopbackNoContentAsync(HttpListenerResponse response)
    {
        try
        {
            response.StatusCode = 204;
            response.ContentLength64 = 0;
            response.Close();
        }
        catch
        {
            // Listener may already be stopped after Cancel.
        }

        return Task.CompletedTask;
    }

    private static async Task WriteLoopbackHtmlAsync(HttpListenerResponse response, int statusCode, string html)
    {
        try
        {
            response.StatusCode = statusCode;
            response.ContentType = "text/html; charset=utf-8";
            var buffer = Encoding.UTF8.GetBytes(html);
            response.ContentLength64 = buffer.Length;
            await response.OutputStream.WriteAsync(buffer).ConfigureAwait(false);
            await response.OutputStream.FlushAsync().ConfigureAwait(false);
            response.Close();
        }
        catch
        {
            try { response.Close(); } catch { }
        }
    }

    private static string GenerateState()
    {
        var bytes = new byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Base64UrlEncode(bytes);
    }

    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    private sealed class PkcePair
    {
        public string CodeVerifier { get; }
        public string CodeChallenge { get; }

        private PkcePair(string codeVerifier, string codeChallenge)
        {
            CodeVerifier = codeVerifier;
            CodeChallenge = codeChallenge;
        }

        public static PkcePair CreateS256()
        {
            var verifierBytes = new byte[32];
            RandomNumberGenerator.Fill(verifierBytes);
            var verifier = Base64UrlEncode(verifierBytes);

            using var sha = SHA256.Create();
            var challengeBytes = sha.ComputeHash(Encoding.ASCII.GetBytes(verifier));
            var challenge = Base64UrlEncode(challengeBytes);

            return new PkcePair(verifier, challenge);
        }
    }
}
