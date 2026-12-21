// scanner-client/WorkerApiClient.cs
// Drop-in replacement for DiscordWebhookClient.cs in Ocean-ac-WORKING.
// Zero Discord webhooks — authenticates via staff-issued 6-digit PIN against your Cloudflare Worker.

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Dujob
{
    internal sealed class PinSessionContext
    {
        public string SessionId { get; set; }
        public string UploadToken { get; set; }
        public string Game { get; set; }
        public string ScanMode { get; set; }
        public List<Dictionary<string, object>> CustomRules { get; set; }
    }

    internal sealed class WorkerApiClient : IDisposable
    {
        private readonly HttpClient _http;
        private readonly string _baseUrl;
        private readonly JavaScriptSerializer _json;

        public WorkerApiClient(string workerBaseUrl)
        {
            if (string.IsNullOrWhiteSpace(workerBaseUrl))
                throw new ArgumentException("Worker base URL is required.", nameof(workerBaseUrl));

            _baseUrl = workerBaseUrl.Trim().TrimEnd('/');
            _http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            _json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
        }

        /// <summary>
        /// Step 1: Player enters the 6-digit PIN from staff. Returns sessionId, single-use uploadToken,
        /// scanMode ("quick" | "deep"), and any enabled custom YARA / string / Amcache rules.
        /// </summary>
        public async Task<PinSessionContext> VerifyPinAsync(string pin, string scannerVersion = "3.7.1")
        {
            var payload = new
            {
                pin = (pin ?? string.Empty).Trim(),
                scannerVersion = scannerVersion,
                machineName = Environment.MachineName
            };

            var content = new StringContent(_json.Serialize(payload), Encoding.UTF8, "application/json");
            using (var resp = await _http.PostAsync($"{_baseUrl}/api/pins/verify", content).ConfigureAwait(false))
            {
                var body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                var data = _json.Deserialize<Dictionary<string, object>>(body);

                if (!resp.IsSuccessStatusCode)
                {
                    var err = data != null && data.ContainsKey("error") ? Convert.ToString(data["error"]) : $"HTTP {(int)resp.StatusCode}";
                    throw new InvalidOperationException($"PIN verification failed: {err}");
                }

                return new PinSessionContext
                {
                    SessionId = Convert.ToString(data["sessionId"]),
                    UploadToken = Convert.ToString(data["uploadToken"]),
                    Game = Convert.ToString(data["game"]),
                    ScanMode = Convert.ToString(data["scanMode"]),
                    CustomRules = data.ContainsKey("customRules")
                        ? _json.ConvertToType<List<Dictionary<string, object>>>(data["customRules"])
                        : new List<Dictionary<string, object>>()
                };
            }
        }

        /// <summary>
        /// Step 2 (optional): Stream live progress & incremental findings to the web dashboard while scanning.
        /// </summary>
        public async Task SendProgressAsync(PinSessionContext ctx, int percent, string status, IEnumerable<object> partialFindings = null)
        {
            var payload = new
            {
                percent = Math.Max(0, Math.Min(99, percent)),
                status = status ?? "Scanning...",
                findings = partialFindings ?? Array.Empty<object>()
            };

            using (var req = new HttpRequestMessage(HttpMethod.Post, $"{_baseUrl}/api/scans/{ctx.SessionId}/progress"))
            {
                req.Headers.Add("X-Upload-Token", ctx.UploadToken);
                req.Content = new StringContent(_json.Serialize(payload), Encoding.UTF8, "application/json");
                using (var resp = await _http.SendAsync(req).ConfigureAwait(false))
                {
                    resp.EnsureSuccessStatusCode();
                }
            }
        }

        /// <summary>
        /// Step 3: Upload the final ScanReport to Cloudflare D1.
        /// Accepts your existing ScanReport fields directly.
        /// </summary>
        public async Task<string> UploadCompleteReportAsync(PinSessionContext ctx, object reportPayload)
        {
            using (var req = new HttpRequestMessage(HttpMethod.Post, $"{_baseUrl}/api/scans/{ctx.SessionId}/complete"))
            {
                req.Headers.Add("X-Upload-Token", ctx.UploadToken);
                req.Content = new StringContent(_json.Serialize(reportPayload), Encoding.UTF8, "application/json");
                using (var resp = await _http.SendAsync(req).ConfigureAwait(false))
                {
                    var body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode)
                        throw new InvalidOperationException($"Report upload failed ({(int)resp.StatusCode}): {body}");
                    return body;
                }
            }
        }

        public void Dispose()
        {
            _http?.Dispose();
        }
    }
}
