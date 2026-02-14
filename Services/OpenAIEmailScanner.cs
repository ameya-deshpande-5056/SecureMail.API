using System.Text;
using System.Text.Json;
using SecureMail.Api.Models;

namespace SecureMail.Api.Services
{
    public class OpenAIEmailScanner
    {
        private readonly HttpClient _http;
        private readonly IConfiguration _config;

        private const string OpenAiEndpoint = "https://api.openai.com/v1/responses";
        private const string ModelName = "gpt-5-nano";

        public OpenAIEmailScanner(HttpClient http, IConfiguration config)
        {
            _http = http;
            _config = config;
        }

        public async Task<RiskScanResult> ScanEmailAsync(
            EmailMetadata email,
            RuleScanResult findings
        )
        {
            var apiKey = _config["OpenAI:ApiKey"];
            string prompt = "";

            _http.DefaultRequestHeaders.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);

            if (findings.HasThreats())
            {
                prompt = string.Format(
                    ThreatAnalysisPromptTemplate,
                    string.Join(", ", findings.RegexMatches),
                    string.Join(", ", findings.SuspiciousKeywords),
                    string.Join(", ", findings.FlaggedUrls),
                    email.BodyPreview
                );
            }
            else
            {
                prompt = string.Format(
                    EmailScanPromptTemplate,
                    email.From,
                    email.To,
                    email.Subject,
                    email.BodyPreview,
                    email.ReceivedAt.ToString("u")
                );
            }

            var requestBody = new { model = ModelName, input = prompt };

            var json = JsonSerializer.Serialize(requestBody);
            var response = await _http.PostAsync(
                OpenAiEndpoint,
                new StringContent(json, Encoding.UTF8, "application/json")
            );

            string rawResponse = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                return new RiskScanResult
                {
                    RiskScore = -1,
                    Category = "API Error",
                    Explanation = "Failed to call OpenAI endpoint.",
                    RawModelResponse = rawResponse,
                };
            }

            // Parse the model response
            using var doc = JsonDocument.Parse(rawResponse);

            var outputArray = doc.RootElement.GetProperty("output").EnumerateArray();

            string? extracted = null;

            foreach (var item in outputArray)
            {
                if (
                    item.TryGetProperty("type", out var typeProp)
                    && typeProp.GetString() == "message"
                )
                {
                    foreach (var c in item.GetProperty("content").EnumerateArray())
                    {
                        if (
                            c.TryGetProperty("type", out var contentType)
                            && contentType.GetString() == "output_text"
                        )
                        {
                            extracted = c.GetProperty("text").GetString();
                            break;
                        }
                    }
                }
            }

            if (extracted == null)
            {
                throw new Exception("Model did not return any output_text content.");
            }

            var parsed = JsonDocument.Parse(extracted);

            int score = parsed.RootElement.GetProperty("risk_score").GetInt32();
            string category = parsed.RootElement.GetProperty("category").GetString() ?? "Unknown";
            string explanation =
                parsed.RootElement.GetProperty("explanation").GetString() ?? " No explanation";

            return new RiskScanResult
            {
                RiskScore = score,
                Category = category,
                Explanation = explanation,
                RawModelResponse = rawResponse,
            };
        }

        private const string EmailScanPromptTemplate =
            @"
You are an AI email security model. Analyze the email metadata carefully and consider the sender, subject, and body content in context. Treat emails from known Microsoft 365 system domains (onmicrosoft.com, microsoft.com, office.com) as generally safe unless there are clear phishing, malware, or spoofing indicators. Base64 strings, JWT-like tokens, or embedded workflow IDs in automated emails (e.g., Power Automate, SharePoint, Teams) are normal and should not automatically trigger suspicion. Assess risk based on metadata, sender domain legitimacy, subject line context, links, attachments, and typical system notification patterns. Return:
- RiskScore (0-100)
- Category (Safe, Suspicious, High-Risk)
- Explanation (short)

Email Metadata:
From: {0}
To: {1}
Subject: {2}
BodyPreview: {3}
ReceivedAt: {4}

Return JSON only:
{{
  ""risk_score"": <int>,
  ""category"": ""..."",
  ""explanation"": ""...""
}}
";

        private const string ThreatAnalysisPromptTemplate =
            @"
You are an AI email security model. The rule-based phishing engine has already flagged certain indicators from an email. 
Your job is NOT to detect threats from scratch — the rules engine has already done that. 

Instead, your responsibilities are:
- Interpret the findings from the rules engine
- Determine how risky the email is based on these findings
- Assign a final risk_score (0–100)
- Assign a category (Safe, Suspicious, High-Risk)
- Provide a short, clear explanation suitable for end users

IMPORTANT:
- Do NOT assume additional threats beyond what the rules engine detected.
- Base your scoring ONLY on the rule-based outputs.
- If the findings are minor or low impact, give a lower score.
- If the findings indicate credential theft, financial fraud, malware delivery, or identity theft attempts, increase the score.

Here are the rule-based results:

Regex Matches:
{0}

Suspicious Keywords:
{1}

Suspicious URLs:
{2}

Email Body (for context only):
{3}

Return JSON only with the following structure:
{{
  ""risk_score"": <int>,
  ""category"": ""Safe"" | ""Suspicious"" | ""High-Risk"",
  ""explanation"": ""...""
}}
";
    }
}
