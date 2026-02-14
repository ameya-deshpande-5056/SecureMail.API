using SecureMail.Api.Models;
using System.Text.RegularExpressions;

namespace SecureMail.Api.Services
{
    public class RuleBasedEmailScanner
    {
        private readonly List<string> _suspiciousDomains = new()
        {
            // High-abuse TLDs & known phishing domains (2025)
            "amaz0n.com",
            "amaz0n-login.com",
            "amaz0n-security.com",
            "apple-id-verification.com",
            "apple-support-team.com",
            "bankofamerica-secure.com",
            "chase-secure-login.com",
            "paypal-security.com",
            "paypa1.com",
            "paypaI-security.com",
            "microsoft-security-alert.com",
            "micros0ft-teams.com",
            "micros0ft-online.com",
            "netflix-billing.com",
            "netfl1x-support.com",
            "netflix-support.org",
            "adobe-dc.com",
            "adobe-login.com",
            "docusign-verification.com",
            "docusign-security.com",
            "wellsfargo-alert.com",
            "wellsfargo-security.com",
            "coinbase-security.com",
            "binance-support.com",
            "crypto-wallet-recovery.com",
            "ledger-live-support.com",
            "office365-security.com",
            "office365-login.com",
            "outlook-security.com",
            "outlook-verification.com",
            "google-alerts.com",
            "g00gle-security.com",
            "amazon-refund.com",
            "amazon-giftcard.com",
            "apple-icloud-storage.com",
            "icloud-findmyiphone.com",
            "dropbox-security.com",
            "dropbox-login.com",
            "paypal-verification.com",
            "paypal-update.com",
            "supportcompany.com",
            "customersupport-team.com",
            "secure-login.xyz",
            "account-verification.top",
            "billing-update.top",
            "login-security.dev",
            "verify-account.li",
            "secure-payment.es",
            "giftcard-claim.com",
            "free-giftcard.net",
            "holiday-giftshop.top",
            "christmas-gift2025.com",
            "mcafee-renewal.com",
            "norton-renewal.com",
            "bitcoin-wallet-recovery.com",
            "metamask-support.com",
            "robinhood-alert.com",
            "robinhood-security.com",
            "usps-tracking-update.com",
            "fedex-delivery-alert.com",
            "dhl-parcel-update.com",
            "ups-delivery-notice.com",
            "irs-tax-refund.com",
            "irs-payment.com",
            "socialsecurity-alert.com",
            "medicare-update.com",
            "att-billing.com",
            "verizon-security.com",
            "coinbase-alert.com",
            "kraken-support.com",
            "telegram-support.com",
            "discord-gift.com",
            "steam-wallet-gift.com",
            "roblox-support.com",
        };

        private readonly List<string> _keywords = new()
        {
            // Urgency & Action
            "urgent",
            "immediate action required",
            "action required",
            "requires immediate attention",
            "last warning",
            "final notice",
            "account suspended",
            "account locked",
            "verify immediately",
            "verify your account",
            "verify now",
            "confirm your identity",
            "update required",
            // Financial & Payment
            "invoice",
            "payment failed",
            "payment declined",
            "billing problem",
            "billing issue",
            "unpaid invoice",
            "overdue payment",
            "refund processed",
            "refund available",
            "charge on your card",
            "unauthorized transaction",
            "suspicious activity",
            // Login & Security
            "password",
            "reset your password",
            "password expired",
            "login attempt",
            "unusual login",
            "sign in from new device",
            "security alert",
            "account compromise",
            // Prizes & Offers
            "you've won",
            "congratulations",
            "winner",
            "claim your prize",
            "free gift",
            "exclusive offer",
            "limited time",
            "act now",
            "don't miss out",
            // Common Phishing Phrases
            "click here",
            "log in here",
            "update your information",
            "secure your account",
            "click the link below",
            "follow this link",
            "download attachment",
            "important document",
            "e-signature required",
            "sign now",
            // Impersonation & Support
            "support team",
            "security team",
            "help desk",
            "customer service",
            "apple support",
            "microsoft support",
            "paypal support",
            "bank alert",
            // Other High-Risk
            "ssn",
            "social security number",
            "tax refund",
            "irs",
            "bank details",
            "card details",
            "cvv",
            "expiration date",
            "one-time code",
            "otp",
            "bitcoin wallet",
            "crypto recovery",
            "wallet connect",
            "metamask",
        };

        private readonly List<string> _regexPatterns = new()
        {
            // === 1. Typosquatting / Homograph Patterns (2025 top brands) ===
            @"paypa[1l][\W_]*[.-]?[com|net|org]", // paypal → paypaI / paypa1
            @"amaz[0o]n[\W_]*[.-]?", // amazon → amaz0n / amazоn (cyrillic o)
            @"micros[0o]ft", // microsoft
            @"netfl[1i]x", // netflix
            @"app[1l]e[\W_]*[.-]?", // apple
            @"go[0o]gle", // google
            @"g[0o]ogle", // google
            @"faceb[0o]ok", // facebook
            @"instagr[4a]m", // instagram
            @"whats[4a]pp", // whatsapp
            @"b[1i]nance", // binance
            @"c[0o]inbase", // coinbase
            // === 2. Suspicious TLDs (high-abuse in 2025) ===
            @"\.(xyz|top|club|online|shop|site|store|live|cfd|cam|work|loan|gq|ml|cf|tk|ga|ru|cn|sbs|quest|fun|monster)\b",
            // === 3. Credit Card & Financial Data Patterns ===
            @"\b(?:\d[ -]?){13,19}\b", // 13–19 digits → Visa, MC, Amex, etc.
            @"\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b", // Classic 4×4 format
            @"\b(?:3[47]\d{13}|6(?:011|5\d{2})\d{12})\b", // Amex & Discover (more precise)
            @"\bCVV\b.*?\b\d{3,4}\b", // CVV mentioned + 3-4 digits nearby
            @"\bexp(?:iry)?[ .:]*\d{1,2}[\/ -]\d{2,4}\b", // Expiry date: exp 12/25, 12-2026, etc.
            // === 4. Personal & Identity Data ===
            @"\bSSN\b.*?\b\d{3}-\d{2}-\d{4}\b", // US Social Security Number
            @"\b\d{3}-\d{2}-\d{4}\b", // SSN without "SSN" label
            @"\b\d{9}\b(?<!\d{7})\b", // Raw 9-digit SSN/TIN
            @"\b[Tt]ax\s*[Ii][Dd]\b.*?\b\d{9}\b", // Tax ID / EIN
            @"\bdriver'?s?\s*license\b.*?\b[A-Z]{1,2}\d{6,10}\b", // Driver’s license (common formats)
            // === 5. Login / Password / OTP Patterns ===
            @"\b(password|passcode|login|username)\b.{0,30}\b([A-Za-z0-9!@#$%^&*]{6,})\b", // Credential near keyword
            @"\bOTP\b.{0,20}\b\d{4,8}\b", // One-time password / 2FA code
            @"\bverification\s*code\b.{0,20}\b\d{4,8}\b",
            @"\b2FA\b.{0,20}\b\d{6}\b",
            @"\bauthentication\s*code\b.{0,20}\b\d{4,8}\b",
            // === 6. Crypto & Wallet Patterns ===
            @"\bwallet\s*(?:connect|login|recovery)\b",
            @"\bseed\s*phrase\b.{0,50}\b([A-Za-z]+\s+){11}[A-Za-z]+", // 12-word seed phrase pattern
            @"\bprivate\s*key\b.{0,50}\b[0-9a-fA-F]{64}\b", // 64-char hex private key
            @"\b0x[a-fA-F0-9]{40}\b", // Ethereum/BSC/etc. wallet address
            @"\bbtc1[a-z0-9]{25,39}\b", // Bech32 Bitcoin address
            @"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b", // Legacy Bitcoin address
            // === 7. Suspicious File Extensions in Links/Attachments ===
            @"\.(exe|scr|pif|bat|cmd|com|js|jar|vbs|wsf|ps1|hta|zip|rar|7z|iso)\b(?![a-zA-Z])",
            @"\.zip[\w-]*\.[\w]{1,4}\b", // Double extension trick: invoice.pdf.zip
            // === 8. IP Address URLs (huge red flag) ===
            @"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?[^\s]*",
            @"https?://\[?[0-9a-fA-F:.]+\]?", // IPv6 URLs
            // === 9. Base64 / Encoded Payloads (common evasion) ===
            @"=[A-Za-z0-9+/]{20,}=*", // Long Base64 strings (likely encoded script)
            @"YQkBQ|0M8|4f|QFS|ZGF0YQ==|ZXhlY3V0ZQ==", // Known malicious Base64 fragments (PowerShell, etc.)
            // === 10. Free Email Providers Used for Business Impersonation ===
            @"@(gmail|yahoo|aol|outlook|hotmail|protonmail|tutanota|icloud|yandex|mail\.com|gmx|zoho)\.[\w]{2,}",
            // === 11. Urgency + Action Phrases (high scoring) ===
            @"\b(urgent|immediate|now|today|expires?|suspend|locked|canceled|blocked|verify\s*immediately)\b",
            @"\b(click|tap)\s+(here|below|this\s+link)\b",
            @"\b(update|confirm|verify|secure)\s+(your\s+)?(account|payment|information|details)\b",
            // === 12. Invoice / Payment Red Flags ===
            @"\b(invoice|payment|receipt).{0,30}\b(attached|pdf|doc|zip)\b",
            @"\boverdue\b.{0,50}\b(payment|invoice)\b",
            // === 13. Executive Impersonation (CEO fraud) ===
            @"\b(are\s+you\s+in|available|quick\s+question|can\s+you\s+handle)\b",
            @"\bwire\s+transfer\b|\burgent\s+payment\b",
        };

        private readonly List<string> _urlPatterns = new()
        {
            @"https?:\/\/[^\s]+",
            @"https?://[^\s<>""']+", // Standard HTTP/HTTPS links
            @"https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/\S*)?", // URLs without scheme (common in phishing)
            @"(www\.)?[a-zA-Z0-9.-]+\.(com|net|org|xyz|top|dev|club|online|info|shop|live|store|site|cloud|vip|fun)\b", // Bare domains
        };

        private List<string> ExtractUrls(string emailBody)
        {
            var urlMatches = new List<string>();
            foreach (string pattern in _urlPatterns)
            {
                var matches = Regex.Matches(emailBody, pattern, RegexOptions.IgnoreCase);
                foreach (Match match in matches)
                {
                    urlMatches.Add(match.Value);
                }
            }
            return urlMatches;
        }

        public RuleScanResult Scan(string emailBody)
        {
            var result = new RuleScanResult
            {
                RegexMatches = new List<string>(),
                FlaggedUrls = new List<string>(),
                SuspiciousKeywords = new List<string>()
            };

            foreach (var pattern in _regexPatterns)
            {
                var matches = Regex.Matches(emailBody, pattern, RegexOptions.IgnoreCase);
                foreach (Match m in matches)
                {
                    result.RegexMatches.Add(m.Value);
                }
            }

            var urls = ExtractUrls(emailBody);
            result.FlaggedUrls.AddRange(urls.Where(u => _suspiciousDomains.Any(d => u.Contains(d))));

            foreach (var keyword in _keywords)
            {
                if (Regex.IsMatch(emailBody, $@"\b{keyword}\b", RegexOptions.IgnoreCase))
                {
                    result.SuspiciousKeywords.Add(keyword);
                }
            }

            return result;
        }
    }
}
