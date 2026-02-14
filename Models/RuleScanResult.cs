namespace SecureMail.Api.Models
{
    public class RuleScanResult
    {
        public List<string> RegexMatches { get; set; } = new();
        public List<string> FlaggedUrls { get; set; } = new();
        public List<string> SuspiciousKeywords { get; set; } = new();

        public bool HasThreats()
        {
            return RegexMatches.Any() || FlaggedUrls.Any() || SuspiciousKeywords.Any();
        }
    }
}
