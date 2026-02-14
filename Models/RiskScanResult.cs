namespace SecureMail.Api.Models
{
    public class RiskScanResult
    {
        public int RiskScore { get; set; }
        required public string Category { get; set; }
        required public string Explanation { get; set; }
        required public string RawModelResponse { get; set; }
    }
}
