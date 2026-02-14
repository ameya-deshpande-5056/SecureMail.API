using Microsoft.AspNetCore.Mvc;
using SecureMail.Api.Models;
using SecureMail.Api.Services;

namespace SecureMail.Api.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class EmailScanController : ControllerBase
    {
        private readonly OpenAIEmailScanner _openAIEmailScanner;
        private readonly RuleBasedEmailScanner _ruleBasedEmailScanner;
        public EmailScanController(OpenAIEmailScanner openAIEmailScanner, RuleBasedEmailScanner ruleBasedEmailScanner)
        {
            _openAIEmailScanner = openAIEmailScanner;
            _ruleBasedEmailScanner = ruleBasedEmailScanner;
        }

        [HttpPost("scan")]
        public async Task<ActionResult<RiskScanResult>> Scan([FromBody] EmailMetadata email)
        {
            var ruleBasedFindings = _ruleBasedEmailScanner.Scan(email.BodyPreview);
            var result = await _openAIEmailScanner.ScanEmailAsync(email, ruleBasedFindings);
            return Ok(result);
        }
    }
}
