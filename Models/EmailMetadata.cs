namespace SecureMail.Api.Models
{
    public class EmailMetadata
    {
        required public string From { get; set; }
        required public string To { get; set; }
        required public string Subject { get; set; }
        required public string BodyPreview { get; set; }
        public DateTime ReceivedAt { get; set; }
    }
}
