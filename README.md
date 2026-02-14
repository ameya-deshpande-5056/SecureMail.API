# **SecureMail – Email Threat Detection API**

SecureMail is a lightweight **ASP.NET Core 8.0** API designed to analyze incoming email metadata and evaluate its phishing or fraud risk using the **OpenAI GPT-5-nano** model.
The API returns a structured risk score, category, and explanation that can be consumed by any internal security workflow, automation pipeline, or mail-processing system.

---

## **Features**

* 🔍 **AI-powered threat analysis** using GPT-5-nano
* 📊 **Structured output** (risk score, category, explanation)
* 🛡️ Built-in error handling and response validation
* ⚙️ Simple REST architecture
* 🧪 Unit-test ready service layer
* 📦 Minimal dependencies, easy to deploy anywhere (VPS, container, Vercel-compatible workaround, etc.)

---

## **How It Works**

1. The API receives email metadata such as:

   * sender
   * subject
   * body preview / summary
   * attachment names
   * received domain
   * flags like “isExternalSender”

2. The metadata is passed as a prompt to GPT-5-nano through the **OpenAI Responses API**.

3. The model returns a structured JSON object containing:

   * `risk_score` (0–100)
   * `category` (Low-Risk, Suspicious, High-Risk)
   * `explanation` (brief justification)

4. The API parses the model response, validates it, and returns a clean response back to the client.

---

## **Project Structure**

```
SecureMail.Api/
│
├── Controllers/
│   └── EmailScanController.cs
│
├── Services/
│   └── OpenAIEmailScanner.cs
│
├── Models/
│   ├── EmailMetadata.cs
│   └── EmailScanResult.cs
│
├── Program.cs
└── appsettings.json
```

---

## **Setup Instructions**

### **1. Clone the repository**

```bash
git clone https://github.com/ameya-deshpande-5056/SecureMail.API.git
cd SecureMail.API
```

### **2. Create your appsettings.json**

The real file is ignored in git.
Use the example file as a template:

#### `appsettings.json`

```json
{
  "OpenAI": {
    "ApiKey": "YOUR_OPENAI_KEY_HERE"
  },
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  },
  "AllowedHosts": "*"
}
```

### **3. Run the API**

```bash
dotnet build
dotnet run
```

The API will be available at:

```
https://localhost:7161
```

Swagger UI is included for testing.

---

## **API Usage**

### **Endpoint**

```
POST /api/EmailScan/scan
```

### **Sample Request**

```json
{
  "from": "unknown@mail.ru", 
  "to": "employee@company.com", 
  "subject": "Urgent: Invoice Payment Required", 
  "bodyPreview": "Please open the attached invoice and process immediately...",	
  "receivedAt": "2025-11-25T08:52:30.885Z"
}
```

### **Sample Response**

```json
{ 
  "riskScore": 92, 
  "category": "High-Risk", 
  "explanation": "Unknown sender from mail.ru with urgent payment request and invoice attachment—classic phishing tactic; no verifiable sender context. Treat as malicious and verify via a separate channel.", 
  "rawModelResponse": "{\n \"id\": \"resp_05ee258b17e94ca3006925732f2aec8195bf376edd78ad5b7a\",\n \"object\": \"response\",\n \"created_at\": 1764061999,\n \"status\": \"completed\",\n \"background\": false,\n \"billing\": {\n \"payer\": \"developer\"\n },\n \"error\": null,\n \"incomplete_details\": null,\n \"instructions\": null,\n \"max_output_tokens\": null,\n \"max_tool_calls\": null,\n \"model\": \"gpt-5-nano-2025-08- 07\",\n \"output\": [\n {\n \"id\": \"rs_05ee258b17e94ca3006925732f7848819583f65293c38abe00\",\n \"type\": \"reasoning\",\n \"summary\": []\n },\n {\n \"id\": \"msg_05ee258b17e94ca30069257334b9248195beb156816f6253b5\",\n \"type\": \"message\",\n \"status\": \"completed\",\n \"content\": [\n {\n \"type\": \"output_text\",\n \"annotations\": [],\n \"logprobs\": [],\n \"text\": \"{\\n \\\"risk_score\\\": 92,\\n \\\"category\\\": \\\"High-Risk\\\",\\n \\\"explanation\\\": \\\"Unknown sender from mail.ru with urgent payment request and invoice attachment\\u2014classic phishing tactic; no verifiable sender context. Treat as malicious and verify via a separate channel.\\\"\\n}\"\n }\n ],\n \"role\": \"assistant\"\n }\n ],\n \"parallel_tool_calls\": true,\n \"previous_response_id\": null,\n \"prompt_cache_key\": null,\n \"prompt_cache_retention\": null,\n \"reasoning\": {\n \"effort\": \"medium\",\n \"summary\": null\n },\n \"safety_identifier\": null,\n \"service_tier\": \"default\",\n \"store\": true,\n \"temperature\": 1.0,\n \"text\": {\n \"format\": {\n \"type\": \"text\"\n },\n \"verbosity\": \"medium\"\n },\n \"tool_choice\": \"auto\",\n \"tools\": [],\n \"top_logprobs\": 0,\n \"top_p\": 1.0,\n \"truncation\": \"disabled\",\n \"usage\": {\n \"input_tokens\": 130,\n \"input_tokens_details\": {\n \"cached_tokens\": 0\n },\n \"output_tokens\": 640,\n \"output_tokens_details\": {\n \"reasoning_tokens\": 576\n },\n \"total_tokens\": 770\n },\n \"user\": null,\n \"metadata\": {}\n}" 
}
```

---

## **Error Handling**

The API accounts for:

* Missing or malformed model responses
* Unexpected model output structure
* Network timeouts
* Invalid API key or authentication errors
* JSON parsing failures

All errors return a structured message with an HTTP error code.

---