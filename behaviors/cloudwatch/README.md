# CloudWatch Logs Insights hunts

Hand-written CloudWatch Logs Insights queries for logs that only CloudWatch holds. The Sigma rules for CloudTrail, Route 53 Resolver and web server logs are converted to CloudWatch in [`generated/cloudwatch_insights/`](../../generated/cloudwatch_insights) and deployed by [`deploy/cloudwatch/`](../../deploy/cloudwatch).

| Query | Log | What it finds |
|---|---|---|
| [`bedrock-attack-tasks-in-prompts.insights`](bedrock-attack-tasks-in-prompts.insights) | Amazon Bedrock model invocation logs | Prompts that ask a model to run attack tools or tasks, by identity and model. For an agent run on your model access by someone holding your keys ([#97](https://github.com/ThreatDefence/agentic-attack-detections/issues/97)). |

Paste a query into Logs Insights, pick the log group and the time range, and run it. Lines starting with `#` are comments for the reader; remove them if your console rejects them.

Azure OpenAI and Vertex AI do not log prompts in their audit or diagnostic logs. Prompts are logged only through an API Management gateway in front of Azure OpenAI, and through request-response logging to BigQuery for Vertex AI.
