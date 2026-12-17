// Splunk HEC's OTel exporter retains semantic span fields under attributes.
// Keep accepting feeds that already extract the same fields at the top level.
export const AGENT_SPAN_PREDICATE =
  '("gen_ai.agent.name"=* OR "attributes.gen_ai.agent.name"=* OR "mcp.method.name"=* OR "attributes.mcp.method.name"=*)';

export const AI_ENDPOINT_SNIS = [
  "api.openai.com",
  "api.anthropic.com",
  "api.groq.com",
  "generativelanguage.googleapis.com",
];
