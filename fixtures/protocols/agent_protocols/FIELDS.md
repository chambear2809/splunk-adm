# agent_protocols field grounding

Allowlisted structural fields only. Never project prompt, tool argument, or
retrieval payload attributes.

## otel:traces

`trace_id`, `span_id`, `parent_span_id`, `span_kind`, `service.name`,
`deployment.environment.name`, `k8s.cluster.name`, `k8s.namespace.name`,
`k8s.pod.name`, `duration_ms`, `status_code`, `error.type`,
`gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.conversation.id`,
`gen_ai.provider.name`, `gen_ai.system`, `gen_ai.request.model`,
`gen_ai.response.model`, `gen_ai.response.finish_reasons`,
`gen_ai.tool.name`, `gen_ai.tool.type`, `gen_ai.tool.call.id`,
`mcp.method.name`, `server.address`

## stream:http

`_time`, `host`, `sourcetype`, `src_ip`, `dest_ip`, `src_port`, `dest_port`,
`status`, `status_code`, `method`, `time_taken`, `bytes_in`, `bytes_out`,
`sni`

## Forbidden

`gen_ai.input.messages`, `gen_ai.output.messages`,
`gen_ai.system_instructions`, `gen_ai.tool.call.arguments`,
`gen_ai.tool.call.result`, `gen_ai.retrieval.query.text`,
`gen_ai.retrieval.documents`, `_raw`
