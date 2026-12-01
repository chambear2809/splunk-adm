"""Deterministic OTel GenAI / MCP / Agent Observability fixture rows."""

from __future__ import annotations

DEMO_TRACE = "a1b2c3d4e5f60718293a4b5c6d7e8f90"


def gen_ai_spans() -> list[dict[str, object]]:
    return [
        {
            "trace_id": DEMO_TRACE,
            "span_id": "1111111111111111",
            "service.name": "incident-triage-agent",
            "gen_ai.agent.name": "incident-triage-agent",
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.conversation.id": "conv-inc-42",
            "gen_ai.provider.name": "openai",
            "gen_ai.request.model": "gpt-5.2",
            "gen_ai.response.model": "gpt-5.2",
            "gen_ai.response.finish_reasons": "stop",
        },
        {
            "trace_id": DEMO_TRACE,
            "span_id": "2222222222222222",
            "parent_span_id": "1111111111111111",
            "service.name": "incident-triage-agent",
            "gen_ai.agent.name": "incident-triage-agent",
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": "create_incident",
            "gen_ai.tool.call.id": "tool-snow-1",
            "mcp.method.name": "tools/call",
            "server.address": "mcp-servicenow.internal",
        },
    ]


def assert_no_prompt_fields(row: dict[str, object]) -> None:
    forbidden = {
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "gen_ai.system_instructions",
        "gen_ai.tool.call.arguments",
        "gen_ai.tool.call.result",
    }
    overlap = forbidden.intersection(row)
    if overlap:
        raise ValueError(f"fixture projected forbidden fields: {sorted(overlap)}")
