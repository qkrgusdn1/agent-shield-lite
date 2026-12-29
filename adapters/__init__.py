"""Drop-in adapters for aegis-shield v1.0.1 (stdlib only).

Each adapter is a single self-contained file that imports only ``aegis_shield``
and the Python standard library:

* ``openai_agents_hook``    — pre/post hooks + FunctionTool duck-type for OpenAI Agents
* ``langchain_tool_wrapper`` — LangChain BaseTool / Runnable wrapper
* ``mcp_stdio_proxy``       — JSON-RPC stdio MCP proxy (gates ``tools/call``)
* ``claude_code_hook``      — Claude Code ``PreToolUse`` hook (exit 0 allow / 2 block)

Run any of them with ``--selftest`` for an end-to-end check.
"""
