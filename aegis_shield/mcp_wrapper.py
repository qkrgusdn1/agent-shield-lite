"""MCP tool-call wrapper + AegisPipeline: the three-belt flow in one call.

One wrapped call runs:

    inbound scan (agent-shield-lite)  ->  Action Gate (kill switch / policy /
    secrets / PII / rate limit / human approval)  ->  handler  ->
    outbound leak scan + masking (outbound_guard)  ->  SHA-256 hash-chained ledger

Usage::

    from aegis_gate import create_default_pipeline, wrap_tool, wrap_mcp_server

    pipeline = create_default_pipeline(".aegis_run", session="agent-1")

    read = wrap_tool("fs.read", lambda args: "file body...", pipeline)
    res = read({"path": "docs/report.md"})
    res["decision"]      # "ALLOW" | "HOLD_FOR_HUMAN" | "BLOCK"
    res["output"]        # masked result, only present on ALLOW

    server = wrap_mcp_server(
        {"notes.read": read_handler, "mail.send": send_handler},
        pipeline,
        session="agent-1",
    )
    server.list_tools()                  # ['mail.send', 'notes.read']
    server.call_tool("notes.read", {...})
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

from .gate import AegisGate, BlackBoxLedger, KillSwitch
from .inbound_adapter import InboundInspector
from .outbound_adapter import OutboundInspector

__all__ = [
    "AegisPipeline",
    "create_default_pipeline",
    "wrap_tool",
    "wrap_mcp_server",
    "WrappedTool",
    "WrappedMcpServer",
]


class AegisPipeline:
    """Wires the two adapters into one :class:`AegisGate`.

    ``pipeline.call_tool(tool_name, arguments, handler)`` is the single entry
    point; ``pipeline.gate`` exposes the underlying gate, ledger and kill switch.
    """

    def __init__(
        self,
        workdir: "str | Path" = ".",
        *,
        policy: Optional[Dict[str, str]] = None,
        inbound: Optional[InboundInspector] = None,
        outbound: Optional[OutboundInspector] = None,
        rate_limit: int = 10,
        rate_window_s: float = 60.0,
        approval_ttl_s: float = 600.0,
        clock: Optional[Callable[[], float]] = None,
        session: str = "default",
        gate: Optional[AegisGate] = None,
    ):
        self.workdir = Path(workdir)
        self.inbound = inbound if inbound is not None else InboundInspector()
        self.outbound = outbound if outbound is not None else OutboundInspector()
        self.default_session = session
        if gate is not None:
            self.gate = gate
            if self.gate.inbound_inspector is None:
                self.gate.inbound_inspector = self.inbound
            if self.gate.outbound_inspector is None:
                self.gate.outbound_inspector = self.outbound
        else:
            self.gate = AegisGate(
                self.workdir,
                policy=policy,
                rate_limit=rate_limit,
                rate_window_s=rate_window_s,
                approval_ttl_s=approval_ttl_s,
                clock=clock,
                inbound_inspector=self.inbound,
                outbound_inspector=self.outbound,
            )

    # -- convenience accessors --------------------------------------------

    @property
    def ledger(self) -> BlackBoxLedger:
        return self.gate.ledger

    @property
    def killswitch(self) -> KillSwitch:
        return self.gate.killswitch

    @property
    def policy(self) -> Dict[str, str]:
        return self.gate.policy

    def register_tools(self, policy: Mapping[str, str]) -> None:
        """Register extra tool names and policy classes (``allow`` / ``hold`` / ``block``)."""
        self.gate.policy.update(dict(policy))

    # -- main calls ---------------------------------------------------------

    def call_tool(
        self,
        tool_name: str,
        arguments: Any = None,
        handler: Optional[Callable[[Any], Any]] = None,
        *,
        session: Optional[str] = None,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Inbound scan -> gate -> handler -> outbound scan/mask -> ledger."""
        return self.gate.call(
            tool_name,
            arguments,
            fn=handler,
            session=session or self.default_session,
            approval_token=approval_token,
        )

    def evaluate(
        self,
        tool_name: str,
        arguments: Any = None,
        *,
        session: Optional[str] = None,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Gate decision only (no handler execution, no output masking)."""
        return self.gate.evaluate(
            tool_name,
            arguments,
            session=session or self.default_session,
            approval_token=approval_token,
        )

    def approve(self, token: str, approver: str = "human") -> Dict[str, Any]:
        return self.gate.approve(token, approver=approver)

    def pending_approvals(self) -> List[Dict[str, Any]]:
        return self.gate.pending_approvals()

    def verify(self) -> Dict[str, Any]:
        return self.gate.verify()


def create_default_pipeline(workdir: "str | Path" = ".", **kwargs: Any) -> AegisPipeline:
    """AegisPipeline with both default adapters (agent-shield-lite + outbound_guard)."""
    kwargs.setdefault("inbound", InboundInspector())
    kwargs.setdefault("outbound", OutboundInspector())
    return AegisPipeline(workdir, **kwargs)


class WrappedTool:
    """A tool handler hidden behind the pipeline. Calling it with arguments returns the gate result."""

    def __init__(
        self,
        tool_name: str,
        handler: Optional[Callable[[Any], Any]],
        pipeline: AegisPipeline,
        *,
        session: Optional[str] = None,
    ):
        self.tool_name = str(tool_name)
        self.handler = handler
        self.pipeline = pipeline
        self.session = session
        self.calls = 0  # how many times the real handler actually ran

    def __call__(
        self,
        arguments: Any = None,
        *,
        session: Optional[str] = None,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        def _run(args: Any) -> Any:
            self.calls += 1
            if self.handler is None:
                return None
            return self.handler(args)

        res = self.pipeline.call_tool(
            self.tool_name,
            arguments,
            _run,
            session=session or self.session,
            approval_token=approval_token,
        )
        res["tool_name"] = self.tool_name
        return res


def wrap_tool(
    tool_name: str,
    handler: Optional[Callable[[Any], Any]],
    pipeline: AegisPipeline,
    *,
    session: Optional[str] = None,
    policy_class: Optional[str] = None,
) -> WrappedTool:
    """Wrap one tool handler. ``policy_class`` (allow/hold/block) registers a new tool name."""
    if policy_class is not None:
        pipeline.register_tools({tool_name: policy_class})
    return WrappedTool(tool_name, handler, pipeline, session=session)


class WrappedMcpServer:
    """Minimal MCP-style server facade: ``list_tools()`` and ``call_tool(name, arguments)``.

    Every call goes through the pipeline, so an unregistered name still lands in
    the ledger as a fail-closed ``UNKNOWN_TOOL`` BLOCK.
    """

    def __init__(
        self,
        tools: Mapping[str, Callable[[Any], Any]],
        pipeline: AegisPipeline,
        *,
        session: Optional[str] = None,
        policy: Optional[Mapping[str, str]] = None,
    ):
        self.pipeline = pipeline
        self.session = session
        if policy:
            pipeline.register_tools(policy)
        self.tools: Dict[str, WrappedTool] = {
            str(name): wrap_tool(str(name), fn, pipeline, session=session)
            for name, fn in dict(tools).items()
        }

    def list_tools(self) -> List[str]:
        return sorted(self.tools)

    def call_tool(
        self,
        tool_name: str,
        arguments: Any = None,
        *,
        session: Optional[str] = None,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        wrapped = self.tools.get(tool_name)
        if wrapped is None:
            res = self.pipeline.call_tool(
                tool_name,
                arguments,
                None,
                session=session or self.session,
                approval_token=approval_token,
            )
            res["tool_name"] = tool_name
            return res
        return wrapped(arguments, session=session, approval_token=approval_token)


def wrap_mcp_server(
    tools: "Mapping[str, Callable[[Any], Any]] | Iterable[Callable[[Any], Any]]",
    pipeline: Optional[AegisPipeline] = None,
    *,
    workdir: "str | Path" = ".",
    session: Optional[str] = None,
    policy: Optional[Mapping[str, str]] = None,
) -> WrappedMcpServer:
    """Wrap a ``{tool_name: handler}`` mapping (or a list of functions) as an MCP server facade."""
    if pipeline is None:
        pipeline = create_default_pipeline(workdir, session=session or "default")
    if isinstance(tools, Mapping):
        mapping: Dict[str, Callable[[Any], Any]] = dict(tools)
    else:
        mapping = {getattr(fn, "__name__", str(fn)): fn for fn in tools}
    return WrappedMcpServer(mapping, pipeline, session=session, policy=policy)
