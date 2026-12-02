import json
import os
import sys
from collections.abc import Sequence
from typing import Any, Protocol, TextIO, cast

import anyio
import mcp.types as types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from pydantic import BaseModel, ConfigDict, ValidationError

from wargline import __version__
from wargline.core.commands import format_wargline_command
from wargline.core.context import SystemContext
from wargline.core.exporter import VALID_EXPORT_FORMATS
from wargline.core.models import (
    LAYER_ORDER,
    ApplyOptions,
    ApplyRequest,
    DiffPreview,
    Explanation,
    ExportFormat,
    Layer,
    ScanReport,
    SnapshotManifest,
)
from wargline.core.netinfo import clear_netinfo_cache
from wargline.core.redact import (
    redact_diff_preview,
    redact_explanation,
    redact_snapshot_manifest,
    redact_value,
)
from wargline.core.requests import (
    MCP_SERVER_ENV_VAR,
    AuditLogger,
    InvalidRequestIdError,
    McpPidFile,
    RequestNotFoundError,
    RequestStore,
    build_preview_summary,
    validate_request_id,
)

MAX_RESULT_BYTES = 1024 * 1024
_VALID_LAYERS: frozenset[str] = frozenset(LAYER_ORDER)

READ_ONLY_TOOLS: tuple[str, ...] = (
    "scan_system",
    "explain_rule",
    "preview_fix",
    "export_remediation",
    "list_snapshots",
)
WRITE_TOOLS: tuple[str, ...] = (
    "request_apply",
    "get_request_status",
)

_SERVER_INSTRUCTIONS = (
    "wargline audits and hardens Linux servers. All results are redacted by default. "
    "Use scan_system, explain_rule, preview_fix, export_remediation, and list_snapshots "
    "to inspect the host. When --allow-write is enabled, use request_apply(rule_id, preview_hash) "
    "to create a human-approval request and instruct a human operator to run "
    "`sudo wargline approve <request-id>` in a terminal. Never attempt to run approve, "
    "confirm, or rollback yourself; poll get_request_status(request_id) instead."
)


class _RuleRegistryView(Protocol):
    def __contains__(self, rule_id: str) -> bool: ...

    def list_rules(self) -> Sequence[Any]: ...


class McpEngine(Protocol):
    """Minimal Engine surface consumed by the MCP server."""

    ctx: SystemContext
    registry: _RuleRegistryView

    def scan(
        self,
        layers: Sequence[Layer] | None = None,
        rule_ids: Sequence[str] | None = None,
        lang: str = "en",
        *,
        redact: bool = False,
    ) -> ScanReport: ...

    def explain_rule(self, rule_id: str, lang: str = "en") -> Explanation | None: ...

    def preview(
        self,
        rule_id: str,
        options: ApplyOptions | None = None,
    ) -> DiffPreview | None: ...

    def export(
        self,
        format: ExportFormat,
        rule_ids: Sequence[str] | None = None,
    ) -> str: ...

    def list_snapshots(self) -> list[SnapshotManifest]: ...

    def list_active_armed_snapshots(self) -> list[SnapshotManifest]: ...

    def get_snapshot(self, snapshot_id: str) -> SnapshotManifest | None: ...

    def is_apply_capable(self, rule_id: str) -> bool: ...


class _ToolValidationError(ValueError):
    """Raised when MCP tool arguments fail validation or policy checks."""


class _ScanSystemArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    layers: list[str] | None = None
    rules: list[str] | None = None


class _ExplainRuleArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    rule_id: str


class _PreviewFixArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    rule_id: str


class _ExportRemediationArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    format: str
    rules: list[str] | None = None


class _EmptyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _RequestApplyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    rule_id: str
    preview_hash: str


class _GetRequestStatusArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    request_id: str


def _build_tool_definitions(*, allow_write: bool) -> list[types.Tool]:
    read_only_annotations = types.ToolAnnotations(
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
    tools: list[types.Tool] = [
        types.Tool(
            name="scan_system",
            description=(
                "Run read-only hardening checks and return a structured ScanReport. "
                "Optionally filter by layers or rule IDs."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "layers": {
                        "type": "array",
                        "items": {"type": "string", "enum": list(LAYER_ORDER)},
                        "description": "Filter rules by layer.",
                    },
                    "rules": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Filter by specific rule IDs.",
                    },
                },
                "additionalProperties": False,
            },
            annotations=read_only_annotations,
        ),
        types.Tool(
            name="explain_rule",
            description=(
                "Return localized risk, evidence summary, remediation overview, blast radius, "
                "and MITRE ATT&CK references for a rule."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "description": "Rule ID from the wargline registry.",
                    },
                },
                "required": ["rule_id"],
                "additionalProperties": False,
            },
            annotations=read_only_annotations,
        ),
        types.Tool(
            name="preview_fix",
            description=(
                "Build a non-mutating remediation preview with unified diffs, exact commands, "
                "warnings, block status, and preview_hash."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "description": "Rule ID to preview.",
                    },
                },
                "required": ["rule_id"],
                "additionalProperties": False,
            },
            annotations=read_only_annotations,
        ),
        types.Tool(
            name="export_remediation",
            description=(
                "Generate a host-independent hardening script (bash) or Ansible playbook "
                "(ansible). Read-only rules appear as commented manual guidance."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "format": {
                        "type": "string",
                        "enum": sorted(VALID_EXPORT_FORMATS),
                        "description": "Export format: bash or ansible.",
                    },
                    "rules": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of rule IDs to include.",
                    },
                },
                "required": ["format"],
                "additionalProperties": False,
            },
            annotations=read_only_annotations,
        ),
        types.Tool(
            name="list_snapshots",
            description="List stored apply snapshots and their current states.",
            input_schema={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            annotations=read_only_annotations,
        ),
    ]

    if allow_write:
        tools.extend(
            [
                types.Tool(
                    name="request_apply",
                    description=(
                        "Submit a pending human-approval apply request for a rule using the "
                        "exact preview_hash from preview_fix. Never modifies the host directly."
                    ),
                    input_schema={
                        "type": "object",
                        "properties": {
                            "rule_id": {
                                "type": "string",
                                "description": "Apply-capable rule ID to request.",
                            },
                            "preview_hash": {
                                "type": "string",
                                "description": "Exact preview_hash returned by preview_fix.",
                            },
                        },
                        "required": ["rule_id", "preview_hash"],
                        "additionalProperties": False,
                    },
                    annotations=types.ToolAnnotations(
                        read_only_hint=False,
                        destructive_hint=False,
                        idempotent_hint=False,
                        open_world_hint=False,
                    ),
                ),
                types.Tool(
                    name="get_request_status",
                    description=(
                        "Return the current state of an apply request: pending, expired, "
                        "rejected, applied, confirmed, rolled_back, or failed."
                    ),
                    input_schema={
                        "type": "object",
                        "properties": {
                            "request_id": {
                                "type": "string",
                                "description": "Request ID returned by request_apply.",
                            },
                        },
                        "required": ["request_id"],
                        "additionalProperties": False,
                    },
                    annotations=read_only_annotations,
                ),
            ]
        )

    return tools


class WarglineMcpServer:
    """Typed, audited, redacted MCP server facade over wargline Engine and RequestStore."""

    def __init__(
        self,
        engine: McpEngine,
        *,
        allow_write: bool = False,
        redact: bool = True,
        request_store: RequestStore | None = None,
        audit_logger: AuditLogger | None = None,
        max_result_bytes: int = MAX_RESULT_BYTES,
    ) -> None:
        self.engine = engine
        self.allow_write = allow_write
        self.redact = redact
        self.request_store = request_store if request_store is not None else RequestStore()
        self.audit_logger = audit_logger if audit_logger is not None else AuditLogger()
        self.max_result_bytes = max_result_bytes

        self._tools = _build_tool_definitions(allow_write=allow_write)
        self._tool_map = {tool.name: tool for tool in self._tools}
        self._tool_schemas = {tool.name: tool.input_schema for tool in self._tools}
        self.server: Server[Any] = Server(
            "wargline",
            version=__version__,
            instructions=_SERVER_INSTRUCTIONS,
            get_tool_input_schema=self._get_tool_input_schema,
            on_list_tools=self._handle_list_tools,
            on_call_tool=self._handle_call_tool,
        )

    def _get_tool_input_schema(self, name: str) -> dict[str, Any] | None:
        return self._tool_schemas.get(name)

    def _known_rule_ids(self) -> set[str]:
        return {str(getattr(r, "rule_id", "")) for r in self.engine.registry.list_rules()}

    def _validate_rule_id(self, rule_id: str) -> str:
        if not rule_id or rule_id not in self.engine.registry:
            raise _ToolValidationError(f"Unknown rule ID: {rule_id!r}")
        return rule_id

    def _validate_rule_list(self, rules: Sequence[str] | None) -> list[str] | None:
        if rules is None:
            return None
        missing = [rid for rid in rules if not rid or rid not in self.engine.registry]
        if missing:
            raise _ToolValidationError(f"Unknown rule ID(s): {', '.join(missing)}")
        return list(rules)

    def _validate_layers(self, layers: Sequence[str] | None) -> list[Layer] | None:
        if layers is None:
            return None
        invalid = [item for item in layers if item not in _VALID_LAYERS]
        if invalid:
            allowed = ", ".join(LAYER_ORDER)
            raise _ToolValidationError(
                f"Invalid layer(s): {', '.join(invalid)}. Expected one of: {allowed}."
            )
        return [cast(Layer, item) for item in layers]

    def _validate_format(self, fmt: str) -> ExportFormat:
        if fmt not in VALID_EXPORT_FORMATS:
            allowed = ", ".join(sorted(VALID_EXPORT_FORMATS))
            raise _ToolValidationError(
                f"Invalid export format {fmt!r}. Expected one of: {allowed}."
            )
        return cast(ExportFormat, fmt)

    async def _handle_list_tools(
        self,
        ctx: ServerRequestContext[Any],
        params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        del ctx, params
        return types.ListToolsResult(tools=list(self._tools))

    async def _handle_call_tool(
        self,
        ctx: ServerRequestContext[Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        del ctx
        tool_name = params.name
        raw_args: dict[str, Any] = dict(params.arguments or {})

        if tool_name not in self._tool_map:
            msg = f"Unknown or unavailable tool: {tool_name}"
            self.audit_logger.log(
                tool=tool_name,
                arguments={},
                status="error",
                request_id=None,
            )
            return self._error_result(msg)

        validated_args: dict[str, Any] = {}
        request_id: str | None = None
        try:
            payload, validated_args, request_id = self._dispatch_tool(tool_name, raw_args)
        except (_ToolValidationError, ValidationError, InvalidRequestIdError) as exc:
            self.audit_logger.log(
                tool=tool_name,
                arguments=validated_args,
                status="invalid_input",
                request_id=request_id,
            )
            return self._error_result(f"Invalid arguments for {tool_name}: {exc}")
        except RequestNotFoundError as exc:
            self.audit_logger.log(
                tool=tool_name,
                arguments=validated_args,
                status="not_found",
                request_id=request_id,
            )
            return self._error_result(str(exc))
        except Exception as exc:
            self.audit_logger.log(
                tool=tool_name,
                arguments=validated_args,
                status="error",
                request_id=request_id,
            )
            return self._error_result(f"Tool {tool_name} failed: {exc}")

        serialized = json.dumps(payload, indent=2, sort_keys=True)
        size_bytes = len(serialized.encode("utf-8"))
        if size_bytes > self.max_result_bytes:
            self.audit_logger.log(
                tool=tool_name,
                arguments=validated_args,
                status="result_too_large",
                request_id=request_id,
            )
            return self._error_result(
                f"Tool result exceeds the {self.max_result_bytes} byte limit "
                f"({size_bytes} bytes). Narrow the query (for example by layer or rule)."
            )

        self.audit_logger.log(
            tool=tool_name,
            arguments=validated_args,
            status="ok",
            request_id=request_id,
        )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=serialized)],
            is_error=False,
        )

    def _refresh_engine_context(self) -> None:
        """Ensure each MCP tool call reads fresh host state rather than cached command output."""
        refresh = getattr(self.engine, "refresh_context", None)
        if callable(refresh):
            refresh()
            return
        ctx = getattr(self.engine, "ctx", None)
        if ctx is not None:
            clear_caches = getattr(ctx, "clear_caches", None)
            if callable(clear_caches):
                clear_caches()
            clear_netinfo_cache(ctx)

    def _dispatch_tool(
        self,
        tool_name: str,
        raw_args: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any], str | None]:
        self._refresh_engine_context()
        validated: dict[str, Any]
        if tool_name == "scan_system":
            parsed_scan = _ScanSystemArgs.model_validate(raw_args)
            layers = self._validate_layers(parsed_scan.layers)
            rules = self._validate_rule_list(parsed_scan.rules)
            validated = {"layers": layers, "rules": rules}
            report = self.engine.scan(layers=layers, rule_ids=rules, redact=self.redact)
            return report.model_dump(mode="json"), validated, None

        if tool_name == "explain_rule":
            parsed_explain = _ExplainRuleArgs.model_validate(raw_args)
            rule_id = self._validate_rule_id(parsed_explain.rule_id)
            validated = {"rule_id": rule_id}
            explanation = self.engine.explain_rule(rule_id)
            if explanation is None:
                return (
                    {
                        "rule_id": rule_id,
                        "compliant": True,
                        "explanation": None,
                        "message": f"Rule '{rule_id}' has no active finding on this host.",
                    },
                    validated,
                    None,
                )
            if self.redact:
                explanation = redact_explanation(
                    explanation,
                    ctx=self.engine.ctx,
                    rule_ids=self._known_rule_ids(),
                )
            return explanation.model_dump(mode="json"), validated, None

        if tool_name == "preview_fix":
            parsed_preview = _PreviewFixArgs.model_validate(raw_args)
            rule_id = self._validate_rule_id(parsed_preview.rule_id)
            validated = {"rule_id": rule_id}
            preview = self.engine.preview(rule_id)
            if preview is None:
                return (
                    {
                        "rule_id": rule_id,
                        "compliant": True,
                        "preview": None,
                        "message": f"Rule '{rule_id}' is already compliant; no changes needed.",
                    },
                    validated,
                    None,
                )
            if self.redact:
                preview = redact_diff_preview(
                    preview,
                    ctx=self.engine.ctx,
                    rule_ids=self._known_rule_ids(),
                )
            return preview.model_dump(mode="json"), validated, None

        if tool_name == "export_remediation":
            parsed_export = _ExportRemediationArgs.model_validate(raw_args)
            fmt = self._validate_format(parsed_export.format)
            rules = self._validate_rule_list(parsed_export.rules)
            validated = {"format": fmt, "rules": rules}
            content = self.engine.export(format=fmt, rule_ids=rules)
            payload: dict[str, Any] = {
                "format": fmt,
                "rules": rules,
                "content": content,
            }
            if self.redact:
                payload = cast(
                    dict[str, Any],
                    redact_value(
                        payload,
                        ctx=self.engine.ctx,
                        rule_ids=self._known_rule_ids(),
                    ),
                )
            return payload, validated, None

        if tool_name == "list_snapshots":
            _EmptyArgs.model_validate(raw_args)
            snapshots = self.engine.list_snapshots()
            if self.redact:
                rule_ids = self._known_rule_ids()
                snapshots = [
                    redact_snapshot_manifest(item, ctx=self.engine.ctx, rule_ids=rule_ids)
                    for item in snapshots
                ]
            return (
                {"snapshots": [item.model_dump(mode="json") for item in snapshots]},
                {},
                None,
            )

        if tool_name == "request_apply":
            parsed_req = _RequestApplyArgs.model_validate(raw_args)
            rule_id = self._validate_rule_id(parsed_req.rule_id)
            preview_hash = parsed_req.preview_hash.strip()
            if not preview_hash:
                raise _ToolValidationError("preview_hash must be a non-empty string.")
            validated = {"rule_id": rule_id, "preview_hash": preview_hash}
            request = self._handle_request_apply(rule_id=rule_id, preview_hash=preview_hash)
            response: dict[str, Any] = {
                "request_id": request.request_id,
                "rule_id": request.rule_id,
                "preview_hash": request.preview_hash,
                "state": request.state,
                "created_at": request.created_at.isoformat(),
                "expires_at": request.expires_at.isoformat(),
                "preview_summary": request.preview_summary.model_dump(mode="json"),
                "approve_command": self._format_command("approve", request.request_id),
                "reject_command": self._format_command("approve", request.request_id, "--reject"),
            }
            if self.redact:
                response = cast(
                    dict[str, Any],
                    redact_value(
                        response,
                        ctx=self.engine.ctx,
                        rule_ids=self._known_rule_ids(),
                    ),
                )
            return response, validated, request.request_id

        if tool_name == "get_request_status":
            parsed_status = _GetRequestStatusArgs.model_validate(raw_args)
            request_id = validate_request_id(parsed_status.request_id)
            validated = {"request_id": request_id}
            request = self.request_store.get_status(
                request_id,
                snapshot_loader=self.engine.get_snapshot,
            )
            snapshot = (
                self.engine.get_snapshot(request.snapshot_id) if request.snapshot_id else None
            )
            status_payload = self._format_request_status(request, snapshot=snapshot)
            if self.redact:
                status_payload = cast(
                    dict[str, Any],
                    redact_value(
                        status_payload,
                        ctx=self.engine.ctx,
                        rule_ids=self._known_rule_ids(),
                    ),
                )
            return status_payload, validated, request.request_id

        raise _ToolValidationError(f"Unsupported tool: {tool_name}")

    def _handle_request_apply(self, *, rule_id: str, preview_hash: str) -> ApplyRequest:
        if not self.engine.is_apply_capable(rule_id):
            raise _ToolValidationError(
                f"Rule '{rule_id}' is read-only and cannot be applied automatically."
            )

        armed = self.engine.list_active_armed_snapshots()
        if armed:
            ids = ", ".join(item.snapshot_id for item in armed)
            raise _ToolValidationError(
                f"Refusing request while snapshot(s) remain armed: {ids}. "
                "Confirm or roll back the active snapshot first."
            )

        preview = self.engine.preview(rule_id)
        if preview is None:
            raise _ToolValidationError(f"Rule '{rule_id}' is already compliant; no changes needed.")
        if preview.blocked:
            reason = preview.block_reason or "pre-flight check failed"
            raise _ToolValidationError(
                f"Cannot request apply for '{rule_id}': preview is blocked ({reason})."
            )
        if preview.preview_hash != preview_hash:
            raise _ToolValidationError(
                f"Preview hash mismatch for '{rule_id}': expected {preview.preview_hash}, "
                f"got {preview_hash}. Call preview_fix again."
            )

        summary = build_preview_summary(
            preview,
            ctx=self.engine.ctx,
            rule_ids=self._known_rule_ids(),
        )
        return self.request_store.create_request(
            rule_id=rule_id,
            preview_hash=preview.preview_hash,
            preview_summary=summary,
        )

    def _format_command(self, *args: str) -> str:
        formatter = getattr(self.engine, "format_command", None)
        if callable(formatter):
            return str(formatter(*args))
        return format_wargline_command(*args, ctx=self.engine.ctx)

    def _format_request_status(
        self,
        request: ApplyRequest,
        *,
        snapshot: SnapshotManifest | None = None,
    ) -> dict[str, Any]:
        session_kind = snapshot.session.kind if snapshot is not None else None
        payload: dict[str, Any] = {
            "request_id": request.request_id,
            "rule_id": request.rule_id,
            "state": request.state,
            "created_at": request.created_at.isoformat(),
            "expires_at": request.expires_at.isoformat(),
            "snapshot_id": request.snapshot_id,
            "watchdog_unit": request.watchdog_unit,
            "watchdog_timeout": request.watchdog_timeout,
            "session_kind": session_kind,
            "error": request.error,
        }
        if request.state == "applied" and request.snapshot_id:
            if session_kind == "unresolved":
                confirm_cmd = self._format_command("confirm", request.snapshot_id, "--console")
                payload["confirm_command"] = confirm_cmd
                payload["next_step"] = (
                    "The apply session could not be resolved across sudo, so confirmation "
                    "requires --console from a verified session or local console: ask the human "
                    f"operator to run `{confirm_cmd}` "
                    "before the rollback timer expires."
                )
            else:
                confirm_cmd = self._format_command("confirm", request.snapshot_id)
                payload["confirm_command"] = confirm_cmd
                payload["next_step"] = (
                    "Ask the human operator to open a new SSH session and run "
                    f"`{confirm_cmd}` before the rollback timer "
                    "expires."
                )
        return payload

    @staticmethod
    def _error_result(message: str) -> types.CallToolResult:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=message)],
            is_error=True,
        )


def create_mcp_server(
    engine: McpEngine,
    *,
    allow_write: bool = False,
    redact: bool = True,
    request_store: RequestStore | None = None,
    audit_logger: AuditLogger | None = None,
    max_result_bytes: int = MAX_RESULT_BYTES,
) -> WarglineMcpServer:
    """Create a configured WarglineMcpServer instance."""
    return WarglineMcpServer(
        engine,
        allow_write=allow_write,
        redact=redact,
        request_store=request_store,
        audit_logger=audit_logger,
        max_result_bytes=max_result_bytes,
    )


async def _serve_stdio_async(mcp_server: WarglineMcpServer) -> None:
    async with stdio_server() as (read_stream, write_stream):
        await mcp_server.server.run(
            read_stream,
            write_stream,
            mcp_server.server.create_initialization_options(),
        )


def run_mcp_stdio_server(
    engine: McpEngine,
    *,
    allow_write: bool = False,
    redact: bool = True,
    request_store: RequestStore | None = None,
    audit_logger: AuditLogger | None = None,
    pid_file: McpPidFile | None = None,
    stderr: TextIO | None = None,
) -> None:
    """Configure environment markers, manage PID file, and run the MCP stdio server."""
    err_stream = stderr if stderr is not None else sys.stderr
    os.environ[MCP_SERVER_ENV_VAR] = "1"

    if not redact:
        err_stream.write(
            "[WARN] Redaction disabled (--no-redact): tool results will include "
            "unredacted host identifiers.\n"
        )
        err_stream.flush()

    server = create_mcp_server(
        engine,
        allow_write=allow_write,
        redact=redact,
        request_store=request_store,
        audit_logger=audit_logger,
    )
    active_pid_file = pid_file if pid_file is not None else McpPidFile(stderr=err_stream)
    with active_pid_file:
        anyio.run(_serve_stdio_async, server)
