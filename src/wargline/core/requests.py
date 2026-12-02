import contextlib
import json
import os
import posixpath
import re
import secrets
import sys
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO

from wargline.core.context import ReadOnlyFileSystem, SystemContext, _parse_proc_stat
from wargline.core.models import (
    ApplyRequest,
    DiffPreview,
    PreviewSummary,
    RequestState,
    SnapshotManifest,
)
from wargline.core.redact import redact_diff_preview
from wargline.core.safety import LocalWritableFileSystem, UnsafePathError, WritableFileSystem

RUN_DIR = "/run/wargline"
REQUESTS_DIR = "/run/wargline/requests"
AUDIT_LOG_PATH = "/var/log/wargline/mcp.log"
REQUEST_TTL_SECONDS = 600
MCP_SERVER_ENV_VAR = "WARGLINE_MCP_SERVER"

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_MCP_PID_FILE_RE = re.compile(r"^mcp-(\d+)\.pid$")


class RequestError(RuntimeError):
    """Base error for approval request store operations."""


class InvalidRequestIdError(RequestError, ValueError):
    """Raised when a request ID is malformed or unsafe."""


class RequestNotFoundError(RequestError, FileNotFoundError):
    """Raised when a requested approval ID does not exist."""


class RequestStateError(RequestError):
    """Raised when an operation is invalid for the request's current state."""


def validate_request_id(request_id: str) -> str:
    """Validate that a request ID is a safe single-segment identifier."""
    if not request_id or not _REQUEST_ID_RE.match(request_id) or ".." in request_id:
        raise InvalidRequestIdError(f"Invalid request ID: {request_id!r}")
    return request_id


def build_preview_summary(
    preview: DiffPreview,
    *,
    ctx: SystemContext | None = None,
    rule_ids: Iterable[str] = (),
) -> PreviewSummary:
    """Build a redacted summary of a DiffPreview suitable for storing in a request file."""
    redacted = redact_diff_preview(preview, ctx=ctx, rule_ids=rule_ids)
    changed_paths = [op.path for op in redacted.file_operations] or [
        diff.path for diff in redacted.file_diffs
    ]
    return PreviewSummary(
        changed_paths=changed_paths,
        commands=list(redacted.commands),
        warnings=list(redacted.warnings),
    )


class RequestStore:
    """Atomic, root-owned storage for agent apply requests under /run/wargline/requests/."""

    def __init__(
        self,
        *,
        fs: WritableFileSystem | None = None,
        root: Path | None = None,
        clock: Callable[[], datetime] | None = None,
        ttl_seconds: int = REQUEST_TTL_SECONDS,
    ) -> None:
        self.fs: WritableFileSystem = (
            fs if fs is not None else LocalWritableFileSystem(root=root or Path("/"))
        )
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(UTC))
        self.ttl_seconds: int = ttl_seconds

    def create_request(
        self,
        *,
        rule_id: str,
        preview_hash: str,
        preview_summary: PreviewSummary,
    ) -> ApplyRequest:
        """Create a pending request, expiring any existing pending request for the same rule."""
        now = self._clock().astimezone(UTC)
        self.fs.mkdir(RUN_DIR, mode=0o700, uid=0, gid=0)
        self.fs.mkdir(REQUESTS_DIR, mode=0o700, uid=0, gid=0)

        for existing in self.list_requests(auto_expire=True):
            if existing.rule_id == rule_id and existing.state == "pending":
                replaced = existing.model_copy(
                    update={
                        "state": "expired",
                        "error": "Replaced by a newer request for the same rule.",
                        "updated_at": now,
                    }
                )
                self._save_request(replaced)

        request_id = f"req-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
        request = ApplyRequest(
            request_id=request_id,
            rule_id=rule_id,
            preview_hash=preview_hash,
            preview_summary=preview_summary,
            created_at=now,
            expires_at=now + timedelta(seconds=self.ttl_seconds),
            state="pending",
            updated_at=now,
        )
        self._save_request(request)
        return request

    def load_request(self, request_id: str, *, auto_expire: bool = True) -> ApplyRequest:
        """Load a request by ID and transition overdue pending requests to expired."""
        valid_id = validate_request_id(request_id)
        path = self._request_path(valid_id)
        if not self.fs.lexists(path):
            raise RequestNotFoundError(f"Request not found: {request_id}")
        raw = self.fs.read_bytes(path).decode("utf-8")
        request = ApplyRequest.model_validate_json(raw)
        if auto_expire and request.state == "pending":
            now = self._clock().astimezone(UTC)
            if now >= request.expires_at.astimezone(UTC):
                request = request.model_copy(
                    update={
                        "state": "expired",
                        "error": request.error or "Request expired before approval.",
                        "updated_at": now,
                    }
                )
                with contextlib.suppress(OSError, UnsafePathError):
                    self._save_request(request)
        return request

    def list_requests(self, *, auto_expire: bool = True) -> list[ApplyRequest]:
        """List stored requests newest first."""
        if not self.fs.is_dir(REQUESTS_DIR):
            return []
        requests: list[ApplyRequest] = []
        for name in self.fs.list_dir(REQUESTS_DIR):
            if not name.endswith(".json"):
                continue
            req_id = name[: -len(".json")]
            if not _REQUEST_ID_RE.match(req_id):
                continue
            with contextlib.suppress(Exception):
                requests.append(self.load_request(req_id, auto_expire=auto_expire))
        requests.sort(key=lambda item: (item.created_at, item.request_id), reverse=True)
        return requests

    def get_status(
        self,
        request_id: str,
        *,
        snapshot_loader: Callable[[str], SnapshotManifest | None] | None = None,
    ) -> ApplyRequest:
        """Load a request and derive confirmed/rolled_back state from its snapshot manifest."""
        request = self.load_request(request_id, auto_expire=True)
        if request.state == "applied" and request.snapshot_id and snapshot_loader is not None:
            manifest = snapshot_loader(request.snapshot_id)
            if manifest is not None:
                derived_state: RequestState | None = None
                if manifest.state == "confirmed":
                    derived_state = "confirmed"
                elif manifest.state == "rolled_back":
                    derived_state = "rolled_back"
                elif manifest.state == "failed":
                    derived_state = "failed"
                if derived_state is not None:
                    now = self._clock().astimezone(UTC)
                    request = request.model_copy(
                        update={
                            "state": derived_state,
                            "updated_at": now,
                        }
                    )
                    with contextlib.suppress(OSError, UnsafePathError):
                        self._save_request(request)
        return request

    def mark_rejected(self, request_id: str) -> ApplyRequest:
        """Transition a pending request to rejected."""
        request = self.load_request(request_id, auto_expire=True)
        if request.state != "pending":
            raise RequestStateError(
                f"Request {request_id} is in state '{request.state}'; cannot reject."
            )
        now = self._clock().astimezone(UTC)
        updated = request.model_copy(update={"state": "rejected", "updated_at": now})
        self._save_request(updated)
        return updated

    def mark_applied(
        self,
        request_id: str,
        *,
        snapshot_id: str | None,
        watchdog_unit: str | None,
        watchdog_timeout: int | None = None,
    ) -> ApplyRequest:
        """Transition a pending request to applied and record snapshot metadata."""
        request = self.load_request(request_id, auto_expire=True)
        if request.state != "pending":
            raise RequestStateError(
                f"Request {request_id} is in state '{request.state}'; cannot mark applied."
            )
        now = self._clock().astimezone(UTC)
        updated = request.model_copy(
            update={
                "state": "applied",
                "snapshot_id": snapshot_id,
                "watchdog_unit": watchdog_unit,
                "watchdog_timeout": watchdog_timeout,
                "error": None,
                "updated_at": now,
            }
        )
        self._save_request(updated)
        return updated

    def find_by_snapshot_id(self, snapshot_id: str) -> ApplyRequest | None:
        """Return the request associated with ``snapshot_id``, or None if not found."""
        for req in self.list_requests(auto_expire=False):
            if req.snapshot_id == snapshot_id:
                return req
        return None

    def mark_confirmed(self, request_id: str) -> ApplyRequest:
        """Transition an approved request to confirmed."""
        request = self.load_request(request_id, auto_expire=False)
        now = self._clock().astimezone(UTC)
        updated = request.model_copy(update={"state": "confirmed", "updated_at": now})
        self._save_request(updated)
        return updated

    def mark_rolled_back(self, request_id: str) -> ApplyRequest:
        """Transition an approved request to rolled_back."""
        request = self.load_request(request_id, auto_expire=False)
        now = self._clock().astimezone(UTC)
        updated = request.model_copy(update={"state": "rolled_back", "updated_at": now})
        self._save_request(updated)
        return updated

    def mark_failed(self, request_id: str, error: str) -> ApplyRequest:
        """Transition a request to failed with a diagnostic reason."""
        request = self.load_request(request_id, auto_expire=False)
        now = self._clock().astimezone(UTC)
        updated = request.model_copy(
            update={
                "state": "failed",
                "error": error,
                "updated_at": now,
            }
        )
        self._save_request(updated)
        return updated

    def _request_path(self, request_id: str) -> str:
        return f"{REQUESTS_DIR}/{request_id}.json"

    def _save_request(self, request: ApplyRequest) -> None:
        payload = (request.model_dump_json(indent=2) + "\n").encode("utf-8")
        self.fs.atomic_write_bytes(
            self._request_path(request.request_id),
            payload,
            mode=0o600,
            uid=0,
            gid=0,
        )


def mcp_pid_path(pid: int, *, run_dir: str = RUN_DIR) -> str:
    """Return the logical path of the MCP server PID file for ``pid``."""
    return f"{run_dir.rstrip('/')}/mcp-{pid}.pid"


class McpPidFile:
    """Context manager writing /run/wargline/mcp-<pid>.pid at server start and removing on exit."""

    def __init__(
        self,
        *,
        pid: int | None = None,
        fs: WritableFileSystem | None = None,
        root: Path | None = None,
        run_dir: str = RUN_DIR,
        stderr: TextIO | None = None,
    ) -> None:
        self.pid: int = os.getpid() if pid is None else pid
        self.fs: WritableFileSystem = (
            fs if fs is not None else LocalWritableFileSystem(root=root or Path("/"))
        )
        self.run_dir: str = run_dir
        self.path: str = mcp_pid_path(self.pid, run_dir=run_dir)
        self._stderr: TextIO = stderr if stderr is not None else sys.stderr
        self._written: bool = False

    def create(self) -> bool:
        try:
            self.fs.mkdir(self.run_dir, mode=0o700, uid=0, gid=0)
            self.fs.atomic_write_bytes(
                self.path,
                f"{self.pid}\n".encode("ascii"),
                mode=0o600,
                uid=0,
                gid=0,
            )
            self._written = True
            return True
        except (OSError, UnsafePathError) as exc:
            self._stderr.write(
                f"[WARN] Could not write MCP PID file {self.path} ({exc}); "
                "continuing without PID ancestry marker.\n"
            )
            self._stderr.flush()
            return False

    def remove(self) -> None:
        if not self._written:
            return
        with contextlib.suppress(OSError, UnsafePathError):
            self.fs.remove_file(self.path)
        self._written = False

    def __enter__(self) -> "McpPidFile":
        self.create()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        del exc_type, exc, tb
        self.remove()


def read_mcp_server_pids(
    fs: ReadOnlyFileSystem,
    *,
    run_dir: str = RUN_DIR,
) -> set[int]:
    """Read all active MCP server PIDs recorded under /run/wargline/mcp-*.pid."""
    pids: set[int] = set()
    clean_dir = run_dir.rstrip("/") or "/"
    for entry in fs.list_dir(clean_dir):
        match = _MCP_PID_FILE_RE.match(entry)
        if not match:
            continue
        content, _ = fs.read_text(f"{clean_dir}/{entry}")
        if content is not None:
            raw = content.strip()
            if raw.isdigit():
                val = int(raw)
                if val > 1:
                    pids.add(val)
                continue
        fallback = int(match.group(1))
        if fallback > 1:
            pids.add(fallback)
    return pids


def collect_ancestor_pids(
    fs: ReadOnlyFileSystem,
    *,
    pid: int | None = None,
) -> list[int]:
    """Walk /proc/<pid>/stat parent links up to PID 1 and return ancestor PIDs."""
    start_pid: int | None = pid
    start_ppid: int | None = None
    if start_pid is None:
        self_stat, _ = fs.read_text("/proc/self/stat")
        if self_stat:
            parsed_self = _parse_proc_stat(self_stat)
            if parsed_self is not None:
                start_pid, _, start_ppid = parsed_self
        if start_pid is None:
            start_pid = os.getpid()

    if start_ppid is None and start_pid > 1:
        stat_text, _ = fs.read_text(f"/proc/{start_pid}/stat")
        if stat_text:
            parsed = _parse_proc_stat(stat_text)
            if parsed is not None:
                _, _, start_ppid = parsed

    ancestors: list[int] = []
    visited: set[int] = {start_pid}
    current_pid = start_ppid
    while current_pid is not None and current_pid > 1 and current_pid not in visited:
        visited.add(current_pid)
        ancestors.append(current_pid)
        stat_text, _ = fs.read_text(f"/proc/{current_pid}/stat")
        if not stat_text:
            break
        parsed = _parse_proc_stat(stat_text)
        if parsed is None:
            break
        _, _, ppid = parsed
        if ppid <= 1:
            break
        current_pid = ppid

    return ancestors


def find_mcp_ancestor_pid(
    fs: ReadOnlyFileSystem,
    *,
    pid: int | None = None,
    run_dir: str = RUN_DIR,
) -> int | None:
    """Return the first ancestor PID matching a recorded MCP server PID file, or None."""
    server_pids = read_mcp_server_pids(fs, run_dir=run_dir)
    if not server_pids:
        return None
    for ancestor in collect_ancestor_pids(fs, pid=pid):
        if ancestor in server_pids:
            return ancestor
    return None


class AuditLogger:
    """Append-only JSONL audit log for MCP tool calls and human approve/reject actions."""

    def __init__(
        self,
        *,
        path: str = AUDIT_LOG_PATH,
        root: Path | None = None,
        clock: Callable[[], datetime] | None = None,
        stderr: TextIO | None = None,
        enforce_ownership: bool | None = None,
    ) -> None:
        self.logical_path: str = path
        self.root: Path = Path("/") if root is None else Path(root)
        self._wfs = LocalWritableFileSystem(
            root=self.root,
            enforce_ownership=enforce_ownership,
        )
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(UTC))
        self._stderr: TextIO = stderr if stderr is not None else sys.stderr
        self._warned: bool = False

    def log(
        self,
        *,
        tool: str,
        arguments: Mapping[str, Any] | None,
        status: str,
        request_id: str | None = None,
    ) -> bool:
        """Append one JSON line with call metadata; never logs tool result payloads."""
        entry = {
            "time": self._clock().astimezone(UTC).isoformat(),
            "tool": tool,
            "arguments": dict(arguments) if arguments is not None else {},
            "status": status,
            "request_id": request_id,
        }
        line = (json.dumps(entry, sort_keys=True, default=str) + "\n").encode("utf-8")
        try:
            if self.root != Path("/") and not self.root.exists():
                self.root.mkdir(parents=True, exist_ok=True)
            if self._wfs.has_symlink_component(self.logical_path):
                raise UnsafePathError(f"Refusing to log through symlink: {self.logical_path}")
            parent = posixpath.dirname(self.logical_path)
            if not self._wfs.exists(parent):
                self._wfs.mkdir(parent, mode=0o700, uid=0, gid=0)
            real = self._wfs.resolve_path(self.logical_path)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if sys.platform != "win32":
                flags |= os.O_NOFOLLOW
            else:
                flags |= getattr(os, "O_BINARY", 0)
            fd = os.open(real, flags, 0o600)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
            self._wfs._apply_permissions(real, self.logical_path, mode=0o600, uid=0, gid=0)
            return True
        except (OSError, UnsafePathError) as exc:
            if not self._warned:
                self._warned = True
                self._stderr.write(
                    f"[WARN] Audit log {self.logical_path} is not writable ({exc}); "
                    "continuing without audit logging.\n"
                )
                self._stderr.flush()
            return False
