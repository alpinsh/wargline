"""Optional MCP stdio server for wargline (requires `wargline[mcp]`)."""

from wargline.mcp.server import (
    MAX_RESULT_BYTES,
    READ_ONLY_TOOLS,
    WRITE_TOOLS,
    WarglineMcpServer,
    create_mcp_server,
    run_mcp_stdio_server,
)

__all__ = [
    "MAX_RESULT_BYTES",
    "READ_ONLY_TOOLS",
    "WRITE_TOOLS",
    "WarglineMcpServer",
    "create_mcp_server",
    "run_mcp_stdio_server",
]
