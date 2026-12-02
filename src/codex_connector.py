"""Remote Streamable HTTP MCP transport for Codex App, CLI, and Cloud connectors."""

import hmac
import json

from agent_mesh import directory


PATH = "/mcp/codex"
PATHS = {"/mcp", "/mcp/codex"}
HEADER = "Authorization"
CLIENT_ID = "codex"
LIST_TOOL = {
    "name": "bridge_list",
    "description": "List allowed bridge agent destinations and their aliases.",
    "inputSchema": {"type": "object", "additionalProperties": False},
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}


def authenticate(bridge, bearer):
    config = bridge.secret_file(bridge.BASE / "worker.json")
    policy = config.get("clients", {}).get(CLIENT_ID)
    if not policy or not isinstance(bearer, str) or not hmac.compare_digest(bearer, policy["key"]):
        raise PermissionError("Unauthorized MCP client.")
    return config, {"id": CLIENT_ID, "key": policy["key"], "allow": list(policy.get("allow", []))}


def handle(bridge, bearer, raw):
    import secure_mcp

    config, client = authenticate(bridge, bearer)
    request = json.loads(raw)
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        raise ValueError("Invalid MCP request.")
    response = {"jsonrpc": "2.0", "id": request.get("id")}
    method = request.get("method", "")
    params = request.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("Invalid MCP parameters.")
    if isinstance(method, str) and method.startswith("notifications/") and "id" not in request:
        return 202, None
    if method == "initialize":
        version = params.get("protocolVersion")
        result = {
            "protocolVersion": version if version in {"2025-03-26", "2025-06-18", "2025-11-25"} else "2025-11-25",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "codex-bridge-mcp", "version": "1.0.0"},
        }
    elif method == "tools/list":
        result = {"tools": [LIST_TOOL, secure_mcp.SEND, secure_mcp.STATUS, secure_mcp.WAIT, secure_mcp.RECEIVE_FILES]}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments", {})
        if not isinstance(args, dict):
            raise ValueError("Invalid MCP tool arguments.")
        try:
            if name == "bridge_list":
                if args:
                    raise ValueError("bridge_list takes no arguments.")
                data = directory(config, set(client["allow"]), include_host=True)
            elif name in {
                secure_mcp.SEND["name"],
                secure_mcp.STATUS["name"],
                secure_mcp.WAIT["name"],
                secure_mcp.RECEIVE_FILES["name"],
            }:
                data = secure_mcp.call(name, args, client)
            else:
                return 200, {**response, "error": {"code": -32602, "message": "Unknown bridge tool."}}
            result = {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}]}
        except (FileNotFoundError, ValueError, PermissionError, BlockingIOError) as error:
            result = {"isError": True, "content": [{"type": "text", "text": str(error)}]}
    else:
        return 200, {**response, "error": {"code": -32601, "message": "Unsupported MCP method."}}
    return 200, {**response, "result": result}
