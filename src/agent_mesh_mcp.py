"""Common list, send, and status MCP for local workspace agents."""

import json
import os
import re
from pathlib import Path
import subprocess
import sys

from agent_mesh import LOCAL_CLIENT, PROJECT, directory
from bridge_admin import ADMIN_TOOL, RESULT_TOOL
from bridge_settings import TRUSTED_MACOS_APPS
from secure_bridge import BASE, ensure_state, refresh_agents, secret_file
from secure_mcp import SEND, STATUS, WAIT, RECEIVE_FILES, respond


ORCA_ALIAS = re.compile(r"orca-[0-9a-f-]{1,54}")
ORCA_HANDLE = re.compile(r"term_[0-9a-fA-F-]{1,54}")

LIST = {
    "name": "bridge_list",
    "description": "List allowed workspace agent destinations and their bridge aliases.",
    "inputSchema": {"type": "object", "additionalProperties": False},
    "annotations": {"readOnlyHint": True},
}


def handle(request, client):
    response = {"jsonrpc": "2.0", "id": request.get("id")}
    if request.get("method") == "tools/list":
        return {**response, "result": {"tools": [LIST, SEND, STATUS, WAIT, RECEIVE_FILES, ADMIN_TOOL, RESULT_TOOL]}}
    if request.get("method") != "tools/call":
        return respond(request, client)
    name = request.get("params", {}).get("name")
    if name == LIST["name"]:
        config = secret_file(BASE / "worker.json")
        allowed = set(client["allow"]) & set(config["clients"][LOCAL_CLIENT]["allow"])
        targets = directory(config, allowed, include_host=True)
        return {**response, "result": {"content": [{"type": "text", "text": json.dumps(targets)}]}}
    if name == SEND["name"]:
        arguments = request["params"].get("arguments")
        if isinstance(arguments, dict):
            target = arguments.get("target")
            caller = arguments.get("reply_to")
            aliases = set()
            if isinstance(target, str) and ORCA_ALIAS.fullmatch(target):
                aliases.add(target)
            if isinstance(caller, str) and ORCA_HANDLE.fullmatch(caller):
                aliases.add("orca-" + caller.removeprefix("term_").lower())
            if aliases.difference(client["allow"]):
                try:
                    refresh_agents(BASE / "worker.json")
                    client = secret_file(BASE / "agent-client.json")
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                    pass
        return respond(request, client)
    if name in {STATUS["name"], WAIT["name"], RECEIVE_FILES["name"], ADMIN_TOOL["name"], RESULT_TOOL["name"]}:
        return respond(request, client)
    return {**response, "error": {"code": -32602, "message": "Unsupported messaging tool."}}


TRUSTED_APPS = TRUSTED_MACOS_APPS


def _proc_path(libproc, pid):
    import ctypes

    buf = ctypes.create_string_buffer(4096)
    if libproc.proc_pidpath(pid, buf, ctypes.sizeof(buf)) <= 0:
        return ""
    return buf.value.decode("utf-8", "replace")


def _proc_ppid(libproc, pid):
    import ctypes
    import struct

    info = ctypes.create_string_buffer(136)  # struct proc_bsdinfo
    if libproc.proc_pidinfo(pid, 3, 0, info, 136) != 136:  # PROC_PIDTBSDINFO
        return 0
    return struct.unpack_from("I", info.raw, 16)[0]  # pbi_ppid


def launched_by_trusted_app(prefixes=TRUSTED_APPS):
    """True only when an ancestor process executable is inside a trusted desktop app bundle.
    Uses macOS libproc (no subprocess: app sandboxes forbid exec of ps). Fails closed."""
    if sys.platform != "darwin":
        return False
    try:
        import ctypes

        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        pid = os.getppid()
        for _ in range(8):
            if pid <= 1:
                return False
            path = _proc_path(libproc, pid)
            if any(path.startswith(prefix) for prefix in prefixes):
                return True
            pid = _proc_ppid(libproc, pid)
        return False
    except Exception:  # noqa: BLE001 - fail closed
        return False


def main():
    os.umask(0o077)
    common = ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"]
    expected = subprocess.run(common, cwd=PROJECT, capture_output=True, text=True, timeout=5)
    current = subprocess.run(common, cwd=Path.cwd(), capture_output=True, text=True, timeout=5)
    in_project = not (expected.returncode or current.returncode
                      or expected.stdout.strip() != current.stdout.strip())
    if not in_project and not launched_by_trusted_app():
        return
    ensure_state()
    for line in sys.stdin:
        try:
            result = handle(json.loads(line), secret_file(BASE / "agent-client.json"))
        except (ValueError, OSError, KeyError, TypeError, AttributeError):
            result = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid bridge request."}}
        if result is not None:
            print(json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
