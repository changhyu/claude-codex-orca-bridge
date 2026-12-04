#!/usr/bin/env bash
# One-command idempotent installer / uninstaller for claude-codex-orca-bridge.
#
# Quick start:
#   ./scripts/install.sh
#   ./scripts/install.sh --project /path/to/your/repo --origin https://bridge.example.com
#   ./scripts/install.sh --uninstall
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_DIR="$REPO_ROOT/src"

ORIGIN="${BRIDGE_CALLBACK_ORIGIN:-https://bridge.example.com}"
PROJECT_DIR="${BRIDGE_PROJECT_DIR:-$REPO_ROOT}"
PREFIX="${BRIDGE_LAUNCHD_PREFIX:-io.agentbridge}"
MCP_NAME="${BRIDGE_MCP_NAME:-agent-bridge}"
BIN_DIR="${BRIDGE_BIN_DIR:-$HOME/.local/bin}"
CLAUDE_SESSION=""
TUNNEL_TOKEN_FILE="${BRIDGE_TUNNEL_TOKEN_FILE:-$HOME/.cloudflared/bridge-tunnel.token}"
REGISTER_MCP="true"
START_WORKER="false"
UNINSTALL="false"
PYTHON_BIN="${BRIDGE_PYTHON:-$(command -v python3 || true)}"

usage() {
  cat <<'EOF'
Usage: ./scripts/install.sh [OPTIONS]

Options:
  --origin <https://...>        HTTPS callback origin (default: https://bridge.example.com)
  --project <dir>               Target git workspace for MCP scoping (default: repo root)
  --claude-session <session_id> Optional initial Claude Cloud session ID (enables --claude-connector)
  --prefix <label>              macOS launchd service prefix (default: io.agentbridge)
  --mcp-name <name>             MCP server key name in app configs (default: agent-bridge)
  --bin-dir <dir>               Directory to install bridge-ctl wrapper (default: ~/.local/bin)
  --tunnel-token-file <path>    Optional cloudflared token file for --cloud mode
  --no-mcp                      Skip auto-registering MCP in Claude / Codex / Gemini configs
  --start                       Start local bridge worker immediately after install
  --uninstall                   Stop LaunchAgents and remove bridge-ctl wrapper + MCP entries
  -h, --help                    Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --origin) ORIGIN="$2"; shift 2 ;;
    --project) PROJECT_DIR="$2"; shift 2 ;;
    --claude-session) CLAUDE_SESSION="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --mcp-name) MCP_NAME="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --tunnel-token-file) TUNNEL_TOKEN_FILE="$2"; shift 2 ;;
    --no-mcp) REGISTER_MCP="false"; shift ;;
    --start) START_WORKER="true"; shift ;;
    --uninstall) UNINSTALL="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then
  echo "Error: python3 (>=3.10) is required." >&2
  exit 1
fi

"$PYTHON_BIN" - <<'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit(f"Error: Python 3.10+ required, found {sys.version.split()[0]}")
PY

LA_DIR="$HOME/Library/LaunchAgents"
RETIRED_DIR="$SRC_DIR/retired-launchagents"
LOG_DIR="$HOME/Library/Logs/AgentBridge"
MCP_SCRIPT="$SRC_DIR/agent_mesh_mcp.py"

merge_json_mcp() {
  local action="$1" # add | remove
  local target_file="$2"
  "$PYTHON_BIN" -B - "$action" "$target_file" "$MCP_NAME" "$PYTHON_BIN" "$MCP_SCRIPT" "$PROJECT_DIR" "$ORIGIN" <<'PY'
import json, os, pathlib, sys

action, target, name, py_bin, script, proj, origin = sys.argv[1:8]
path = pathlib.Path(target)

if action == "remove":
    if not path.is_file():
        raise SystemExit(0)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        print(f"  [skip] invalid JSON left untouched: {path}")
        raise SystemExit(0)
    servers = data.get("mcpServers")
    if isinstance(servers, dict) and name in servers:
        del servers[name]
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
        print(f"  [removed] {name} from {path}")
    raise SystemExit(0)

path.parent.mkdir(parents=True, exist_ok=True)
data = {}
if path.is_file():
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        print(f"  [skip] invalid JSON left untouched: {path}", file=sys.stderr)
        raise SystemExit(0)
if not isinstance(data, dict):
    print(f"  [skip] unexpected JSON root in {path}", file=sys.stderr)
    raise SystemExit(0)

servers = data.setdefault("mcpServers", {})
entry = {
    "command": py_bin,
    "args": ["-B", script],
    "env": {
        "BRIDGE_PROJECT_DIR": proj,
        "BRIDGE_CALLBACK_ORIGIN": origin,
    },
}
if servers.get(name) == entry:
    print(f"  [ok] already registered in {path}")
    raise SystemExit(0)
servers[name] = entry
tmp = path.with_suffix(path.suffix + ".tmp")
tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
os.replace(tmp, path)
print(f"  [registered] {name} -> {path}")
PY
}

if [[ "$UNINSTALL" == "true" ]]; then
  echo "==> Uninstalling agent bridge ($PREFIX)..."
  if [[ "$(uname -s)" == "Darwin" ]]; then
    UID_NUM="$(id -u)"
    for svc in worker callback tunnel cloud-direct; do
      launchctl bootout "gui/$UID_NUM/$PREFIX.$svc" 2>/dev/null || true
      launchctl disable "gui/$UID_NUM/$PREFIX.$svc" 2>/dev/null || true
      rm -f "$LA_DIR/$PREFIX.$svc.plist" "$RETIRED_DIR/$PREFIX.$svc.plist"
    done
    echo "  [stopped] launchd services ($PREFIX.*)"
  fi
  if [[ -f "$BIN_DIR/bridge-ctl" ]]; then
    rm -f "$BIN_DIR/bridge-ctl"
    echo "  [removed] $BIN_DIR/bridge-ctl"
  fi
  if [[ "$REGISTER_MCP" == "true" ]]; then
    merge_json_mcp remove "$HOME/Library/Application Support/Claude/claude_desktop_config.json"
    merge_json_mcp remove "$HOME/.claude.json"
    merge_json_mcp remove "$HOME/.gemini/config/mcp_config.json"
    merge_json_mcp remove "$HOME/.gemini/settings.json"
    if command -v codex >/dev/null 2>&1; then
      codex mcp remove "$MCP_NAME" >/dev/null 2>&1 && echo "  [removed] $MCP_NAME from Codex" || true
    fi
  fi
  echo "Done. Existing secrets in $SRC_DIR/worker.json were preserved (delete manually if desired)."
  exit 0
fi

echo "==> 1/5 Initializing bridge configuration (0600)..."
if [[ -f "$SRC_DIR/worker.json" ]]; then
  echo "  [ok] $SRC_DIR/worker.json already exists (preserved)"
else
  cfg_args=("$PYTHON_BIN" -B "$SRC_DIR/secure_bridge.py" configure --origin "$ORIGIN" --workspace-agent --local-direct)
  if [[ -n "$CLAUDE_SESSION" ]]; then
    cfg_args+=(--claude "$CLAUDE_SESSION" --claude-connector)
  fi
  BRIDGE_CALLBACK_ORIGIN="$ORIGIN" BRIDGE_PROJECT_DIR="$PROJECT_DIR" "${cfg_args[@]}"
fi

echo "==> 2/5 Installing bridge-ctl wrapper in $BIN_DIR..."
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/bridge-ctl" <<EOF
#!/usr/bin/env bash
export BRIDGE_DIR="$SRC_DIR"
export BRIDGE_LAUNCHD_PREFIX="$PREFIX"
export BRIDGE_PYTHON="$PYTHON_BIN"
export BRIDGE_CALLBACK_ORIGIN="$ORIGIN"
export BRIDGE_PROJECT_DIR="$PROJECT_DIR"
exec "$SCRIPT_DIR/bridge-ctl" "\$@"
EOF
chmod +x "$BIN_DIR/bridge-ctl" "$SCRIPT_DIR/bridge-ctl"
echo "  [installed] $BIN_DIR/bridge-ctl"

echo "==> 3/5 Generating service definitions..."
if [[ "$(uname -s)" == "Darwin" ]]; then
  mkdir -p "$LA_DIR" "$RETIRED_DIR" "$LOG_DIR"
  chmod 700 "$RETIRED_DIR" "$LOG_DIR"
  CLOUDFLARED_BIN="$(command -v cloudflared || true)"
  USER_PATH="$BIN_DIR:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
  if [[ -n "${PATH:-}" ]]; then
    USER_PATH="$BIN_DIR:$PATH"
  fi
  "$PYTHON_BIN" -B - "$LA_DIR" "$RETIRED_DIR" "$LOG_DIR" "$PREFIX" "$PYTHON_BIN" "$SRC_DIR" "$USER_PATH" "$ORIGIN" "$PROJECT_DIR" "$CLOUDFLARED_BIN" "$TUNNEL_TOKEN_FILE" <<'PY'
import os, pathlib, plistlib, sys

la_dir, retired_dir, log_dir, prefix, py_bin, src_dir, user_path, origin, proj, cf_bin, token_file = sys.argv[1:12]
env_vars = {
    "HOME": str(pathlib.Path.home()),
    "PATH": user_path,
    "BRIDGE_CALLBACK_ORIGIN": origin,
    "BRIDGE_PROJECT_DIR": proj,
    "BRIDGE_LAUNCHD_PREFIX": prefix,
}

def write_plist(path, label, program_args, keep_alive):
    payload = {
        "Label": label,
        "ProgramArguments": program_args,
        "WorkingDirectory": src_dir,
        "EnvironmentVariables": env_vars,
        "RunAtLoad": False,
        "KeepAlive": keep_alive,
        "ThrottleInterval": 5,
        "Umask": 0o077,
        "StandardOutPath": f"{log_dir}/{label}.out.log",
        "StandardErrorPath": f"{log_dir}/{label}.err.log",
    }
    p = pathlib.Path(path)
    p.write_bytes(plistlib.dumps(payload))
    os.chmod(p, 0o600)
    print(f"  [plist] {p}")

write_plist(
    f"{la_dir}/{prefix}.worker.plist",
    f"{prefix}.worker",
    [py_bin, "-B", f"{src_dir}/secure_bridge.py", "worker", "worker.json"],
    {"SuccessfulExit": False},
)
write_plist(
    f"{retired_dir}/{prefix}.callback.plist",
    f"{prefix}.callback",
    [py_bin, "-B", f"{src_dir}/secure_bridge.py", "callback", "--port", "8766"],
    True,
)
write_plist(
    f"{retired_dir}/{prefix}.cloud-direct.plist",
    f"{prefix}.cloud-direct",
    [py_bin, "-B", f"{src_dir}/cloud_direct.py"],
    True,
)
if cf_bin:
    write_plist(
        f"{retired_dir}/{prefix}.tunnel.plist",
        f"{prefix}.tunnel",
        [cf_bin, "tunnel", "run", "--token-file", token_file],
        True,
    )
PY
else
  echo "  [info] Non-macOS host detected; skipping LaunchAgents (run worker via systemd/tmux)."
fi

echo "==> 4/5 Auto-registering local stdio MCP ($MCP_NAME) for detected apps..."
if [[ "$REGISTER_MCP" == "true" ]]; then
  if [[ -d "/Applications/Claude.app" || -d "$HOME/Library/Application Support/Claude" ]]; then
    merge_json_mcp add "$HOME/Library/Application Support/Claude/claude_desktop_config.json"
  fi
  if command -v claude >/dev/null 2>&1 || [[ -f "$HOME/.claude.json" ]]; then
    merge_json_mcp add "$HOME/.claude.json"
  fi
  if [[ -d "/Applications/Gemini.app" || -d "$HOME/.gemini" ]] || command -v agy >/dev/null 2>&1; then
    merge_json_mcp add "$HOME/.gemini/config/mcp_config.json"
    merge_json_mcp add "$HOME/.gemini/settings.json"
  fi
  if command -v codex >/dev/null 2>&1; then
    if codex mcp list 2>/dev/null | awk '{print $1}' | grep -qx "$MCP_NAME"; then
      echo "  [ok] $MCP_NAME already registered in Codex"
    else
      if codex mcp add "$MCP_NAME" -- "$PYTHON_BIN" -B "$MCP_SCRIPT" >/dev/null 2>&1; then
        echo "  [registered] $MCP_NAME -> Codex (~/.codex/config.toml)"
      else
        echo "  [warn] codex mcp add failed; register manually with:" >&2
        echo "         codex mcp add $MCP_NAME -- $PYTHON_BIN -B $MCP_SCRIPT" >&2
      fi
    fi
  fi
else
  echo "  [skipped] --no-mcp specified"
fi

echo "==> 5/5 Running one-shot session sync..."
"$BIN_DIR/bridge-ctl" sync || true

if [[ "$START_WORKER" == "true" && "$(uname -s)" == "Darwin" ]]; then
  "$BIN_DIR/bridge-ctl" on
fi

echo ""
echo "Installation complete!"
echo "  Local 4-app direct mode (worker only):  $BIN_DIR/bridge-ctl on"
echo "  Local + Cloud bidirectional mode:       $BIN_DIR/bridge-ctl on --cloud"
echo "  Check status / list / stop:             $BIN_DIR/bridge-ctl status | list | off"
echo "  Uninstall cleanly:                      ./scripts/install.sh --uninstall"
