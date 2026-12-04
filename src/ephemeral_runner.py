"""Run one-shot ephemeral tasks on Claude, Codex, Gemini (agy), or Orca and auto-close/clean on completion."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from bridge_settings import CLAUDE_CLI, CODEX_CLI, GEMINI_CLI, ORCA_CLI, PROJECT_DIR
from model_prefs import claude_cli_args, codex_cli_args, gemini_cli_args, resolve_prefs, validate_codex_permission

PROVIDERS = ("claude", "codex", "gemini", "orca")
UUID_RE = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")

EPHEMERAL_TARGETS = {
    "ephemeral-claude": {
        "transport": "ephemeral",
        "host": "local",
        "id": "ephemeral:claude",
        "provider": "claude",
        "display_name": "Ephemeral Claude (auto-close)",
        "available": True,
        "source": "builtin-ephemeral",
    },
    "ephemeral-codex": {
        "transport": "ephemeral",
        "host": "local",
        "id": "ephemeral:codex",
        "provider": "codex",
        "display_name": "Ephemeral Codex (auto-close)",
        "available": True,
        "source": "builtin-ephemeral",
    },
    "ephemeral-gemini": {
        "transport": "ephemeral",
        "host": "local",
        "id": "ephemeral:gemini",
        "provider": "gemini",
        "display_name": "Ephemeral Gemini/agy (auto-close)",
        "available": True,
        "source": "builtin-ephemeral",
    },
    "ephemeral-orca": {
        "transport": "ephemeral",
        "host": "local",
        "id": "ephemeral:orca",
        "provider": "orca",
        "display_name": "Ephemeral Orca Worker (auto-close)",
        "available": True,
        "source": "builtin-ephemeral",
    },
}


def _default_env(env=None):
    merged = (env or os.environ).copy()
    home = str(Path.home())
    extra = [
        f"{home}/.local/bin",
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
    ]
    current = [p for p in merged.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").split(":") if p]
    merged["PATH"] = ":".join([p for p in extra if p not in current] + current)
    merged.setdefault("HOME", home)
    return merged


def run_ephemeral(
    provider,
    prompt,
    *,
    cwd=None,
    timeout=300,
    env=None,
    orca_agent="claude",
    model=None,
    effort=None,
    permission_mode=None,
    config=None,
):
    if provider not in PROVIDERS:
        raise ValueError(f"Unsupported ephemeral provider: {provider}")
    work_dir = Path(cwd) if cwd else PROJECT_DIR
    if not work_dir.is_dir():
        work_dir = Path.home()
    proc_env = _default_env(env)
    inner_prov = ("gemini" if orca_agent in {"antigravity", "agy", "gemini"} else orca_agent) if provider == "orca" else provider
    if inner_prov == "codex":
        validate_codex_permission(permission_mode)
    prefs = resolve_prefs(config or {}, None, provider=inner_prov, model=model, effort=effort)
    eff_model = prefs["model"]
    eff_effort = prefs["effort"]

    if provider == "claude":
        res = subprocess.run(
            [CLAUDE_CLI, "-p", "--no-session-persistence", *claude_cli_args(eff_model, eff_effort)],
            input=prompt,
            text=True,
            cwd=work_dir,
            env=proc_env,
            capture_output=True,
            timeout=timeout,
        )
        if res.returncode != 0 and not res.stdout.strip():
            raise RuntimeError(f"Ephemeral Claude exited with {res.returncode}")
        return res.stdout.strip()

    if provider == "codex":
        fd, out_file = tempfile.mkstemp(prefix="bridge-codex-ephemeral-", suffix=".txt")
        os.close(fd)
        try:
            res = subprocess.run(
                [CODEX_CLI, "exec", "--ephemeral", "--skip-git-repo-check", *codex_cli_args(eff_model, eff_effort), "-o", out_file, "-"],
                input=prompt,
                text=True,
                cwd=work_dir,
                env=proc_env,
                capture_output=True,
                timeout=timeout,
            )
            reply = Path(out_file).read_text(encoding="utf-8", errors="replace").strip()
            if not reply and res.stdout.strip():
                reply = res.stdout.strip()
            if res.returncode != 0 and not reply:
                raise RuntimeError(f"Ephemeral Codex exited with {res.returncode}")
            return reply
        finally:
            Path(out_file).unlink(missing_ok=True)

    if provider == "gemini":
        cid = None
        try:
            res = subprocess.run(
                [GEMINI_CLI, *gemini_cli_args(eff_model, eff_effort), "--print", prompt, "--output-format", "json", "--disable-slash-commands"],
                text=True,
                cwd=work_dir,
                env=proc_env,
                capture_output=True,
                timeout=timeout,
            )
            raw = res.stdout.strip()
            reply = ""
            if raw:
                try:
                    for line in reversed(raw.splitlines()):
                        line = line.strip()
                        if line.startswith("{") and line.endswith("}"):
                            parsed = json.loads(line)
                            cid = parsed.get("conversation_id")
                            reply = str(parsed.get("response") or "").strip()
                            break
                except ValueError:
                    reply = raw
            if res.returncode != 0 and not reply:
                raise RuntimeError(f"Ephemeral Gemini exited with {res.returncode}")
            return reply
        finally:
            if isinstance(cid, str) and UUID_RE.fullmatch(cid):
                subprocess.run(
                    [GEMINI_CLI, "conversations", "clean", "-y", cid],
                    cwd=work_dir,
                    env=proc_env,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )

    if provider == "orca":
        wt_arg = f"path:{work_dir}" if (work_dir / ".git").exists() else "active"
        fd_in, in_file = tempfile.mkstemp(prefix="bridge-orca-ephemeral-in-", suffix=".txt")
        fd_out, out_file = tempfile.mkstemp(prefix="bridge-orca-ephemeral-out-", suffix=".txt")
        os.close(fd_in)
        os.close(fd_out)
        Path(in_file).write_text(prompt, encoding="utf-8")
        if inner_prov == "codex":
            inner_args = " ".join(shlex.quote(a) for a in [CODEX_CLI, "exec", "--ephemeral", "--skip-git-repo-check", *codex_cli_args(eff_model, eff_effort), "-o", out_file, "-"])
            shell_cmd = f"{inner_args} < {shlex.quote(in_file)}; exit"
        else:
            inner_args = " ".join(shlex.quote(a) for a in [CLAUDE_CLI, "-p", "--no-session-persistence", *claude_cli_args(eff_model, eff_effort)])
            shell_cmd = f"{inner_args} < {shlex.quote(in_file)} > {shlex.quote(out_file)}; exit"
        handle = None
        try:
            created = subprocess.run(
                [ORCA_CLI, "terminal", "create", "--worktree", wt_arg, "--title", "Ephemeral Bridge Worker", "--command", shell_cmd, "--json"],
                text=True,
                cwd=work_dir,
                env=proc_env,
                capture_output=True,
                timeout=20,
                check=True,
            )
            handle = json.loads(created.stdout).get("result", {}).get("terminal", {}).get("handle")
            if not handle:
                raise RuntimeError("Orca terminal create did not return a handle.")
            wait_ms = str(min(max(int(timeout), 10), 600) * 1000)
            subprocess.run(
                [ORCA_CLI, "terminal", "wait", "--terminal", handle, "--for", "exit", "--timeout-ms", wait_ms, "--json"],
                text=True,
                cwd=work_dir,
                env=proc_env,
                capture_output=True,
                timeout=int(timeout) + 15,
                check=False,
            )
            return Path(out_file).read_text(encoding="utf-8", errors="replace").strip()
        finally:
            Path(in_file).unlink(missing_ok=True)
            Path(out_file).unlink(missing_ok=True)
            if handle:
                subprocess.run(
                    [ORCA_CLI, "terminal", "close", "--terminal", handle, "--tab", "--json"],
                    cwd=work_dir,
                    env=proc_env,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )

    raise ValueError(f"Unsupported ephemeral provider: {provider}")
