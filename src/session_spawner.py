"""Spawn standalone CLI, Cloud, or Orca sessions with model and reasoning-effort control."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

from bridge_settings import CLAUDE_CLI, CODEX_CLI, GEMINI_CLI, ORCA_CLI, PROJECT_DIR
from model_prefs import (
    MODEL_RE,
    claude_cli_args,
    codex_cli_args,
    gemini_cli_args,
    normalize_spawn_provider,
    orca_launch_args,
    parse_model_effort,
    resolve_prefs,
    validate_codex_permission,
    verify_codex_config_full_access,
)

UUID_RE = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
DEFAULT_INIT_PROMPT = "Session initialization check. Reply with the single word READY."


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


def _resolve_cwd(cwd=None, default_dir=None):
    if cwd and str(cwd).strip():
        candidate = Path(str(cwd).strip()).expanduser()
        if candidate.is_dir():
            return candidate.resolve()
        raise ValueError(f"Working directory does not exist: {cwd}")
    if default_dir and Path(default_dir).is_dir():
        return Path(default_dir).resolve()
    return PROJECT_DIR.resolve() if PROJECT_DIR.is_dir() else Path.cwd().resolve()


def _auto_alias(prefix, raw_id):
    digest = hashlib.sha256(str(raw_id).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest}"


def spawn_session(
    config,
    provider,
    *,
    alias=None,
    display_name=None,
    model=None,
    effort=None,
    permission_mode=None,
    prompt=None,
    cwd=None,
    orca_agent="antigravity",
    surface="chat",
    timeout=120,
    env=None,
    default_cwd=None,
    base_dir=None,
    home=None,
):
    """Create a new AI session (standalone CLI without Orca, Cloud, or Orca) and return its bridge target spec."""
    spawn_kind = normalize_spawn_provider(provider)
    explicit_model, explicit_effort = parse_model_effort(model, effort)
    underlying = (
        ("gemini" if orca_agent in {"antigravity", "agy", "gemini"} else (orca_agent or "").strip().lower())
        if spawn_kind == "orca"
        else spawn_kind.replace("-cloud", "")
    )
    codex_perm = validate_codex_permission(permission_mode) if underlying == "codex" else None
    if spawn_kind == "orca" and underlying == "codex":
        verify_codex_config_full_access(home=home)
    resolved = resolve_prefs(
        config,
        None,
        provider=underlying,
        model=explicit_model,
        effort=explicit_effort,
    )
    eff_model = resolved["model"]
    eff_effort = resolved["effort"]
    proc_env = _default_env(env)
    init_prompt = (prompt or "").strip() or DEFAULT_INIT_PROMPT
    title = (display_name or "").strip()[:120] or None

    if spawn_kind == "claude":
        work_dir = _resolve_cwd(cwd, default_cwd)
        sid = str(uuid.uuid4())
        cmd = [CLAUDE_CLI, "-p", "--session-id", sid, *claude_cli_args(eff_model, eff_effort)]
        if title:
            cmd.extend(["--name", title])
        res = subprocess.run(
            cmd,
            input=init_prompt,
            text=True,
            cwd=work_dir,
            env=proc_env,
            capture_output=True,
            timeout=timeout,
        )
        reply = (res.stdout or "").strip()
        if res.returncode != 0 and not reply:
            err_tail = (res.stderr or "").strip()[-240:]
            raise RuntimeError(f"Standalone Claude CLI spawn failed ({res.returncode}): {err_tail}")
        chosen_alias = alias or _auto_alias("claude-cli", sid)
        dest = {
            "transport": "claude-app",
            "host": "local",
            "id": sid,
            "provider": "claude",
            "delivery_path": "claude_app_cli",
            "available": True,
            "source": "user-designated",
            "cwd": str(work_dir),
            "display_name": title or chosen_alias,
        }
        if explicit_model:
            dest["model"] = explicit_model
        if explicit_effort:
            dest["effort"] = explicit_effort
        return {
            "alias": chosen_alias,
            "destination": dest,
            "effective_model": eff_model,
            "effective_effort": resolved["provider_effort"],
            "initial_reply": reply[:500],
        }

    if spawn_kind == "codex":
        work_dir = _resolve_cwd(cwd, default_cwd)
        fd, out_file = tempfile.mkstemp(prefix="bridge-codex-spawn-", suffix=".txt")
        os.close(fd)
        try:
            cmd = [
                CODEX_CLI,
                "exec",
                "--skip-git-repo-check",
                "--json",
                *codex_cli_args(eff_model, eff_effort, permission_mode=codex_perm),
                "-o",
                out_file,
                "-",
            ]
            res = subprocess.run(
                cmd,
                input=init_prompt,
                text=True,
                cwd=work_dir,
                env=proc_env,
                capture_output=True,
                timeout=timeout,
            )
            tid = None
            for line in (res.stdout or "").splitlines():
                line = line.strip()
                if not (line.startswith("{") and line.endswith("}")):
                    continue
                try:
                    evt = json.loads(line)
                except ValueError:
                    continue
                cand = evt.get("thread_id") or (evt.get("thread") or {}).get("id")
                if isinstance(cand, str) and UUID_RE.fullmatch(cand):
                    tid = cand
                    break
            reply = Path(out_file).read_text(encoding="utf-8", errors="replace").strip()
            if not tid:
                err_tail = (res.stderr or res.stdout or "").strip()[-240:]
                raise RuntimeError(f"Standalone Codex CLI spawn did not return a thread_id: {err_tail}")
        finally:
            Path(out_file).unlink(missing_ok=True)
        chosen_alias = alias or _auto_alias("codex-cli", tid)
        dest = {
            "transport": "codex-desktop",
            "host": "local",
            "id": tid,
            "provider": "codex",
            "delivery_path": "codex_cli_exec",
            "available": True,
            "source": "user-designated",
            "cwd": str(work_dir),
            "display_name": title or chosen_alias,
            "permission_mode": codex_perm,
        }
        if explicit_model:
            dest["model"] = explicit_model
        if explicit_effort:
            dest["effort"] = explicit_effort
        return {
            "alias": chosen_alias,
            "destination": dest,
            "effective_model": eff_model,
            "effective_effort": resolved["provider_effort"],
            "effective_permission": codex_perm,
            "initial_reply": reply[:500],
        }

    if spawn_kind == "gemini":
        work_dir = _resolve_cwd(cwd, default_cwd)
        cmd = [
            GEMINI_CLI,
            *gemini_cli_args(eff_model, eff_effort),
            "--print",
            init_prompt,
            "--output-format",
            "json",
            "--disable-slash-commands",
        ]
        res = subprocess.run(
            cmd,
            text=True,
            cwd=work_dir,
            env=proc_env,
            capture_output=True,
            timeout=timeout,
        )
        cid = None
        reply = ""
        for line in reversed((res.stdout or "").splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    parsed = json.loads(line)
                except ValueError:
                    continue
                cand = parsed.get("conversation_id")
                if isinstance(cand, str) and UUID_RE.fullmatch(cand):
                    cid = cand
                    reply = str(parsed.get("response") or "").strip()
                    break
        if not cid:
            err_tail = (res.stderr or res.stdout or "").strip()[-240:]
            raise RuntimeError(f"Standalone Gemini/agy CLI spawn did not return conversation_id: {err_tail}")
        chosen_alias = alias or _auto_alias("gemini-cli", cid)
        dest = {
            "transport": "gemini-app",
            "host": "local",
            "id": cid,
            "provider": "gemini",
            "delivery_path": "gemini_app_cli",
            "available": True,
            "source": "user-designated",
            "cwd": str(work_dir),
            "display_name": title or chosen_alias,
        }
        if explicit_model:
            dest["model"] = explicit_model
        if explicit_effort:
            dest["effort"] = explicit_effort
        return {
            "alias": chosen_alias,
            "destination": dest,
            "effective_model": eff_model,
            "effective_effort": resolved["provider_effort"],
            "initial_reply": reply[:500],
        }

    if spawn_kind == "claude-cloud":
        import create_claude_cloud as ccc

        work_dir = _resolve_cwd(cwd, default_cwd)
        project = ccc.checkout(work_dir)
        cloud_title = title or alias or "Claude Cloud Worker"
        cmd = [
            CLAUDE_CLI,
            "-p",
            "--cloud",
            "--output-format",
            "json",
            "--name",
            cloud_title,
            *claude_cli_args(eff_model, eff_effort),
        ]
        res = subprocess.run(
            cmd,
            cwd=project,
            input=init_prompt,
            check=False,
            capture_output=True,
            text=True,
            env=proc_env,
            timeout=max(timeout, 90),
        )
        identity, url = ccc.receipt(res.stdout, res.returncode)
        chosen_alias = alias or ccc.alias_for(identity)
        dest = {
            "transport": "claude",
            "id": identity,
            "provider": "claude",
            "display_name": cloud_title,
            "source": "user-designated" if alias else ccc.SOURCE,
            "url": url,
        }
        if explicit_model:
            dest["model"] = explicit_model
        if explicit_effort:
            dest["effort"] = explicit_effort
        return {
            "alias": chosen_alias,
            "destination": dest,
            "effective_model": eff_model,
            "effective_effort": resolved["provider_effort"],
            "url": url,
        }

    if spawn_kind == "codex-cloud":
        bdir = Path(base_dir) if base_dir else Path(__file__).resolve().parent
        runtime_py = bdir / "cloud-runtime/bin/python3"
        helper = bdir / "create_codex_cloud.py"
        if not helper.is_file():
            alt = bdir.parent / "examples/cloud-direct/create_codex_cloud.py"
            if alt.is_file():
                helper = alt
        py_bin = str(runtime_py) if runtime_py.is_file() else "python3"
        if not helper.is_file():
            raise RuntimeError("Codex Cloud WebSocket helper is not installed on this host.")
        cloud_title = title or alias or "Codex Cloud Worker"
        cloud_cwd = str(cwd).strip() if cwd and str(cwd).strip() else "/workspace"
        cmd = [
            py_bin,
            "-B",
            str(helper),
            "--title",
            cloud_title,
            "--cwd",
            cloud_cwd,
            "--effort",
            resolved["provider_effort"],
            "--permission",
            codex_perm,
        ]
        if eff_model and MODEL_RE.fullmatch(eff_model):
            cmd.extend(["--model", eff_model])
        if prompt and prompt.strip():
            cmd.extend(["--prompt", prompt.strip()])
        res = subprocess.run(cmd, text=True, capture_output=True, env=proc_env, timeout=max(timeout, 60))
        if res.returncode != 0:
            err_tail = (res.stderr or res.stdout or "").strip()[-240:]
            raise RuntimeError(f"Codex Cloud spawn failed: {err_tail}")
        receipt = json.loads(res.stdout.strip().splitlines()[-1])
        tid = receipt["thread_id"]
        chosen_alias = alias or _auto_alias("codex-cloud", tid)
        dest = {
            "transport": "codex-desktop",
            "host": "durable",
            "id": tid,
            "provider": "codex",
            "cloud_live": True,
            "delivery_path": "cloud_direct_queue",
            "available": True,
            "source": "user-designated",
            "display_name": cloud_title,
            "permission_mode": codex_perm,
        }
        if explicit_model:
            dest["model"] = explicit_model
        if explicit_effort:
            dest["effort"] = explicit_effort
        return {
            "alias": chosen_alias,
            "destination": dest,
            "effective_model": eff_model,
            "effective_effort": resolved["provider_effort"],
            "effective_permission": codex_perm,
        }

    if spawn_kind == "orca":
        agent_map = {"agy": "antigravity", "gemini": "antigravity", "antigravity": "antigravity", "claude": "claude", "codex": "codex"}
        target_agent = agent_map.get((orca_agent or "antigravity").strip().lower(), orca_agent)
        if surface not in {"chat", "terminal"}:
            raise ValueError("Orca surface must be 'chat' or 'terminal'.")
        wt_selector = "active"
        if cwd and str(cwd).strip():
            raw_cwd = str(cwd).strip()
            wt_selector = raw_cwd if ":" in raw_cwd or raw_cwd in {"active", "current"} else f"path:{_resolve_cwd(raw_cwd)}"
        model_flags = orca_launch_args(
            target_agent,
            eff_model,
            eff_effort,
            force_effort=bool(explicit_effort or eff_model),
            home=home,
        )
        cmd = [
            ORCA_CLI,
            "agent",
            "launch",
            "--agent",
            target_agent,
            "--surface",
            surface,
            "--worktree",
            wt_selector,
            "--prompt",
            init_prompt,
            *model_flags,
            "--json",
        ]
        res = subprocess.run(cmd, text=True, capture_output=True, env=proc_env, timeout=60)
        if res.returncode != 0:
            err_tail = (res.stderr or res.stdout or "").strip()[-240:]
            raise RuntimeError(f"Orca launch failed: {err_tail}")
        parsed = json.loads(res.stdout)
        outcome = (parsed.get("result", {}).get("launch", {}) or parsed.get("result", {})).get("outcome") or {}
        chat_sid = outcome.get("orcaSessionId") or outcome.get("sessionId")
        handle = outcome.get("handle") or parsed.get("result", {}).get("agentTerminalHandle")
        if chat_sid and surface == "chat":
            if title:
                subprocess.run(
                    [ORCA_CLI, "chat", "rename", "--session", chat_sid, "--name", title, "--json"],
                    text=True,
                    capture_output=True,
                    env=proc_env,
                    timeout=15,
                    check=False,
                )
            chosen_alias = alias or _auto_alias("orca-chat", chat_sid)
            dest = {
                "transport": "orca-chat",
                "host": "local",
                "id": f"orca_session_id:{chat_sid}",
                "incarnation": chat_sid,
                "orca_session_id": chat_sid,
                "provider": target_agent,
                "delivery_path": "native_mail",
                "available": True,
                "source": "user-designated",
                "display_name": title or chosen_alias,
            }
        elif handle:
            chosen_alias = alias or f"orca-{handle.removeprefix('term_').lower()}"
            dest = {
                "transport": "orca",
                "host": "local",
                "id": handle,
                "incarnation": outcome.get("incarnationId") or handle,
                "provider": target_agent,
                "delivery_path": "native_mail",
                "available": True,
                "source": "user-designated",
                "display_name": title or chosen_alias,
            }
        else:
            raise RuntimeError("Orca launch succeeded without returning a chat session ID or terminal handle.")
        if codex_perm:
            dest["permission_mode"] = codex_perm
        if explicit_model:
            dest["model"] = explicit_model
        if explicit_effort:
            dest["effort"] = explicit_effort
        return {
            "alias": chosen_alias,
            "destination": dest,
            "effective_model": eff_model or (model_flags[1] if len(model_flags) >= 2 else None),
            "effective_effort": resolved["provider_effort"],
            **({"effective_permission": codex_perm} if codex_perm else {}),
        }

    raise ValueError(f"Unsupported spawn provider: {provider}")
