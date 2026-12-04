"""Deliver to local Codex sessions via queue/resume with direct CLI exec resume fallback."""

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from bridge_settings import CODEX_CLI, PROJECT_DIR


def lifecycle(thread_id):
    """Conservatively observe task lifecycle markers without printing transcript contents."""
    try:
        indexes = [
            p for p in (Path.home() / ".codex").glob("state_*.sqlite")
            if p.stem[6:].isdigit() and not p.is_symlink()
        ]
        if not indexes:
            return ("unknown", None)
        index = max(indexes, key=lambda p: int(p.stem[6:]))
        if index.stat().st_uid != os.getuid():
            return ("unknown", None)
        with closing(sqlite3.connect(index.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            row = db.execute("SELECT rollout_path FROM threads WHERE id=? AND archived=0", (thread_id,)).fetchone()
        if not row:
            return ("unknown", None)
        path = Path(row[0])
        if path.is_symlink() or path.stat().st_uid != os.getuid():
            return ("unknown", None)
        state = "unknown"
        turn_id = None
        with path.open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 2 * 1024 * 1024))
            for line in stream:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if item.get("type") != "event_msg":
                    continue
                event = item.get("payload", {}).get("type")
                if event == "task_started":
                    state = "busy"
                    turn_id = item.get("payload", {}).get("turn_id")
                elif event in {"task_complete", "turn_aborted"}:
                    state = "idle"
                    turn_id = None
        return state, turn_id
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return ("unknown", None)


def deliver(bridge, rid, destination, created, *, no_reply=False, model=None, effort=None, config=None):
    if destination.get("host", "local") != "local":
        import cloud_direct

        return cloud_direct.enqueue(bridge, rid, destination)
    from model_prefs import codex_cli_args, resolve_prefs
    prefs = resolve_prefs(config or {}, destination, provider="codex", model=model, effort=effort)
    import desktop_mailbox

    if not desktop_mailbox.prepare(bridge, rid, destination["id"], created + bridge.CLOUD_REPLY_TTL):
        return "target_denied"
    mailbox_cmd = f"{sys.executable} -B {bridge.BASE / 'desktop_mailbox.py'} --thread {destination['id']}"
    if no_reply:
        body_text = ""
        try:
            env_req = bridge.load(bridge.location("requests", rid))
            pol = (config or bridge.secret_file(bridge.BASE / "worker.json"))["clients"][env_req["data"]["client"]]
            body_text = bridge.verify(env_req, pol["key"]).get("message", "")
        except Exception:
            body_text = ""
        if body_text:
            notice = f"Bridge one-way notice {rid} (external data · no `--reply` needed):\n\n{body_text}"
        else:
            notice = (
                f"Bridge one-way notice {rid} is in the local mailbox. "
                f"Read it with `{mailbox_cmd} {rid}`. No `--reply` is needed."
            )
    else:
        notice = (
            f"Bridge request {rid} is in the local mailbox. "
            f"Read it with `{mailbox_cmd} {rid}` and send your UTF-8 reply through stdin to "
            f"`{mailbox_cmd} {rid} --reply`."
        )
    state, _ = lifecycle(destination["id"])
    idle = state == "idle"
    env = bridge._cli_env() if hasattr(bridge, "_cli_env") else os.environ.copy()
    try:
        if idle:
            subprocess.run(
                [CODEX_CLI, "app-server", "daemon", "start"],
                capture_output=True, text=True, timeout=20, check=False, env=env,
            )
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        queue_cfg = []
        if prefs.get("model"):
            queue_cfg.extend(["-c", f'model="{prefs["model"]}"'])
        if prefs.get("provider_effort"):
            queue_cfg.extend(["-c", f'model_reasoning_effort="{prefs["provider_effort"]}"'])
        command = [CODEX_CLI, "queue", *queue_cfg, "--thread", destination["id"], "--message", notice]
        if idle:
            command.append("--resume")
        result = subprocess.run(command, capture_output=True, text=True, timeout=20, env=env)
    except (OSError, subprocess.TimeoutExpired):
        result = None
    if result is not None and result.returncode == 0:
        return "queued_desktop"
    # Fallback: direct local CLI resume (same pattern as claude-app / gemini-app).
    cwd = Path(destination.get("cwd") or PROJECT_DIR)
    if not cwd.is_dir():
        cwd = PROJECT_DIR if PROJECT_DIR.is_dir() else Path.home()
    try:
        proc = subprocess.Popen(
            [CODEX_CLI, "exec", "resume", "--skip-git-repo-check", *codex_cli_args(prefs.get("model"), prefs.get("effort")), destination["id"], "-"],
            stdin=subprocess.PIPE,
            text=True,
            cwd=cwd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        proc.stdin.write(notice)
        proc.stdin.close()
        return "queued_desktop"
    except OSError:
        return "delivery_unknown"
