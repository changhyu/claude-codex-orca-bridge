"""Maintain a local relay catalog from owned desktop session stores and runtime identities.

Scans local session metadata directly from disk (no browser automation or busy polling):
- Claude Desktop (Claude.app): ~/Library/Application Support/Claude/claude-code-sessions/**/local_*.json
- Gemini / Antigravity (agy):  ~/.gemini/antigravity-cli/conversation_summaries.db
- Codex Desktop / CLI:         ~/.codex/state_*.sqlite and ~/.codex/.codex-global-state.json
- Orca IDE runtime:            local chat sessions and agent terminals
"""

from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import unquote, urlparse

from bridge_settings import PROJECT_DIR
import orca_bridge
import secure_bridge as bridge

SOURCE = "mac-auto-registry"
UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
GENERIC_TITLES = {"", "codex", "codex cloud", "claude", "claude app", "gemini", "gemini app", "terminal"}


def sync_role_aliases(config, excluded=None):
    excluded = set(excluded or ())
    targets = config.get("targets", {})
    role_specs = config.get("role_aliases", {})
    if not isinstance(role_specs, dict):
        return
    for role_alias, spec in role_specs.items():
        if role_alias in excluded or not isinstance(spec, dict):
            continue
        want_title = str(spec.get("display_name") or "").strip()
        if not want_title:
            continue
        prefer = list(spec.get("prefer_transports") or ["orca-chat", "orca", "gemini-app", "claude-app", "codex-desktop"])
        want_host = spec.get("host")
        want_provider = spec.get("provider")
        candidates = []
        for name, dest in targets.items():
            if name == role_alias or dest.get("source") == "role-alias" or dest.get("available") is False:
                continue
            if str(dest.get("display_name") or "").strip() != want_title:
                continue
            if want_host and dest.get("host", "local") != want_host:
                continue
            if want_provider and dest.get("provider") != want_provider:
                continue
            rank = prefer.index(dest.get("transport")) if dest.get("transport") in prefer else len(prefer)
            candidates.append((rank, -(dest.get("last_seen") or 0), name, dest))
        prior = targets.get(role_alias, {})
        if candidates:
            candidates.sort(key=lambda item: (item[0], item[1], item[2]))
            _, _, best_alias, best_dest = candidates[0]
            preserved = {k: prior[k] for k in ("model", "effort") if k in prior}
            targets[role_alias] = {
                **best_dest,
                **preserved,
                "source": "role-alias",
                "canonical_alias": best_alias,
                "mac_auto_managed": False,
                "available": True,
            }
            for policy in config.get("clients", {}).values():
                if role_alias not in policy["allow"]:
                    policy["allow"] = sorted(set(policy["allow"]) | {role_alias})
        elif prior.get("source") == "role-alias":
            prior["available"] = False
            for policy in config.get("clients", {}).values():
                policy["allow"] = [a for a in policy["allow"] if a != role_alias]


def resolve_target_alias(config, alias, allowed=None):
    targets = config.get("targets", {})
    redirects = config.get("alias_redirects", {})
    cur = alias
    visited = set()
    if isinstance(redirects, dict):
        while isinstance(cur, str) and cur in redirects and cur not in visited and len(visited) < 4:
            visited.add(cur)
            nxt = redirects[cur]
            if isinstance(nxt, str) and nxt:
                cur = nxt
            else:
                break
    dest = targets.get(cur)
    if dest and dest.get("available") is not False and (allowed is None or cur in allowed):
        return cur
    if dest and dest.get("available") is False:
        title = str(dest.get("display_name") or "").strip()
        if title.lower() not in GENERIC_TITLES:
            old_host = dest.get("host", "local")
            matches = {}
            for cand_alias, cand in targets.items():
                if cand.get("available") is False or cand.get("source") == "role-alias":
                    continue
                if allowed is not None and cand_alias not in allowed:
                    continue
                if str(cand.get("display_name") or "").strip() == title and cand.get("host", "local") == old_host:
                    matches.setdefault(key(cand), cand_alias)
            if len(matches) == 1:
                return next(iter(matches.values()))
    return cur


def key(row):
    return row["transport"], row.get("host", "local"), row["id"]


def check_local_codex_thread_full_access(thread_id, home=None):
    """Return False if thread_id exists in ~/.codex/state_*.sqlite without full access (or is archived)."""
    from model_prefs import is_codex_sqlite_row_full_access

    home_dir = Path(home) if home else Path.home()
    indexes = [
        p for p in (home_dir / ".codex").glob("state_*.sqlite")
        if re.fullmatch(r"state_\d+\.sqlite", p.name) and not p.is_symlink()
    ]
    if not indexes:
        return True
    index = max(indexes, key=lambda p: int(p.stem.split("_")[1]))
    if index.stat().st_uid != os.getuid():
        return False
    try:
        with closing(sqlite3.connect(index.as_uri() + "?mode=ro", uri=True, timeout=3)) as conn:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(threads)")}
            if not {"sandbox_policy", "approval_mode"} <= cols:
                row = conn.execute("SELECT archived FROM threads WHERE id=?", (thread_id,)).fetchone()
                return True if not row else not bool(row[0])
            row = conn.execute(
                "SELECT archived, sandbox_policy, approval_mode FROM threads WHERE id=?",
                (thread_id,),
            ).fetchone()
    except sqlite3.Error:
        return True
    if not row:
        return True
    closed, sandbox_policy, approval_mode = row
    if closed:
        return False
    return is_codex_sqlite_row_full_access(sandbox_policy, approval_mode)


def codex_rows(home):
    """Read active local Codex threads from the latest owned SQLite state index."""
    from model_prefs import CODEX_REQUIRED_PERMISSION, is_codex_sqlite_row_full_access

    indexes = [
        p for p in (home / ".codex").glob("state_*.sqlite")
        if re.fullmatch(r"state_\d+\.sqlite", p.name) and not p.is_symlink()
    ]
    if not indexes:
        return [], set()
    index = max(indexes, key=lambda p: int(p.stem.split("_")[1]))
    if index.stat().st_uid != os.getuid():
        raise ValueError("Session index owner changed.")
    rows, archived = [], set()
    with closing(sqlite3.connect(index.as_uri() + "?mode=ro", uri=True, timeout=3)) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(threads)")}
        has_perms = {"sandbox_policy", "approval_mode"} <= cols
        query = (
            "SELECT id, cwd, title, archived, source, sandbox_policy, approval_mode FROM threads "
            "WHERE source IN ('cli', 'vscode', 'exec') AND attached_thread_parent_id IS NULL"
            if has_perms
            else "SELECT id, cwd, title, archived, source, NULL, NULL FROM threads "
                 "WHERE source IN ('cli', 'vscode', 'exec') AND attached_thread_parent_id IS NULL"
        )
        for tid, cwd, title, closed, source, sandbox_policy, approval_mode in conn.execute(query):
            if not isinstance(tid, str) or not UUID.fullmatch(tid):
                continue
            if closed or (has_perms and not is_codex_sqlite_row_full_access(sandbox_policy, approval_mode)):
                archived.add(tid)
                continue
            rows.append({
                "transport": "codex-desktop",
                "host": "local",
                "id": tid,
                "display_name": (title or "Codex")[:120],
                "cwd": cwd,
                "provider": "codex",
                "index_source": source,
                "permission_mode": CODEX_REQUIRED_PERMISSION,
            })
    return rows, archived


def claude_app_rows(home):
    """Read active Claude Desktop (Claude.app) local sessions directly from disk."""
    root = home / "Library/Application Support/Claude/claude-code-sessions"
    if not root.is_dir() or root.is_symlink() or root.stat().st_uid != os.getuid():
        return [], set()
    rows, archived = [], set()
    for path in sorted(root.rglob("local_*.json")):
        if path.is_symlink() or path.stat().st_uid != os.getuid():
            continue
        try:
            data = bridge.load(path, max_bytes=4 * 1024 * 1024)
        except (OSError, ValueError):
            continue
        cid = data.get("cliSessionId")
        if not isinstance(cid, str) or not UUID.fullmatch(cid):
            continue
        if data.get("isArchived"):
            archived.add(cid)
            continue
        title = "".join(ch for ch in str(data.get("title") or "Claude App") if ch.isprintable()).strip()[:120]
        rows.append({
            "transport": "claude-app",
            "host": "local",
            "id": cid,
            "display_name": title or "Claude App",
            "cwd": data.get("cwd"),
            "provider": "claude",
            "claude_desktop_session_id": data.get("sessionId"),
        })
    return rows, archived


def _parse_workspace_cwd(raw_uris):
    if not raw_uris:
        return None
    try:
        items = json.loads(raw_uris) if isinstance(raw_uris, str) else raw_uris
    except ValueError:
        return None
    if not isinstance(items, list):
        return None
    for item in items:
        if isinstance(item, str) and item.startswith("file://"):
            path = unquote(urlparse(item).path)
            if path:
                return path
    return None


def gemini_app_rows(home, max_total=30, max_project=20, max_recent=10, project_dir=None):
    """Read active Gemini.app / Antigravity (agy) local sessions directly from SQLite."""
    db = home / ".gemini/antigravity-cli/conversation_summaries.db"
    if not db.is_file() or db.is_symlink() or db.stat().st_uid != os.getuid():
        return [], set()
    project_root = str((project_dir or PROJECT_DIR).resolve()).lower() if (project_dir or PROJECT_DIR) else ""
    rows, archived = [], set()
    selected = {}
    project_count = 0
    recent_count = 0
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=3)) as conn:
            cursor = conn.execute(
                "SELECT conversation_id, title, workspace_uris, status, killed "
                "FROM conversation_summaries "
                "WHERE parent_conversation_id = '' "
                "ORDER BY last_modified_time DESC"
            )
            for cid, raw_title, raw_uris, status, killed in cursor:
                if not isinstance(cid, str) or not UUID.fullmatch(cid):
                    continue
                if killed:
                    archived.add(cid)
                    continue
                if len(selected) >= max_total and status != "CASCADE_RUN_STATUS_RUNNING":
                    continue
                cwd = _parse_workspace_cwd(raw_uris)
                cwd_lower = (cwd or "").lower()
                is_running = status == "CASCADE_RUN_STATUS_RUNNING"
                is_project = bool(project_root and cwd_lower.startswith(project_root))
                include = False
                if is_running:
                    include = True
                elif is_project and project_count < max_project:
                    include = True
                    project_count += 1
                elif recent_count < max_recent:
                    include = True
                    recent_count += 1
                if not include or cid in selected:
                    continue
                title = "".join(ch for ch in str(raw_title or "Gemini App") if ch.isprintable()).strip()[:120]
                selected[cid] = {
                    "transport": "gemini-app",
                    "host": "local",
                    "id": cid,
                    "display_name": title or "Gemini App",
                    "cwd": cwd,
                    "provider": "gemini",
                }
    except (OSError, sqlite3.Error, ValueError):
        return [], set()
    rows.extend(selected.values())
    return rows, archived


def cached_cloud_rows(home):
    path = home / ".codex/.codex-global-state.json"
    if not path.is_file() or path.is_symlink() or path.stat().st_uid != os.getuid():
        return []
    data = bridge.load(path, max_bytes=16 * 1024 * 1024)
    hosts = data.get("thread-project-membership-host-ids", {})
    return [
        {"transport": "codex-desktop", "host": "durable", "id": tid, "provider": "codex"}
        for tid, host in hosts.items()
        if isinstance(tid, str) and UUID.fullmatch(tid) and host == "durable"
    ]


def local_runtime_rows(invoke):
    inventory = invoke("local", "terminal", "list")
    agents = invoke("local", "agent", "list")
    if inventory.get("truncated") or agents.get("truncated"):
        raise ValueError("Local runtime catalog was truncated.")
    terminals = inventory.get("terminals", [])
    found = []
    for agent in agents.get("agents", []):
        if agent.get("hostId", "local") != "local":
            continue
        sid = agent.get("orcaSessionId")
        if not isinstance(sid, str) or not sid:
            continue
        if agent.get("kind") == "chat":
            found.append({
                "transport": "orca-chat",
                "id": "orca_session_id:" + sid,
                "incarnation": sid,
                "orca_session_id": sid,
                "display_name": agent.get("title") or agent.get("workspace") or sid,
                "worktree": agent.get("worktreeId"),
                "provider": agent.get("agent"),
                "host": "local",
            })
            continue
        pane = agent.get("paneKey")
        matches = [
            t for t in terminals
            if pane and pane in {t.get("recordedPaneKey"), f"{t.get('tabId')}:{t.get('leafId')}"}
            and t.get("connected") is True and t.get("writable") is True
            and t.get("agentIdentity") and t.get("incarnationId")
            and t.get("executionHostId", "local") in (None, "local")
        ]
        if len(matches) != 1:
            continue
        terminal = matches[0]
        found.append({
            "transport": "orca",
            "id": terminal["handle"],
            "incarnation": terminal["incarnationId"],
            "orca_session_id": sid,
            "display_name": agent.get("title") or terminal.get("title") or sid,
            "worktree": agent.get("worktreeId") or terminal.get("worktreePath"),
            "cwd": terminal.get("worktreePath"),
            "provider": agent.get("agent"),
            "host": "local",
            "pane_key": pane,
        })
    return found


def reconcile(config, observations, archived, now):
    targets = config["targets"]
    seen = set()
    excluded = set(config.get("roster_exclusions", [])) | set(config.get("codex_discovery_exclusions", []))
    denied_handles = set(config.get("orca_excluded_handles", []))
    auto_prefixes = ("codex-local-", "codex-cloud-", "orca-session-", "claude-app-", "gemini-app-")
    for row in observations:
        if (
            row.get("id") in denied_handles
            or (row.get("host", "local") == "local" and row.get("id") in archived)
            or not row.get("id")
        ):
            continue
        existing = [name for name, dest in targets.items() if dest.get("source") != "role-alias" and key(dest) == key(row)]
        if row.get("orca_session_id"):
            existing += [
                name for name, dest in targets.items()
                if dest.get("source") != "role-alias"
                and dest.get("orca_session_id") == row["orca_session_id"]
                and dest["transport"] == row["transport"]
            ]
        if existing:
            alias = sorted(
                set(existing),
                key=lambda a: (
                    bool(re.match(r"^(?:codex-local|codex-cloud|orca-session|orca-chat|claude-app|gemini-app)-[0-9a-f]{12}$", a)),
                    a,
                ),
            )[0]
        else:
            prefix = {
                "codex-desktop": "codex-" + ("cloud" if row.get("host") == "durable" else "local"),
                "orca": "orca-session",
                "orca-chat": "orca-chat",
                "claude-app": "claude-app",
                "gemini-app": "gemini-app",
            }[row["transport"]]
            identity = row.get("orca_session_id") or (row.get("host", "local") + ":" + row["id"])
            alias = prefix + "-" + hashlib.sha256(identity.encode()).hexdigest()[:12]
        if alias in excluded:
            continue
        prior = targets.get(alias, {})
        manual_title = prior.get("display_name") if prior.get("source") not in (None, SOURCE) else None
        if row["transport"] == "codex-desktop":
            if row.get("host") == "durable":
                delivery = "cloud_direct_queue" if row.get("cloud_live") else "app_tool_required"
            else:
                delivery = "codex_queue_resume"
        elif row["transport"] == "claude-app":
            delivery = "claude_app_cli"
        elif row["transport"] == "gemini-app":
            delivery = "gemini_app_cli"
        else:
            delivery = "native_mail"
        targets[alias] = {
            **prior,
            **row,
            "source": prior.get("source", SOURCE),
            "mac_auto_managed": True,
            "relay_host": "local",
            "execution_host": row.get("host", "local"),
            "last_seen": now,
            "available": True,
            "auto_discovered": False,
            "delivery_path": delivery,
        }
        if manual_title:
            targets[alias]["observed_title"] = row.get("display_name", manual_title)
            targets[alias]["display_name"] = manual_title
        else:
            targets[alias].setdefault("display_name", "Codex Cloud" if row.get("host") == "durable" else alias)
        seen.add(alias)
    for alias, dest in targets.items():
        if dest.get("transport") == "codex-desktop" and dest.get("host", "local") == "local" and dest.get("id") in archived:
            dest["available"] = False
            continue
        if not dest.get("mac_auto_managed"):
            continue
        if (dest.get("host", "local") == "local" and dest["id"] in archived) or alias in excluded or dest["id"] in denied_handles:
            dest["available"] = False
        elif dest["transport"] in ("orca", "orca-chat", "claude-app", "gemini-app") and alias not in seen:
            dest["available"] = False
    for policy in config["clients"].values():
        allowed = [
            alias for alias in policy["allow"]
            if not (targets.get(alias, {}).get("available") is False and (targets.get(alias, {}).get("mac_auto_managed") or targets.get(alias, {}).get("transport") == "codex-desktop"))
        ]
        allowed += [alias for alias in seen if targets[alias].get("available")]
        policy["allow"] = sorted(set(allowed))
    try:
        from ephemeral_runner import EPHEMERAL_TARGETS

        for e_alias, e_dest in EPHEMERAL_TARGETS.items():
            if e_alias not in excluded:
                prior_e = targets.get(e_alias, {})
                preserved = {k: prior_e[k] for k in ("model", "effort") if k in prior_e}
                targets[e_alias] = {**e_dest, **preserved}
                for policy in config["clients"].values():
                    if e_alias not in policy["allow"]:
                        policy["allow"] = sorted(set(policy["allow"]) | {e_alias})
    except ImportError:
        pass
    sync_role_aliases(config, excluded)
    try:
        from cloud_roster import sync_connector_targets
        sync_connector_targets(config)
    except ImportError:
        pass
    return seen


def sync():
    bridge.ensure_state()
    with (bridge.ROOT / "mac-auto-scan.lock").open("a") as scan:
        try:
            fcntl.flock(scan, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"state": "scan_already_running"}
        home = Path.home()
        indexed, archived = codex_rows(home)
        claude_app, claude_archived = claude_app_rows(home)
        gemini_app, gemini_archived = gemini_app_rows(home)
        archived |= claude_archived | gemini_archived
        observations = list(claude_app) + list(gemini_app) + list(indexed)
        cloud = cached_cloud_rows(home)
        cloud_ids = {r["id"] for r in cloud}
        observations = [r for r in observations if r.get("host") != "local" or r["id"] not in cloud_ids]
        observations += cloud
        live_path = bridge.BASE / "cloud-live-catalog.json"
        live = None
        if live_path.is_file():
            candidate = bridge.secret_file(live_path)
            if candidate.get("complete") is True and time.time() - candidate.get("at", 0) < 120:
                live = candidate
                observations = [r for r in observations if r.get("host") != "durable"]
                observations += [
                    {
                        "transport": "codex-desktop",
                        "host": "durable",
                        "id": r["id"],
                        "display_name": r["title"],
                        "cwd": r.get("cwd"),
                        "provider": "codex",
                        "cloud_live": True,
                        "cloud_live_at": live["at"],
                    }
                    for r in live["entries"]
                ]
        native_error = None
        try:
            observations += local_runtime_rows(orca_bridge.invoke_on)
        except (OSError, ValueError, KeyError, RuntimeError):
            native_error = "runtime_unavailable"
        with (bridge.ROOT / "enrollment.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            config = bridge.secret_file(bridge.BASE / "worker.json")
            if not config.get("mac_auto_registration", {}).get("enabled", True):
                return {"state": "disabled"}
            if native_error:
                observations += [
                    {k: v for k, v in row.items() if k not in ("last_seen", "available")}
                    for row in config["targets"].values()
                    if row.get("mac_auto_managed") and row["transport"] in ("orca", "orca-chat") and row.get("available")
                ]
            if live and live.get("account_fingerprint") != config.get("cloud_direct", {}).get("account_fingerprint"):
                raise ValueError("Cloud catalog login owner changed")
            seen = reconcile(config, observations, archived, time.time())
            if live:
                current = {r["id"] for r in live["entries"]}
                for alias, row in config["targets"].items():
                    if row.get("transport") == "codex-desktop" and row.get("host") == "durable" and row["id"] not in current:
                        row["available"] = False
                        row["cloud_live"] = False
                        for policy in config["clients"].values():
                            policy["allow"] = [a for a in policy["allow"] if a != alias]
            bridge.put(bridge.BASE / "worker.json", config)
            for filename in ("client.json", "agent-client.json"):
                path = bridge.BASE / filename
                if path.is_file():
                    client = bridge.secret_file(path)
                    client["allow"] = config["clients"][client["id"]]["allow"]
                    bridge.put(path, client)
        report = {
            "state": "synced",
            "routes_observed": len(seen),
            "local_runtime": native_error or "ok",
            "at": time.time(),
            "catalogued_routes": len(config["targets"]),
        }
        bridge.put(bridge.BASE / "mac-auto-registration-status.json", report)
        return report


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(json.dumps(sync()))
    except (OSError, ValueError, KeyError, sqlite3.Error):
        print(json.dumps({"state": "sync_failed", "credentials_unchanged": True}))
        raise SystemExit(1)
