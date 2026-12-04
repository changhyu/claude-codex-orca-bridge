"""Independent authenticated Codex Cloud App Server WebSocket client (zero browser polling)."""

import asyncio
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import time
import uuid

from bridge_settings import CODEX_CLI
import secure_bridge as bridge

URL = "wss://codex-cloud-backend.chatgpt.com/"
CATALOG = "cloud-live-catalog.json"
EVENTS = {
    "thread/started",
    "thread/archived",
    "thread/unarchived",
    "thread/name/updated",
    "thread/readState/changed",
}


class LoginExpired(PermissionError):
    pass


class RpcError(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__("Cloud RPC rejected")


def credentials(expected=None):
    path = Path.home() / ".codex/auth.json"
    data = bridge.secret_file(path)
    if data.get("auth_mode") != "chatgpt":
        raise PermissionError("ChatGPT login required")
    tokens = data["tokens"]
    token = tokens["access_token"]
    account = tokens["account_id"]
    claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==="))
    owner = claims.get("https://api.openai.com/auth", {}).get("chatgpt_user_id") or claims.get("sub")
    if not account or not owner:
        raise PermissionError("Current login required")
    fingerprint = hashlib.sha256((account + ":" + owner).encode()).hexdigest()
    if expected and fingerprint != expected:
        raise PermissionError("Cloud login owner changed")
    if claims.get("exp", 0) < time.time() + 30:
        raise LoginExpired("Official login refresh required")
    return {
        "Authorization": "Bearer " + token,
        "ChatGPT-Account-Id": account,
        "X-OpenAI-Product-Sku": "codex",
    }, fingerprint


def catalog_rows(rows):
    found = {}
    for row in rows:
        tid = row.get("id", "")
        try:
            valid = str(uuid.UUID(tid)) == tid
        except (ValueError, TypeError, AttributeError):
            valid = False
        if not valid or row.get("ephemeral") or row.get("attachedToThreadId") or row.get("parentThreadId"):
            continue
        if row.get("threadSource") not in (None, "user", "agent_created_thread", "automation", "voice_chat", "realtime_voice"):
            continue
        if row.get("canAcceptDirectInput") is False:
            continue
        found[tid] = {
            "id": tid,
            "kind": "codex",
            "host": "durable",
            "title": str(row.get("name") or row.get("title") or row.get("preview") or "Codex Cloud")[:120],
            "cwd": row.get("cwd"),
            "status": row.get("status", {}).get("type", "unknown"),
            "updated_at": row.get("updatedAt"),
        }
    return list(found.values())


class Client:
    def __init__(self, ws):
        self.ws = ws
        self.seq = 0
        self.pending = {}
        self.changed = asyncio.Event()
        self.reader = None

    async def receive(self):
        try:
            async for raw in self.ws:
                item = json.loads(raw)
                if "id" in item and ("result" in item or "error" in item):
                    future = self.pending.get(item["id"])
                    if future and not future.done():
                        if "error" in item:
                            future.set_exception(RpcError(item["error"].get("code")))
                        else:
                            future.set_result(item.get("result", {}))
                elif item.get("method") in EVENTS:
                    self.changed.set()
                elif "id" in item and "method" in item:
                    # Never auto-approve tools or permissions on the user's behalf.
                    bridge.put(
                        bridge.BASE / "cloud-direct-attention.json",
                        {"state": "approval_or_input_required", "method": item["method"], "at": time.time()},
                    )
        finally:
            for future in self.pending.values():
                if not future.done():
                    future.set_exception(ConnectionError("Cloud connection closed"))

    async def call(self, method, params):
        self.seq += 1
        rid = self.seq
        future = asyncio.get_running_loop().create_future()
        self.pending[rid] = future
        try:
            await self.ws.send(json.dumps({"id": rid, "method": method, "params": params}))
            return await asyncio.wait_for(future, 45)
        finally:
            self.pending.pop(rid, None)

    async def start(self):
        self.reader = asyncio.create_task(self.receive())
        await self.call(
            "initialize",
            {"clientInfo": {"name": "agent_bridge", "version": "1.0.0"}, "capabilities": {"experimentalApi": True}},
        )
        await self.ws.send(json.dumps({"method": "initialized"}))

    async def catalog(self):
        rows = []
        cursor = None
        seen = set()
        pages = 0
        while True:
            params = {"limit": 100, "archived": False}
            if cursor:
                params["cursor"] = cursor
            result = await self.call("thread/list", params)
            if not isinstance(result.get("data"), list):
                raise ValueError("Incomplete cloud catalog")
            rows += result["data"]
            pages += 1
            cursor = result.get("nextCursor")
            if not cursor:
                break
            if cursor in seen or pages >= 500:
                raise ValueError("Incomplete cloud pagination")
            seen.add(cursor)
        return {"entries": catalog_rows(rows), "complete": True, "pages": pages, "at": time.time()}


def request(rid):
    config = bridge.secret_file(bridge.BASE / "worker.json")
    envelope = bridge.load(bridge.location("requests", rid))
    data = envelope["data"]
    policy = config["clients"][data["client"]]
    data = bridge.verify(envelope, policy["key"])
    target = config["targets"].get(data["target"], {})
    if (
        data["request_id"] != rid
        or data["target"] not in policy["allow"]
        or target.get("transport") != "codex-desktop"
        or target.get("host") != "durable"
        or target.get("available") is False
        or not target.get("cloud_live")
        or data.get("destination") != bridge.destination_identity(target)
        or time.time() - data["created"] > bridge.CLOUD_REPLY_TTL
    ):
        raise PermissionError("Cloud request destination changed")
    from model_prefs import validate_codex_permission
    try:
        if "permission_mode" in target:
            validate_codex_permission(target.get("permission_mode"))
    except ValueError as err:
        raise PermissionError("Codex target lacks full access") from err
    return data, policy, target


def enqueue(bridge_api, rid, destination):
    config = bridge_api.secret_file(bridge_api.BASE / "worker.json")
    if not config.get("cloud_direct", {}).get("enabled") or not destination.get("cloud_live"):
        return "needs_cloud_registration"
    directory = bridge_api.ROOT / "cloud-outbox"
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / (rid + ".json")
    bridge_api.put(path, {"request_id": rid, "created": time.time(), "thread_id": destination.get("id")})
    return "queued_cloud"


def _outbox_fifo_entries(directory):
    entries = []
    for path in directory.glob("*.json"):
        if not bridge.REQUEST_ID.fullmatch(path.stem):
            continue
        created = None
        thread_id = None
        try:
            meta = bridge.load(path)
            if isinstance(meta, dict):
                created = meta.get("created")
                thread_id = meta.get("thread_id")
            if created is None:
                req_env = bridge.load(bridge.location("requests", path.stem))
                created = req_env.get("data", {}).get("created")
                if not thread_id:
                    thread_id = (req_env.get("data", {}).get("destination") or {}).get("id")
        except Exception:
            pass
        if not isinstance(created, (int, float)):
            try:
                created = path.stat().st_mtime
            except OSError:
                continue
        entries.append((float(created), path.name, path, thread_id))
    entries.sort(key=lambda item: (item[0], item[1]))
    return entries


async def drain_outbox(client, directory):
    busy_threads = set()
    for _, _, path, thread_id in _outbox_fifo_entries(directory):
        if thread_id and thread_id in busy_threads:
            continue
        try:
            done = await deliver(client, path.stem)
        except (OSError, ValueError, KeyError, PermissionError):
            deny(path.stem)
            done = True
        if done:
            path.unlink(missing_ok=True)
        elif thread_id:
            busy_threads.add(thread_id)


def deny(rid):
    try:
        config = bridge.secret_file(bridge.BASE / "worker.json")
        envelope = bridge.load(bridge.location("requests", rid))
        policy = config["clients"][envelope["data"]["client"]]
        data = bridge.verify(envelope, policy["key"])
        if data["request_id"] != rid:
            raise ValueError("Request mismatch")
        bridge.publish(rid, data["client"], data["target"], "target_denied", policy["key"])
    except (OSError, ValueError, KeyError):
        bridge.audit(rid, None, None, "invalid_request")


async def deliver(client, rid):
    import cloud_inbox
    from codex_desktop_delivery import mailbox_notice
    import desktop_mailbox

    data, policy, target = request(rid)
    with bridge.database("worker") as db:
        state = db.execute("SELECT state FROM audit WHERE id=?", (rid,)).fetchone()
    if state and state[0] == "cloud_sending":
        bridge.publish(rid, data["client"], data["target"], "delivery_unknown", policy["key"])
        return True
    if not state or state[0] != "queued_cloud":
        return True
    thread = (await client.call("thread/read", {"threadId": target["id"], "includeTurns": False}))["thread"]
    status = thread.get("status", {}).get("type", "unknown")
    if status not in ("idle", "notLoaded"):
        return False
    bridge.publish(rid, data["client"], data["target"], "cloud_sending", policy["key"])
    try:
        expires = time.time() + bridge.CLOUD_REPLY_TTL
        if not desktop_mailbox.prepare(bridge, rid, target["id"], expires):
            raise ValueError("Mailbox mismatch")
        is_no_reply = bool(data.get("no_reply"))
        is_return = bool(data.get("vice_return_of") or data.get("completion_of"))
        one_way = is_no_reply or is_return
        dispatch_exp = time.time() + bridge.DAY if not is_no_reply else None
        ticket = cloud_inbox.issue_turn_lease(
            bridge, rid, target["id"], expires, can_reply=not one_way, dispatch_expires=dispatch_exp
        )
        notice = mailbox_notice(
            rid,
            "durable",
            return_only=is_return,
            cloud_ticket=ticket,
            no_reply=is_no_reply,
            continuation=bool(data.get("vice_return_of")),
            inline_body=data.get("message"),
        )
        if status == "notLoaded":
            await client.call("thread/resume", {"threadId": target["id"], "excludeTurns": True})
        turn_params = {
            "threadId": target["id"],
            "clientUserMessageId": str(uuid.UUID(hex=rid)),
            "approvalPolicy": "never",
            "sandboxPolicy": {"type": "dangerFullAccess"},
            "input": [{"type": "text", "text": notice, "text_elements": []}],
        }
        if not one_way:
            from model_prefs import map_effort_for_provider, parse_model_effort
            req_model, req_effort = parse_model_effort(data.get("model"), data.get("effort"))
            eff_model = req_model or target.get("model")
            eff_effort = req_effort or target.get("effort")
            if eff_model:
                turn_params["model"] = eff_model
            if eff_effort:
                turn_params["effort"] = map_effort_for_provider("codex", eff_effort)
        try:
            await client.call("turn/start", turn_params)
        except RpcError as err:
            if err.code != -32600:
                raise
            from websockets.asyncio.client import connect

            class NoRedirect(connect):
                def process_redirect(self, exc):
                    return exc

            fp = bridge.secret_file(bridge.BASE / "worker.json").get("cloud_direct", {}).get("account_fingerprint")
            headers, _ = credentials(fp)
            async with NoRedirect(URL, additional_headers=headers, open_timeout=20, max_size=8 * 1024 * 1024) as fresh_ws:
                fresh = Client(fresh_ws)
                await fresh.start()
                try:
                    t = (await fresh.call("thread/read", {"threadId": target["id"], "includeTurns": False}))["thread"]
                    if t.get("status", {}).get("type") == "notLoaded":
                        await fresh.call("thread/resume", {"threadId": target["id"], "excludeTurns": True})
                    await fresh.call("turn/start", turn_params)
                finally:
                    fresh.reader.cancel()
                    await asyncio.gather(fresh.reader, return_exceptions=True)
        bridge.publish(
            rid,
            data["client"],
            data["target"],
            "notification_delivered" if one_way else "delivered",
            policy["key"],
            receipt="cloud_direct_queue",
            reply_pending=not one_way,
        )
    except RpcError as error:
        bridge.publish(rid, data["client"], data["target"], "send_rejected", policy["key"], error_code=error.code)
    except (OSError, ValueError, KeyError, ConnectionError, asyncio.TimeoutError):
        bridge.publish(rid, data["client"], data["target"], "delivery_unknown", policy["key"])
    return True


async def collect_cloud_replies(client):
    import desktop_mailbox

    now = time.time()
    with bridge.database("callback") as conn:
        desktop_mailbox.setup(conn)
        conn.execute("""CREATE TABLE IF NOT EXISTS cloud_turn_leases (
            id TEXT PRIMARY KEY, thread TEXT NOT NULL, token_hash TEXT NOT NULL,
            expires REAL NOT NULL, can_reply INTEGER NOT NULL
        )""")
        rows = conn.execute(
            "SELECT l.id, l.thread FROM cloud_turn_leases l "
            "JOIN desktop_mailbox m ON m.id = l.id "
            "WHERE l.can_reply = 1 AND l.expires > ? AND m.expires > ? AND m.reply IS NULL",
            (now, now),
        ).fetchall()
    if not rows:
        return
    by_thread = {}
    for rid, thread in rows:
        by_thread.setdefault(thread, []).append(rid)
    woke = False
    for thread, rids in by_thread.items():
        try:
            t = (await client.call("thread/read", {"threadId": thread, "includeTurns": False}))["thread"]
            if t.get("status", {}).get("type") != "idle":
                continue
            turns = (await client.call("thread/turns/list", {"threadId": thread, "limit": 8})).get("data", [])
            completed_ids = [tr["id"] for tr in turns if isinstance(tr, dict) and tr.get("status") == "completed" and tr.get("id")][:6]
            if not completed_ids:
                continue
            items_by_turn = {}
            for tid in completed_ids:
                items_by_turn[tid] = (await client.call("thread/items/list", {"threadId": thread, "turnId": tid, "limit": 60})).get("data", [])
        except Exception:
            continue
        for rid in rids:
            matched_turn = None
            for tid in completed_ids:
                for entry in items_by_turn.get(tid, ()):
                    it = entry.get("item") or entry
                    if it.get("type") == "userMessage" and rid in json.dumps(it.get("content", []), ensure_ascii=False):
                        matched_turn = tid
                        break
                if matched_turn:
                    break
            if not matched_turn:
                continue
            final_text = None
            fallback_text = None
            for entry in items_by_turn.get(matched_turn, ()):
                it = entry.get("item") or entry
                if it.get("type") == "agentMessage" and isinstance(it.get("text"), str) and it["text"].strip():
                    if it.get("phase") == "final_answer":
                        final_text = it["text"].strip()
                    fallback_text = it["text"].strip()
            reply_text = final_text or fallback_text
            if not reply_text:
                continue
            encoded = reply_text.encode("utf-8")
            if len(encoded) > bridge.LIMIT:
                reply_text = encoded[:bridge.LIMIT].decode("utf-8", "ignore")
            try:
                bridge.validate_message(reply_text)
                with bridge.database("callback") as conn:
                    desktop_mailbox.setup(conn)
                    updated = conn.execute(
                        "UPDATE desktop_mailbox SET reply=? WHERE id=? AND reply IS NULL AND expires>?",
                        (reply_text, rid, time.time()),
                    ).rowcount
                    conn.execute("UPDATE cloud_turn_leases SET can_reply=0 WHERE id=?", (rid,))
                    if updated:
                        woke = True
            except Exception:
                continue
    if woke and hasattr(bridge, "wake_worker"):
        bridge.wake_worker()


async def connected(config):
    from websockets.asyncio.client import connect

    class NoRedirect(connect):
        def process_redirect(self, exc):
            return exc

    try:
        headers, fingerprint = credentials(config["account_fingerprint"])
    except LoginExpired:
        process = await asyncio.create_subprocess_exec(
            CODEX_CLI, "cloud", "list", "--json", "--limit", "1",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(process.wait(), 30)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
        headers, fingerprint = credentials(config["account_fingerprint"])
    async with NoRedirect(
        URL, additional_headers=headers, open_timeout=20, max_size=8 * 1024 * 1024, ping_interval=20, ping_timeout=20
    ) as ws:
        client = Client(ws)
        await client.start()
        last = 0
        try:
            while not client.reader.done():
                now = time.monotonic()
                if client.changed.is_set() or now - last >= 30:
                    client.changed.clear()
                    catalog = await client.catalog()
                    catalog["account_fingerprint"] = fingerprint
                    bridge.put(bridge.BASE / CATALOG, catalog)
                    import mac_session_registry

                    await asyncio.to_thread(mac_session_registry.sync)
                    last = time.monotonic()
                    bridge.put(
                        bridge.BASE / "cloud-direct-status.json",
                        {
                            "state": "connected",
                            "transport": "direct_cloud_websocket",
                            "catalog_count": len(catalog["entries"]),
                            "catalog_pages": catalog["pages"],
                            "catalog_at": catalog["at"],
                            "at": time.time(),
                            "intermediary_chat": False,
                        },
                    )
                directory = bridge.ROOT / "cloud-outbox"
                directory.mkdir(mode=0o700, exist_ok=True)
                await drain_outbox(client, directory)
                await collect_cloud_replies(client)
                try:
                    await asyncio.wait_for(client.changed.wait(), 1.5)
                except asyncio.TimeoutError:
                    pass
        finally:
            client.reader.cancel()
            await asyncio.gather(client.reader, return_exceptions=True)


async def run():
    backoff = 2
    while True:
        config = bridge.secret_file(bridge.BASE / "worker.json").get("cloud_direct", {})
        if not config.get("enabled"):
            return
        try:
            await connected(config)
            backoff = 2
        except Exception as error:
            bridge.put(
                bridge.BASE / "cloud-direct-status.json",
                {"state": "disconnected", "reason": type(error).__name__, "at": time.time(), "retry_seconds": backoff},
            )
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 120)


if __name__ == "__main__":
    os.umask(0o077)
    bridge.ensure_state()
    with (bridge.ROOT / "cloud-direct.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        asyncio.run(run())
