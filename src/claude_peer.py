"""Scoped, independently initiated messages from the registered Claude peer."""

import contextlib
import hashlib
import hmac
import json
import re
import sqlite3
import time

from agent_mesh import RELAY_CLIENT, VICE_ALIAS
from bridge_message import normalize_message, reject_credential_leak, reply_excerpt
from bridge_settings import CLAUDE_PEER_ALIAS, CLAUDE_PEER_ROUTE
from cloud_roster import CONNECTOR_CLIENT
import orca_reply_return


CLAUDE_ALIAS = CLAUDE_PEER_ALIAS
ROUTE = CLAUDE_PEER_ROUTE
RATE_LIMIT_PER_MINUTE = 12
ENROLLMENT_MARKER = "BRIDGE_CLAUDE_PEER_ENROLL_V1\n"
RETURN_STATES = {"replied", "reply_failed", "reply_expired", "send_rejected", "target_denied"}
RETURN_MARKER = f"Bridge-Reply-To: {CLAUDE_ALIAS}\n"
RETURN_LINE = re.compile(r"\ABridge-Reply-To:\s*([A-Za-z0-9_-]{1,64})\r?\n")
ACK_LINE = re.compile(r"\A(?:In-Reply-To:\s*|\[Bridge-Ack:\s*)([0-9a-f]{32})\]?\r?\n", re.IGNORECASE)


def close_matching_reply_lease(bridge, config, *, target_alias, reply_body, in_reply_to=None, responder_transport="claude"):
    """Close an open server-side reply lease when answered/acknowledged through an authenticated bridge tool."""
    now = time.time()
    if in_reply_to is not None and (not isinstance(in_reply_to, str) or not bridge.REQUEST_ID.fullmatch(in_reply_to)):
        raise ValueError("Invalid in_reply_to request_id.")
    candidates = []
    with bridge.database("callback") as ccon:
        if in_reply_to:
            row = ccon.execute(
                "SELECT id FROM replies WHERE id=? AND transport=? AND reply IS NULL AND expires>?",
                (in_reply_to, responder_transport, now),
            ).fetchone()
            if row:
                candidates.append(row[0])
        else:
            rows = ccon.execute(
                "SELECT id FROM replies WHERE transport=? AND reply IS NULL AND expires>? ORDER BY expires DESC",
                (responder_transport, now),
            ).fetchall()
            candidates.extend(r[0] for r in rows)
    matched = None
    matched_orig = None
    matched_key = None
    for cand_rid in candidates:
        req_path = bridge.location("requests", cand_rid)
        if not req_path.is_file():
            continue
        try:
            env = bridge.load(req_path)
            orig_client = env["data"]["client"]
            orig_key = config["clients"][orig_client]["key"]
            orig = bridge.verify(env, orig_key)
        except Exception:
            continue
        if in_reply_to == cand_rid:
            matched, matched_orig, matched_key = cand_rid, orig, orig_key
            break
        rep_to = orig.get("reply_to")
        expected_caller = rep_to.get("alias") if isinstance(rep_to, dict) else (VICE_ALIAS if orig_client == "codex" else None)
        if expected_caller == target_alias:
            matched, matched_orig, matched_key = cand_rid, orig, orig_key
            break
    if not matched:
        return None
    with bridge.database("callback") as ccon:
        deleted = ccon.execute("DELETE FROM replies WHERE id=? AND reply IS NULL", (matched,)).rowcount
    if not deleted:
        return None
    if (bridge.ROOT / "orca-return.sqlite3").is_file():
        with orca_reply_return.database(bridge) as rcon:
            orca_reply_return.setup(rcon)
            rcon.execute(
                "UPDATE callbacks SET state='replied_via_tool' WHERE id=? AND state IN ('waiting','queued','waiting_for_desktop')",
                (matched,),
            )
    bridge.publish(
        matched,
        matched_orig["client"],
        matched_orig["target"],
        "replied",
        matched_key,
        reply=reply_body,
        receipt="tool_ack",
    )
    return matched


@contextlib.contextmanager
def database(bridge):
    with contextlib.closing(sqlite3.connect(bridge.ROOT / "claude-peer.sqlite3", timeout=5)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS credentials (peer TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)")
        conn.execute("""CREATE TABLE IF NOT EXISTS outbound (
            id TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, digest TEXT NOT NULL, created REAL NOT NULL
        )""")
        yield conn


def enroll(bridge, bearer, data):
    if set(data) != {"request_id", "fingerprint"}:
        raise ValueError("Invalid enrollment fields.")
    request_id, fingerprint = data["request_id"], data["fingerprint"]
    if not all(isinstance(value, str) for value in (request_id, fingerprint)):
        raise ValueError("Invalid enrollment types.")
    if not bridge.REQUEST_ID.fullmatch(request_id) or not bridge.TOKEN.fullmatch(fingerprint):
        raise ValueError("Invalid enrollment values.")
    with bridge.database("worker") as conn:
        source = conn.execute("SELECT client,target FROM audit WHERE id=?", (request_id,)).fetchone()
    with bridge.database("callback") as conn:
        lease = conn.execute(
            "SELECT 1 FROM replies WHERE id=? AND token=? AND transport='claude' AND expires>? AND reply IS NULL",
            (request_id, bridge.token_hash(bearer), time.time()),
        ).fetchone()
    if source != ("codex", CLAUDE_ALIAS) or not lease or hmac.compare_digest(bridge.token_hash(bearer), fingerprint):
        raise PermissionError("Invalid Claude enrollment grant.")
    config = bridge.secret_file(bridge.BASE / "worker.json")
    signed_request = bridge.verify(bridge.load(bridge.location("requests", request_id)), config["clients"]["codex"]["key"])
    if not signed_request["message"].startswith(ENROLLMENT_MARKER):
        raise PermissionError("The request does not grant peer enrollment.")
    with database(bridge) as conn:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute("SELECT fingerprint FROM credentials WHERE peer=?", (CLAUDE_ALIAS,)).fetchone()
        if existing and not hmac.compare_digest(existing[0], fingerprint):
            raise PermissionError("The Claude peer credential is already registered.")
        conn.execute("INSERT OR IGNORE INTO credentials VALUES (?, ?)", (CLAUDE_ALIAS, fingerprint))
    return {"state": "enrolled", "target": VICE_ALIAS}


def authenticate(bridge, conn, bearer):
    row = conn.execute("SELECT fingerprint FROM credentials WHERE peer=?", (CLAUDE_ALIAS,)).fetchone()
    if not row or not hmac.compare_digest(row[0], bridge.token_hash(bearer)):
        raise PermissionError("Invalid Claude peer credential.")


def send(bridge, bearer, data):
    if not ({"nonce", "message"} <= set(data) <= {"nonce", "message", "return_to_sender", "in_reply_to"}):
        raise ValueError("Invalid message fields.")
    push = data.get("return_to_sender", False)
    if type(push) is not bool:
        raise ValueError("return_to_sender must be a boolean.")
    message = data["message"]
    if isinstance(message, str) and message.startswith(RETURN_MARKER):
        if data.get("return_to_sender") is False:
            raise ValueError("Conflicting Claude return settings.")
        push = True
        message = message.removeprefix(RETURN_MARKER)
    return queue_message(bridge, bearer, data["nonce"], message, VICE_ALIAS, roster=False,
                         return_to_sender=push, in_reply_to=data.get("in_reply_to"))


def queue_message(bridge, bearer, nonce, value, target, *, roster, return_to_sender=False, return_alias=None, in_reply_to=None, no_reply=False, expect_reply=False, model=None, effort=None):
    from model_prefs import parse_model_effort
    req_model, req_effort = parse_model_effort(model, effort)
    if not isinstance(nonce, str):
        raise ValueError("Invalid nonce.")
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("Invalid nonce.")
    if not isinstance(target, str) or not bridge.ALIAS.fullmatch(target):
        raise ValueError("Invalid bridge alias.")
    if return_alias is not None:
        if not isinstance(return_alias, str) or not bridge.ALIAS.fullmatch(return_alias):
            raise ValueError("Invalid reply_to alias.")
        return_to_sender = True
    sender = "Claude MCP connector" if roster else CLAUDE_ALIAS
    body = normalize_message(value)
    marker = RETURN_LINE.match(body) if roster else None
    if marker:
        if no_reply:
            raise ValueError("no_reply cannot be combined with Bridge-Reply-To.")
        parsed_alias = marker.group(1)
        if return_alias is not None and return_alias != parsed_alias:
            raise ValueError("Conflicting reply_to and Bridge-Reply-To aliases.")
        return_alias = parsed_alias
        return_to_sender = True
        body = body[marker.end():]
    if no_reply and return_to_sender:
        raise ValueError("no_reply cannot be combined with return_to_sender or reply_to.")
    ack_match = ACK_LINE.match(body)
    if ack_match:
        parsed_ack = ack_match.group(1).lower()
        if in_reply_to is not None and in_reply_to != parsed_ack:
            raise ValueError("Conflicting in_reply_to and Bridge-Ack request IDs.")
        in_reply_to = parsed_ack
        body = body[ack_match.end():]
    if in_reply_to is not None and (not isinstance(in_reply_to, str) or not bridge.REQUEST_ID.fullmatch(in_reply_to)):
        raise ValueError("Invalid in_reply_to request_id.")
    if not body.strip():
        raise ValueError("Expected a nonblank message.")
    reject_credential_leak(body)
    message = f"[Bridge from {sender}]\n{body}"
    bridge.validate_message(message)
    stored_nonce = f"roster:{nonce}" if roster else nonce
    request_id = hashlib.sha256(("bridge:" + CLAUDE_ALIAS + ":" + stored_nonce).encode()).hexdigest()[:32]
    digest = hashlib.sha256((target + "\n" + message if roster else message).encode()).hexdigest()
    config = bridge.secret_file(bridge.BASE / "worker.json")
    client_id = CONNECTOR_CLIENT if roster else RELAY_CLIENT
    client = config["clients"][client_id]
    from mac_session_registry import resolve_target_alias
    allowed_set = set(client["allow"])
    target = resolve_target_alias(config, target, allowed=allowed_set)
    destination = config["targets"].get(target)
    if not destination or destination.get("available") is False or target not in allowed_set:
        raise PermissionError("The destination is outside the approved scope or unavailable.")
    effective_no_reply = True if no_reply else (
        not (return_to_sender or expect_reply) if destination["transport"] == "claude" else False
    )
    callback = None
    resolved_return_alias = None
    if return_to_sender:
        resolved_return_alias = return_alias or CLAUDE_ALIAS
        receiver = config["targets"].get(resolved_return_alias, {})
        if (receiver.get("transport") != "claude"
                or resolved_return_alias not in config["clients"]["codex"]["allow"]
                or (destination["transport"] == "claude" and destination["id"] == receiver["id"])):
            raise PermissionError(f"The registered Claude return alias '{resolved_return_alias}' is unavailable.")
        callback = bridge.destination_identity(receiver)
        digest = hashlib.sha256((digest + "\n" + resolved_return_alias + "\n" + json.dumps(callback, sort_keys=True)).encode()).hexdigest()
    now = time.time()
    with database(bridge) as conn:
        conn.execute("BEGIN IMMEDIATE")
        authenticate(bridge, conn, bearer)
        existing = conn.execute("SELECT digest FROM outbound WHERE nonce=?", (stored_nonce,)).fetchone()
        if existing:
            if not hmac.compare_digest(existing[0], digest):
                raise ValueError("The nonce was already used for another message.")
            return {"state": "queued", "request_id": request_id}
        recent, = conn.execute("SELECT COUNT(*) FROM outbound WHERE created>=?", (now - 60,)).fetchone()
        if recent >= RATE_LIMIT_PER_MINUTE:
            raise BlockingIOError("Claude bridge sending rate exceeded.")
        request = {"request_id": request_id, "client": client_id, "target": target,
                   "created": now, "message": message, "destination": bridge.destination_identity(destination)}
        if roster:
            request["destination_id"] = destination["id"]
        if callback:
            request["claude_return_to"] = callback
            request["claude_return_alias"] = resolved_return_alias
        if effective_no_reply:
            request["no_reply"] = True
        elif expect_reply or return_to_sender:
            request["expect_reply"] = True
        if req_model:
            request["model"] = req_model
        if req_effort:
            request["effort"] = req_effort
        path = bridge.location("requests", request_id)
        conn.execute("INSERT INTO outbound VALUES (?, ?, ?, ?)", (request_id, stored_nonce, digest, now))
        # The queue and audit also carry a stable ID, so an ambiguous retry cannot deliver twice.
        if not path.exists():
            bridge.put(path, {"data": request, "signature": bridge.mac(client["key"], request)})
    closed_lease = close_matching_reply_lease(
        bridge,
        config,
        target_alias=target,
        reply_body=body,
        in_reply_to=in_reply_to,
        responder_transport="claude",
    )
    return {
        "state": "queued",
        "request_id": request_id,
        **({"reply_to": resolved_return_alias, "automatic_return": True} if resolved_return_alias else {}),
        **({"closed_reply_lease": closed_lease} if closed_lease else {}),
    }


def status(bridge, bearer, data):
    if set(data) != {"request_id"} or not isinstance(data["request_id"], str):
        raise ValueError("Invalid status request.")
    request_id = data["request_id"]
    if not bridge.REQUEST_ID.fullmatch(request_id):
        raise ValueError("Invalid request ID.")
    with database(bridge) as conn:
        authenticate(bridge, conn, bearer)
        if not conn.execute("SELECT 1 FROM outbound WHERE id=?", (request_id,)).fetchone():
            raise PermissionError("Unknown peer request.")
    with bridge.database("worker") as conn:
        row = conn.execute("SELECT state FROM audit WHERE id=?", (request_id,)).fetchone()
    state = row[0] if row else "queued"
    response = {"state": state, "request_id": request_id}
    path = bridge.location("results", request_id)
    if not path.is_file():
        return response
    envelope = bridge.load(path)
    client_id = envelope["data"].get("client")
    if client_id not in {CONNECTOR_CLIENT, RELAY_CLIENT}:
        return response
    config = bridge.secret_file(bridge.BASE / "worker.json")
    result = bridge.verify(envelope, config["clients"][client_id]["key"])
    if result["request_id"] != request_id or result["state"] != state:
        return response
    for field in ("reply", "reply_pending"):
        if field in result:
            response[field] = result[field]
    original = bridge.verify(bridge.load(bridge.location("requests", request_id)), config["clients"][client_id]["key"])
    expected_return_alias = original.get("claude_return_alias", CLAUDE_ALIAS)
    returned = bridge.location("results", return_id(request_id))
    if returned.is_file():
        child = bridge.verify(bridge.load(returned), config["clients"]["codex"]["key"])
        if child["request_id"] == return_id(request_id) and child["target"] == expected_return_alias:
            response["callback_state"] = child["state"]
    if "callback_state" not in response and original.get("claude_return_to"):
        response["callback_state"] = "pending"
    return response


def return_id(parent):
    return hashlib.sha256(("claude-vice-return:" + parent).encode()).hexdigest()[:32]


def notify_returns(bridge, config):
    sender = config["clients"].get("codex")
    if not sender:
        return
    with bridge.database("worker") as conn:
        completed = conn.execute(
            """SELECT id,client FROM audit WHERE client IN (?,?) AND created>?
               AND state IN ('replied','reply_failed','reply_expired','send_rejected','target_denied')""",
            (RELAY_CLIENT, CONNECTOR_CLIENT, time.time() - bridge.DAY),
        ).fetchall()
    for parent, client_id in completed:
        rid = return_id(parent)
        path = bridge.location("requests", rid)
        if path.exists() or bridge.location("results", rid).exists():
            continue
        try:
            key = config["clients"][client_id]["key"]
            original = bridge.verify(bridge.load(bridge.location("requests", parent)), key)
            if original["client"] != client_id or original["request_id"] != parent:
                continue
            alias = original.get("claude_return_alias", CLAUDE_ALIAS)
            receiver = config["targets"].get(alias, {})
            if receiver.get("transport") != "claude" or alias not in sender["allow"]:
                continue
            expected = bridge.destination_identity(receiver)
            if "claude_return_alias" not in original and original.get("claude_return_to") != expected:
                continue
            if not original.get("claude_return_to"):
                continue
            result = bridge.verify(bridge.load(bridge.location("results", parent)), key)
            target = original["target"]
            if result["request_id"] != parent or result["target"] != target or result["state"] not in RETURN_STATES:
                continue
            message = f"[작업 회신] {target} · {result['state']} · {parent}"
            reply = reply_excerpt(result.get("reply", ""))
            if reply:
                message += "\n" + reply
            data = {"request_id": rid, "client": "codex", "target": alias, "created": time.time(),
                    "message": message, "destination": expected, "claude_return_of": parent}
            bridge.put(path, {"data": data, "signature": bridge.mac(sender["key"], data)})
        except (OSError, ValueError, TypeError, KeyError):
            continue


def handle(bridge, path, bearer, raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected an object.")
    action = path.removeprefix(ROUTE + "/")
    if action == "enroll":
        return 201, enroll(bridge, bearer, data)
    if action == "send":
        return 202, send(bridge, bearer, data)
    if action == "status":
        return 200, status(bridge, bearer, data)
    raise ValueError("Invalid peer action.")
