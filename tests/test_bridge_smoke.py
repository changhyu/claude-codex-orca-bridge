"""Automated security, protocol, and sanitization smoke tests for the open-source bridge."""

import base64
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))


class BridgeSmokeTest(unittest.TestCase):
    def test_release_files(self):
        patterns = [re.compile(r"(?:ghp_|gho_)[A-Za-z0-9]{20,}")]
        private_terms = os.environ.get("BRIDGE_PRIVATE_TERMS_FILE")
        if private_terms:
            terms = Path(private_terms).read_text(encoding="utf-8").splitlines()
            patterns.extend(re.compile(re.escape(term), re.I) for term in terms if term.strip())

        if (REPO_ROOT / ".git").exists():
            names = subprocess.check_output(["git", "ls-files", "-z"], cwd=REPO_ROOT)
            paths = [REPO_ROOT / os.fsdecode(name) for name in names.split(b"\0") if name]
        else:
            paths = [p for p in REPO_ROOT.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
        self.assertIn(Path(__file__).resolve(), paths)
        for path in paths:
            content = path.read_text(encoding="utf-8")
            for pattern in patterns:
                self.assertFalse(pattern.search(content), f"Release scan matched in {path.relative_to(REPO_ROOT)}")

    def test_example_and_legacy_keys_are_rejected(self):
        import secure_bridge

        examples = REPO_ROOT / "examples"
        worker = json.loads((examples / "worker.example.json").read_text())
        keys = [policy["key"] for policy in worker["clients"].values()]
        keys.extend(json.loads(p.read_text())["key"] for p in examples.glob("*client.example.json"))
        for key in keys + [str(n) * 64 for n in range(4)]:
            with self.assertRaises(ValueError):
                secure_bridge.mac(key, {"message": "hello"})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "worker.json"
            path.write_text(json.dumps(worker))
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "signing key"):
                secure_bridge.secret_file(path)

    def test_cloud_discovery_requires_explicit_environment(self):
        import codex_cloud_discovery as discovery
        import secure_bridge

        state = {"id": "demo", "hostId": discovery.HOST, "environmentConfigId": "project-a"}
        for allowed in (set(), {"project-b"}):
            with patch.object(discovery, "ENVIRONMENTS", allowed):
                self.assertIsNone(discovery.destination(state, "demo"))
        with patch.object(discovery, "ENVIRONMENTS", {"project-a"}):
            route = discovery.destination(state, "demo")
            self.assertEqual(route["environmentConfigId"], "project-a")
            self.assertIsNone(discovery.destination({**state, "environmentConfigId": None}, "demo"))

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "worker.json"
            for stored, allowed, accepted in (
                (route, {"project-a"}, True), (route, {"project-b"}, False),
                (route, set(), False), ({**route, "environmentConfigId": None}, {"project-a"}, False),
            ):
                config = {"clients": {}, "targets": {"demo": stored}}
                path.write_text(json.dumps(config))
                path.chmod(0o600)
                with patch.object(secure_bridge, "CODEX_ENVIRONMENTS", allowed):
                    if accepted:
                        self.assertEqual(secure_bridge.secret_file(path), config)
                    else:
                        with self.assertRaisesRegex(ValueError, "out-of-scope"):
                            secure_bridge.secret_file(path)

    def test_new_install_and_peer_enrollment(self):
        import secure_bridge
        import claude_connector
        import claude_peer

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            for module in SRC_DIR.glob("*.py"):
                shutil.copyfile(module, src / module.name)
            state = src / "state"
            env = {**os.environ, "SECURE_BRIDGE_STATE": str(state), "BRIDGE_CLAUDE_PEER_ALIAS": "claude-peer"}
            cli = [sys.executable, "-B", str(src / "secure_bridge.py"), "configure",
                   "--origin", "https://bridge.example.com", "--claude", "session_TestInstall",
                   "--workspace-agent", "--claude-connector"]
            subprocess.run(cli, env=env, check=True, capture_output=True)
            cfg = secure_bridge.secret_file(src / "worker.json")
            self.assertEqual(set(cfg["targets"]), {"claude-peer"})
            keys = [policy["key"] for policy in cfg["clients"].values()]
            self.assertEqual(len(set(keys)), 4)
            for filename in ("worker.json", "client.json", "agent-client.json"):
                self.assertEqual((src / filename).stat().st_mode & 0o777, 0o600)
            for filename in ("client.json", "agent-client.json"):
                client = secure_bridge.secret_file(src / filename)
                self.assertEqual(client["key"], cfg["clients"][client["id"]]["key"])
            repeat = subprocess.run(cli, env=env, capture_output=True)
            self.assertNotEqual(repeat.returncode, 0)
            self.assertEqual(cfg, secure_bridge.secret_file(src / "worker.json"))

            credential = secrets.token_hex(32)
            fingerprint = secure_bridge.token_hash(credential)
            message = claude_peer.ENROLLMENT_MARKER + fingerprint
            send = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "bridge_send", "arguments": {"target": "claude-peer", "message": message}}}
            result = subprocess.run([sys.executable, "-B", str(src / "secure_mcp.py"), str(src / "client.json")],
                                    input=json.dumps(send) + "\n", text=True, capture_output=True, env=env, check=True)
            payload = json.loads(json.loads(result.stdout)["result"]["content"][0]["text"])
            rid = payload["request_id"]
            with patch.object(secure_bridge, "BASE", src), patch.object(secure_bridge, "ROOT", state), \
                    patch.object(claude_peer, "CLAUDE_ALIAS", "claude-peer"):
                secure_bridge.audit(rid, "codex", "claude-peer", "sending")
                ticket = secure_bridge.register_reply(rid, "claude", message)
                enrollment = json.dumps({"request_id": rid, "fingerprint": fingerprint}).encode()
                status, _ = claude_peer.handle(secure_bridge, claude_peer.ROUTE + "/enroll", ticket, enrollment)
                self.assertEqual(status, 201)
                listing = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                      "params": {"name": "list_agents", "arguments": {}}}).encode()
                status, response = claude_connector.handle(secure_bridge, credential, listing)
                self.assertEqual(status, 200)
                self.assertEqual(response["result"]["structuredContent"]["agents"], [])

    def test_hmac_sign_and_verify_tamper_closed(self):
        import secure_bridge

        key = secrets.token_hex(32)
        payload = {"request_id": "a" * 32, "client": "codex", "target": "orca-demo", "message": "hello"}
        sig = secure_bridge.mac(key, payload)
        verified = secure_bridge.verify({"data": payload, "signature": sig}, key)
        self.assertEqual(verified["message"], "hello")

        tampered = {**payload, "message": "tampered"}
        with self.assertRaises(ValueError):
            secure_bridge.verify({"data": tampered, "signature": sig}, key)

    def test_envelope_normalization_strips_header_and_preserves_body(self):
        import bridge_message

        rid = "b" * 32
        tok = "c" * 64
        wrapped = bridge_message.claude_prompt("https://bridge.example.com", rid, tok, "Run unit tests please.")
        self.assertTrue(wrapped.startswith(f"[Bridge-Request: {rid}]\n"))
        self.assertNotIn("Bearer", wrapped)
        self.assertNotIn("/v1/replies/", wrapped)
        self.assertNotIn(tok, wrapped)
        self.assertNotIn("Bridge-Forward:", wrapped)
        self.assertEqual(bridge_message.normalize_message(wrapped), "Run unit tests please.")

        wrapped_fwd = bridge_message.claude_prompt(
            "https://bridge.example.com", rid, tok, "Delegate if needed.", allow_forward=True
        )
        self.assertIn("[Delegate] Bridge-Forward:", wrapped_fwd)
        self.assertNotIn("Bearer", wrapped_fwd)
        self.assertNotIn(tok, wrapped_fwd)
        self.assertEqual(bridge_message.normalize_message(wrapped_fwd), "Delegate if needed.")

        legacy_v1 = (
            f"Bridge {rid}. Base: https://bridge.example.com/v1. Bearer: {tok}.\n"
            "POST your UTF-8 reply (text/plain) to Base/replies/Bridge ID "
            "(no redirects; expect 204). Keep the credential private.\n\n"
            "Requested message:\nLegacy body preserved."
        )
        self.assertEqual(bridge_message.normalize_message(legacy_v1), "Legacy body preserved.")

    def test_secure_mcp_send_status_and_file_attachments(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.chmod(tmp_path, 0o700)
            os.environ["SECURE_BRIDGE_STATE"] = str(tmp_path / "state")

            import importlib
            import secure_bridge
            import secure_mcp
            import bridge_files

            importlib.reload(secure_bridge)
            importlib.reload(secure_mcp)
            secure_bridge.BASE = tmp_path

            codex_key = secrets.token_hex(32)
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "clients": {
                    "codex": {"key": codex_key, "allow": ["claude-peer"], "label": "Codex MCP"}
                },
                "targets": {
                    "claude-peer": {"transport": "claude", "id": "session_TestSession1234567890"}
                },
            }
            client_cfg = {"id": "codex", "key": codex_key, "allow": ["claude-peer"], "label": "Codex MCP"}

            worker_file = tmp_path / "worker.json"
            worker_file.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(worker_file, 0o600)

            init_resp = secure_mcp.respond({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, client_cfg)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "secure-mac-bridge")

            tools_resp = secure_mcp.respond({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, client_cfg)
            tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
            self.assertIn("bridge_send", tool_names)
            self.assertIn("bridge_status", tool_names)

            content_bytes = b"hello attachment world"
            send_resp = secure_mcp.call(
                "bridge_send",
                {
                    "target": "claude-peer",
                    "message": "Check attached note",
                    "attachments": [
                        {"name": "note.txt", "content_base64": base64.b64encode(content_bytes).decode()}
                    ],
                },
                client_cfg,
            )
            self.assertEqual(send_resp["state"], "pending_mac")
            rid = send_resp["request_id"]

            status_resp = secure_mcp.call("bridge_status", {"request_id": rid}, client_cfg)
            self.assertEqual(status_resp["request_id"], rid)
            self.assertEqual(status_resp["state"], "pending_mac")

            saved_env = secure_bridge.load(secure_bridge.location("requests", rid))
            token_match = re.search(r"Authorization: Bearer ([0-9a-f]{64})", saved_env["data"]["message"])
            self.assertIsNotNone(token_match)
            downloaded = bridge_files.download(
                secure_bridge, f"/v1/files/{rid}/0", f"Bearer {token_match.group(1)}"
            )
            self.assertEqual(downloaded, content_bytes)

    def test_no_reply_delivers_clean_notification_without_callback_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.environ["SECURE_BRIDGE_STATE"] = str(tmp_path / "state")

            import importlib
            import secure_bridge
            import secure_mcp

            importlib.reload(secure_bridge)
            importlib.reload(secure_mcp)
            secure_bridge.BASE = tmp_path
            secure_bridge.ensure_state()

            codex_key = secrets.token_hex(32)
            session_id = "session_NoticeTarget123456789012"
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "clients": {
                    "codex": {"key": codex_key, "allow": ["claude-peer"], "label": "Codex MCP"}
                },
                "targets": {
                    "claude-peer": {"transport": "claude", "id": session_id}
                },
            }
            client_cfg = {"id": "codex", "key": codex_key, "allow": ["claude-peer"], "label": "Codex MCP"}
            worker_file = tmp_path / "worker.json"
            worker_file.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(worker_file, 0o600)

            with self.assertRaises(ValueError):
                secure_mcp.call(
                    "bridge_send",
                    {"target": "claude-peer", "message": "conflict", "no_reply": True, "reply_to": "orca-123"},
                    client_cfg,
                )

            send_resp = secure_mcp.call(
                "bridge_send",
                {"target": "claude-peer", "message": "One-way routing update", "no_reply": True},
                client_cfg,
            )
            rid = send_resp["request_id"]
            req_path = secure_bridge.location("requests", rid)

            captured = {}

            def fake_run(cmd, *, input=None, **kwargs):
                captured["prompt"] = input
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"ok": True, "session_id": session_id}), stderr="")

            with patch("secure_bridge.subprocess.run", side_effect=fake_run):
                secure_bridge.process(req_path, worker_cfg)

            # Must not wrap with Bearer token envelope and must finalize as delivered
            self.assertEqual(captured["prompt"], "One-way routing update")
            self.assertNotIn("Bearer", captured["prompt"])
            status_resp = secure_mcp.call("bridge_status", {"request_id": rid}, client_cfg)
            self.assertEqual(status_resp["state"], "delivered")
            with secure_bridge.database("callback") as con:
                row = con.execute("SELECT 1 FROM replies WHERE id=?", (rid,)).fetchone()
            self.assertIsNone(row)

            # Default send to Claude (without no_reply or expect_reply) also delivers plain body with 0 header
            default_resp = secure_mcp.call(
                "bridge_send",
                {"target": "claude-peer", "message": "Plain report body by default"},
                client_cfg,
            )
            default_rid = default_resp["request_id"]
            with patch("secure_bridge.subprocess.run", side_effect=fake_run):
                secure_bridge.process(secure_bridge.location("requests", default_rid), worker_cfg)
            self.assertEqual(captured["prompt"], "Plain report body by default")
            self.assertEqual(secure_mcp.call("bridge_status", {"request_id": default_rid}, client_cfg)["state"], "delivered")

            # Opt-in expect_reply=True attaches a token-free [Bridge-Request: <rid>] envelope (never a Bearer token)
            reply_resp = secure_mcp.call(
                "bridge_send",
                {"target": "claude-peer", "message": "Need synchronous HTTP answer", "expect_reply": True},
                client_cfg,
            )
            reply_rid = reply_resp["request_id"]
            with patch("secure_bridge.subprocess.run", side_effect=fake_run):
                secure_bridge.process(secure_bridge.location("requests", reply_rid), worker_cfg)
            self.assertTrue(captured["prompt"].startswith(f"[Bridge-Request: {reply_rid}]\n"))
            self.assertNotIn("Bearer", captured["prompt"])
            self.assertNotIn("/v1/replies/", captured["prompt"])
            self.assertNotIn("Bridge-Forward:", captured["prompt"])
            self.assertIn("\n---\nNeed synchronous HTTP answer", captured["prompt"])
            self.assertEqual(secure_mcp.call("bridge_status", {"request_id": reply_rid}, client_cfg)["state"], "input_accepted")

    def test_orca_sync_preserves_display_name_and_admin_rebind_rename(self):
        import bridge_admin
        import register_orca_adapter

        key = secrets.token_hex(32)
        alias = "orca-aaaa1111-2222-3333-4444-555566667777"
        handle = "term_aaaa1111-2222-3333-4444-555566667777"
        worker = {
            "https_origin": "https://bridge.example.com",
            "clients": {"codex": {"key": key, "allow": [alias, "claude-peer"], "manage_destinations": True}},
            "targets": {
                alias: {
                    "transport": "orca",
                    "id": handle,
                    "incarnation": "inc-old",
                    "display_name": "Local Lead Agent",
                    "project_live_orca": True,
                },
                "claude-peer": {
                    "transport": "claude",
                    "id": "session_OldPeerSession1234567890",
                    "display_name": "Cloud Coordinator",
                },
            },
            "claude_connector_roster_names": {"claude-peer": "Cloud Coordinator"},
        }
        client = {"id": "codex", "key": key, "allow": [alias, "claude-peer"]}
        live_rows = [{
            "handle": handle,
            "incarnationId": "inc-new",
            "executionHostId": "local",
            "connected": True,
            "writable": True,
            "agentIdentity": "antigravity",
        }]
        updated, _ = register_orca_adapter.update(worker, client, live_rows, "sync", None)
        self.assertEqual(updated[alias]["incarnation"], "inc-new")
        self.assertEqual(updated[alias]["display_name"], "Local Lead Agent")
        self.assertTrue(updated[alias]["project_live_orca"])

        rebound = bridge_admin.changes(
            worker, client, {"action": "rebind_claude", "alias": "claude-peer", "session_id": "session_NewPeerSession9876543210"}
        )
        self.assertEqual(rebound["id"], "session_NewPeerSession9876543210")
        self.assertEqual(worker["targets"]["claude-peer"]["display_name"], "Cloud Coordinator")

        renamed = bridge_admin.changes(
            worker, client, {"action": "rename", "alias": "claude-peer", "display_name": "Cloud Coordinator v2"}
        )
        self.assertEqual(renamed["display_name"], "Cloud Coordinator v2")
        self.assertEqual(worker["claude_connector_roster_names"]["claude-peer"], "Cloud Coordinator v2")

    def test_codex_discovery_handles_refused_ipc_without_crash_or_log_spam(self):
        import io
        from contextlib import contextmanager, redirect_stdout
        import codex_cloud_discovery as discovery

        @contextmanager
        def refused_ipc(_timeout):
            raise ConnectionRefusedError(61, "Connection refused")
            yield  # pragma: no cover

        sleeps = []
        buf = io.StringIO()
        with patch.object(discovery, "ipc", refused_ipc), redirect_stdout(buf):
            discovery.watch(set(), max_cycles=4, sleep_fn=sleeps.append)

        # Exponential backoff (5 -> 10 -> 20 -> 40) and single-line transition notice (no crash, no repeated spam)
        self.assertEqual(sleeps, [5, 10, 20, 40])
        lines = [line for line in buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertIn("ConnectionRefusedError", lines[0])

    def test_codex_connector_and_outbound_smoke(self):
        import codex_connector
        import codex_outbound
        import secure_bridge

        self.assertEqual(codex_connector.PATHS, {"/mcp", "/mcp/codex"})
        self.assertTrue(
            codex_outbound.eligible(
                {"transport": "codex-desktop", "host": "durable", "source": "mac-auto-registry", "available": True}
            )
        )
        self.assertFalse(
            codex_outbound.eligible(
                {"transport": "codex-desktop", "host": "durable", "source": "mac-auto-registry", "available": False}
            )
        )

        import secrets
        token = secrets.token_hex(32)
        worker = {
            "clients": {"codex": {"key": token, "allow": ["claude-vp"]}},
            "targets": {"claude-vp": {"transport": "claude", "id": "session_TestClaude1234567890", "display_name": "Claude VP"}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            worker_path = root / "worker.json"
            worker_path.write_text(json.dumps(worker), encoding="utf-8")
            os.chmod(worker_path, 0o600)
            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state_dir):
                code, init_res = codex_connector.handle(
                    secure_bridge,
                    token,
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}).encode(),
                )
                self.assertEqual(code, 200)
                self.assertEqual(init_res["result"]["serverInfo"]["name"], "codex-bridge-mcp")

                code, list_res = codex_connector.handle(
                    secure_bridge,
                    token,
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bridge_list", "arguments": {}}}).encode(),
                )
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(list_res["result"]["content"][0]["text"])[0]["alias"], "claude-vp")

                code, err_res = codex_connector.handle(
                    secure_bridge,
                    token,
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bridge_status", "arguments": {"request_id": "0" * 32}}}).encode(),
                )
                self.assertEqual(code, 200)
                self.assertTrue(err_res["result"].get("isError"))

    def test_trusted_macos_apps_and_cli_env(self):
        import agent_mesh_mcp
        import secure_bridge

        self.assertIn("/Applications/Claude.app/Contents/", agent_mesh_mcp.TRUSTED_APPS)
        self.assertIn("/Applications/Gemini.app/Contents/", agent_mesh_mcp.TRUSTED_APPS)
        self.assertIn("/Applications/ChatGPT.app/Contents/", agent_mesh_mcp.TRUSTED_APPS)
        env = secure_bridge._cli_env()
        self.assertIn("/opt/homebrew/bin", env["PATH"].split(":"))
        self.assertIn(str(Path.home() / ".local/bin"), env["PATH"].split(":"))

    def test_mac_session_registry_scans_claude_gemini_and_codex_without_browser(self):
        import sqlite3
        import mac_session_registry as reg

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # 1) Claude.app local session JSON
            claude_dir = home / "Library/Application Support/Claude/claude-code-sessions/org1/acct1"
            claude_dir.mkdir(parents=True)
            claude_cid = "11111111-2222-3333-4444-555555555555"
            (claude_dir / "local_demo.json").write_text(
                json.dumps({
                    "cliSessionId": claude_cid,
                    "sessionId": "local_demo",
                    "title": "Claude Demo",
                    "cwd": str(home / "work"),
                    "isArchived": False,
                }),
                encoding="utf-8",
            )
            c_rows, c_arch = reg.claude_app_rows(home)
            self.assertEqual(len(c_rows), 1)
            self.assertEqual(c_rows[0]["transport"], "claude-app")
            self.assertEqual(c_rows[0]["id"], claude_cid)
            self.assertEqual(c_arch, set())

            # 2) Gemini / Antigravity local SQLite DB
            gem_dir = home / ".gemini/antigravity-cli"
            gem_dir.mkdir(parents=True)
            gem_db = gem_dir / "conversation_summaries.db"
            gem_cid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            killed_cid = "99999999-bbbb-cccc-dddd-eeeeeeeeeeee"
            with sqlite3.connect(gem_db) as con:
                con.execute(
                    "CREATE TABLE conversation_summaries ("
                    "conversation_id text PRIMARY KEY, title text, workspace_uris text, "
                    "status text, parent_conversation_id text, last_modified_time text, killed integer)"
                )
                con.execute(
                    "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?)",
                    (gem_cid, "Gemini Demo", json.dumps([f"file://{home}/work"]), "CASCADE_RUN_STATUS_IDLE", "", "2026-12-04 00:00:00", 0),
                )
                con.execute(
                    "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?)",
                    (killed_cid, "Killed Demo", json.dumps([f"file://{home}/work"]), "CASCADE_RUN_STATUS_IDLE", "", "2026-12-04 00:00:01", 1),
                )
            g_rows, g_arch = reg.gemini_app_rows(home, project_dir=home / "work")
            self.assertEqual(len(g_rows), 1)
            self.assertEqual(g_rows[0]["transport"], "gemini-app")
            self.assertEqual(g_rows[0]["id"], gem_cid)
            self.assertEqual(g_rows[0]["cwd"], str(home / "work"))
            self.assertEqual(g_arch, {killed_cid})

            # 3) Reconcile assigns deterministic aliases & delivery paths
            cfg = {"targets": {}, "clients": {"agent": {"allow": []}}}
            seen = reg.reconcile(cfg, c_rows + g_rows, c_arch | g_arch, 1700000000.0)
            self.assertEqual(len(seen), 2)
            transports = {cfg["targets"][a]["transport"]: cfg["targets"][a]["delivery_path"] for a in seen}
            self.assertEqual(transports, {"claude-app": "claude_app_cli", "gemini-app": "gemini_app_cli"})
            self.assertTrue(seen.issubset(set(cfg["clients"]["agent"]["allow"])))

    def test_claude_app_and_gemini_app_direct_cli_reply_capture(self):
        import importlib
        import time as _time
        import secure_bridge
        import secure_mcp

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.environ["SECURE_BRIDGE_STATE"] = str(tmp_path / "state")
            importlib.reload(secure_bridge)
            importlib.reload(secure_mcp)
            secure_bridge.BASE = tmp_path
            secure_bridge.ensure_state()

            key = secrets.token_hex(32)
            claude_id = "11111111-2222-3333-4444-555555555555"
            gemini_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "clients": {"agent": {"key": key, "allow": ["claude-app-demo", "gemini-app-demo"], "label": "Local Agent"}},
                "targets": {
                    "claude-app-demo": {"transport": "claude-app", "host": "local", "id": claude_id, "cwd": str(tmp_path), "available": True},
                    "gemini-app-demo": {"transport": "gemini-app", "host": "local", "id": gemini_id, "cwd": str(tmp_path), "available": True},
                },
            }
            client_cfg = {"id": "agent", "key": key, "allow": ["claude-app-demo", "gemini-app-demo"], "label": "Local Agent"}
            worker_file = tmp_path / "worker.json"
            worker_file.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(worker_file, 0o600)

            woke = []
            secure_bridge._WORKER_WAKE = lambda _x: woke.append(True)

            class FakeProc:
                def __init__(self, reply_text):
                    self._reply = reply_text

                def communicate(self, input=None, timeout=None):
                    return (self._reply, "")

                def kill(self):
                    pass

            for alias, expected_reply, cli_flag in (
                ("claude-app-demo", "CLAUDE-PONG", "-p"),
                ("gemini-app-demo", "GEMINI-PONG", "--print"),
            ):
                resp = secure_mcp.call("bridge_send", {"target": alias, "message": "ping"}, client_cfg)
                rid = resp["request_id"]
                seen_cmds = []

                def fake_popen(cmd, **kwargs):
                    seen_cmds.append(cmd)
                    return FakeProc(expected_reply)

                with patch.object(secure_bridge, "CLAUDE_CLI", sys.executable), \
                        patch.object(secure_bridge, "GEMINI_CLI", sys.executable), \
                        patch("secure_bridge.subprocess.Popen", side_effect=fake_popen):
                    secure_bridge.process(secure_bridge.location("requests", rid), worker_cfg)

                self.assertIn(cli_flag, seen_cmds[0])
                deadline = _time.monotonic() + 2.0
                while _time.monotonic() < deadline:
                    secure_bridge.collect(worker_cfg)
                    st = secure_mcp.call("bridge_status", {"request_id": rid}, client_cfg)
                    if st.get("state") == "replied":
                        break
                    _time.sleep(0.05)
                self.assertEqual(st["state"], "replied")
                self.assertEqual(st["reply"], expected_reply)
            self.assertGreaterEqual(len(woke), 2)

    def test_codex_queue_delivery_fallback_to_exec_resume(self):
        import codex_queue_delivery
        import desktop_mailbox
        import secure_bridge

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.environ["SECURE_BRIDGE_STATE"] = str(tmp_path / "state")
            secure_bridge.BASE = tmp_path
            secure_bridge.ROOT = tmp_path / "state"
            secure_bridge.ensure_state()

            rid = "d" * 32
            tid = "22222222-3333-4444-5555-666666666666"
            dest = {"transport": "codex-desktop", "host": "local", "id": tid, "cwd": str(tmp_path)}
            popen_calls = []

            class FakeStdin:
                def __init__(self):
                    self.buf = []

                def write(self, text):
                    self.buf.append(text)

                def close(self):
                    pass

            class FakePopen:
                def __init__(self, cmd, **kwargs):
                    popen_calls.append(cmd)
                    self.stdin = FakeStdin()

            with patch("codex_queue_delivery.lifecycle", return_value=("idle", None)), \
                    patch("codex_queue_delivery.subprocess.run", return_value=subprocess.CompletedProcess(["codex"], 1, "", "daemon off")), \
                    patch("codex_queue_delivery.subprocess.Popen", side_effect=FakePopen):
                state = codex_queue_delivery.deliver(secure_bridge, rid, dest, 1700000000.0)

            self.assertEqual(state, "queued_desktop")
            self.assertEqual(len(popen_calls), 1)
            import model_prefs
            self.assertEqual(
                popen_calls[0][1:8],
                ["exec", "resume", "--skip-git-repo-check", model_prefs.codex_cli_args()[0], "-c", 'model_reasoning_effort="medium"', tid],
            )
            with secure_bridge.database("callback") as con:
                desktop_mailbox.setup(con)
                row = con.execute("SELECT thread FROM desktop_mailbox WHERE id=?", (rid,)).fetchone()
            self.assertEqual(row, (tid,))

    def test_claude_connector_reply_to_any_claude_alias_and_cross_process_wake(self):
        import claude_connector
        import claude_peer
        import secure_bridge

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            bearer = secrets.token_hex(32)
            fp = secure_bridge.token_hash(bearer)
            k_codex = secrets.token_hex(32)
            k_conn = secrets.token_hex(32)
            k_relay = secrets.token_hex(32)
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "clients": {
                    "codex": {"key": k_codex, "allow": ["claude-peer", "claude-team-a", "codex-cloud-demo"], "label": "Codex"},
                    "claude_roster_connector": {"key": k_conn, "allow": ["codex-cloud-demo"], "label": "Connector"},
                    "claude_callback": {"key": k_relay, "allow": ["codex-cloud-demo"], "label": "Relay"},
                },
                "targets": {
                    "claude-peer": {"transport": "claude", "id": "session_Peer000000000000000000"},
                    "claude-team-a": {"transport": "claude", "id": "session_TeamA00000000000000000"},
                    "codex-cloud-demo": {"transport": "codex-desktop", "host": "durable", "id": "33333333-4444-5555-6666-777777777777"},
                },
            }
            wfile = root / "worker.json"
            wfile.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(wfile, 0o600)

            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state_dir):
                secure_bridge.ensure_state()
                with claude_peer.database(secure_bridge) as conn:
                    conn.execute("INSERT INTO credentials VALUES (?, ?)", (claude_peer.CLAUDE_ALIAS, fp))

                # 1) Explicit reply_to parameter routes Codex Cloud reply back to non-default Claude cloud session
                code, resp = claude_connector.handle(
                    secure_bridge,
                    bearer,
                    json.dumps({
                        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "send_to_agent", "arguments": {
                            "target": "codex-cloud-demo",
                            "message": "ping from team-a",
                            "reply_to": "claude-team-a",
                        }},
                    }).encode(),
                )
                self.assertEqual(code, 200)
                self.assertFalse(resp["result"].get("isError"))
                data = resp["result"]["structuredContent"]
                rid = data["request_id"]
                self.assertEqual(data["reply_to"], "claude-team-a")
                self.assertTrue(data["automatic_return"])

                secure_bridge.publish(rid, "claude_roster_connector", "codex-cloud-demo", "replied", k_conn, reply="ACK")
                claude_peer.notify_returns(secure_bridge, worker_cfg)

                child_rid = claude_peer.return_id(rid)
                child = secure_bridge.verify(secure_bridge.load(secure_bridge.location("requests", child_rid)), k_codex)
                self.assertEqual(child["target"], "claude-team-a")
                self.assertEqual(child["claude_return_of"], rid)
                self.assertIn("ACK", child["message"])

                # 2) First-line Bridge-Reply-To: <alias> marker also works for any registered Claude alias
                code2, resp2 = claude_connector.handle(
                    secure_bridge,
                    bearer,
                    json.dumps({
                        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {"name": "send_to_agent", "arguments": {
                            "target": "codex-cloud-demo",
                            "message": "Bridge-Reply-To: claude-team-a\nmarker ping",
                        }},
                    }).encode(),
                )
                self.assertEqual(code2, 200)
                self.assertEqual(resp2["result"]["structuredContent"]["reply_to"], "claude-team-a")

                # 3) Cross-process wake_worker leaves no stale .wake file behind
                secure_bridge.wake_worker()
                self.assertFalse((state_dir / "requests" / ".wake").exists())

    def test_bridge_admin_four_platform_session_crud(self):
        import agent_mesh_mcp
        import bridge_admin

        key = secrets.token_hex(32)
        worker = {
            "https_origin": "https://bridge.example.com",
            "clients": {
                "codex": {"key": key, "allow": [], "manage_destinations": True},
                "workspace_agent": {"key": key, "allow": [], "manage_destinations": True},
            },
            "targets": {},
        }
        client = {"id": "codex", "key": key, "allow": []}

        # Add Claude, Codex, Gemini, and Orca sessions
        samples = [
            ("my-claude", "claude", "session_TestClaudeCRUD123456", "Claude Peer"),
            ("my-claude-app", "claude-app", "11111111-2222-3333-4444-555555555551", "Claude Local"),
            ("my-codex", "codex-local", "11111111-2222-3333-4444-555555555552", "Codex Local"),
            ("my-gemini", "gemini-app", "11111111-2222-3333-4444-555555555553", "Gemini Local"),
            ("my-orca", "orca-chat", "abcde12345", "Orca Chat"),
        ]
        for alias, tr, sid, name in samples:
            res = bridge_admin.changes(worker, client, {
                "action": "add_session", "alias": alias, "transport": tr, "id": sid, "display_name": name,
            })
            self.assertEqual(res["alias"], alias)
            self.assertIn(alias, worker["targets"])
            self.assertIn(alias, worker["clients"]["codex"]["allow"])
            self.assertIn(alias, worker["clients"]["workspace_agent"]["allow"])

        # Rename & Disable (adds to roster_exclusions to prevent auto-resurrection) & Enable
        renamed = bridge_admin.changes(worker, client, {"action": "rename", "alias": "my-gemini", "display_name": "Gemini Lead"})
        self.assertEqual(renamed["display_name"], "Gemini Lead")
        self.assertEqual(worker["targets"]["my-gemini"]["display_name"], "Gemini Lead")

        removed = bridge_admin.changes(worker, client, {"action": "disable", "alias": "my-orca"})
        self.assertFalse(removed["registered"])
        self.assertNotIn("my-orca", worker["targets"])
        self.assertIn("my-orca", worker["roster_exclusions"])
        self.assertNotIn("my-orca", worker["clients"]["codex"]["allow"])

        bridge_admin.changes(worker, client, {"action": "enable", "alias": "my-orca"})
        self.assertNotIn("my-orca", worker["roster_exclusions"])

        # agent_mesh_mcp exposes bridge_manage and bridge_manage_result
        tools = agent_mesh_mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, client)["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        self.assertIn("bridge_manage", tool_names)
        self.assertIn("bridge_manage_result", tool_names)

    def test_one_command_install_and_uninstall_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_home = tmp_path / "home"
            fake_repo = tmp_path / "repo"
            fake_home.mkdir()
            (fake_home / "Library/Application Support/Claude").mkdir(parents=True)
            (fake_home / ".claude").mkdir(parents=True)
            (fake_home / ".codex").mkdir(parents=True)
            (fake_home / ".gemini").mkdir(parents=True)
            # Pre-seed an existing MCP server to ensure install.sh preserves unrelated entries
            claude_cfg = fake_home / "Library/Application Support/Claude/claude_desktop_config.json"
            claude_cfg.write_text(json.dumps({"mcpServers": {"keep-me": {"command": "echo"}}}), encoding="utf-8")

            shutil.copytree(REPO_ROOT / "src", fake_repo / "src")
            shutil.copytree(REPO_ROOT / "scripts", fake_repo / "scripts")
            shutil.copytree(REPO_ROOT / "skills", fake_repo / "skills")
            (fake_repo / "scripts/install.sh").chmod(0o755)
            (fake_repo / "scripts/bridge-ctl").chmod(0o755)

            env = {
                "HOME": str(fake_home),
                "PATH": f"/usr/bin:/bin:/usr/sbin:/sbin:{Path(sys.executable).parent}",
                "BRIDGE_PYTHON": sys.executable,
            }
            install_cmd = [
                str(fake_repo / "scripts/install.sh"),
                "--origin", "https://bridge.example.com",
                "--project", str(fake_repo),
                "--prefix", "io.agentbridge.testinstall",
                "--mcp-name", "agent-bridge-test",
                "--bin-dir", str(fake_home / ".local/bin"),
            ]
            r1 = subprocess.run(install_cmd, env=env, capture_output=True, text=True, check=True)
            self.assertIn("Installation complete!", r1.stdout)
            # Second run must be idempotent and preserve worker.json keys
            wpath = fake_repo / "src/worker.json"
            first_worker = wpath.read_text(encoding="utf-8")
            self.assertEqual(wpath.stat().st_mode & 0o777, 0o600)
            r2 = subprocess.run(install_cmd, env=env, capture_output=True, text=True, check=True)
            self.assertIn("already exists (preserved)", r2.stdout)
            self.assertEqual(wpath.read_text(encoding="utf-8"), first_worker)

            # Verify wrapper, MCP merge (without clobbering keep-me), and macOS plists
            self.assertTrue((fake_home / ".local/bin/bridge-ctl").is_file())
            merged = json.loads(claude_cfg.read_text(encoding="utf-8"))
            self.assertIn("keep-me", merged["mcpServers"])
            self.assertIn("agent-bridge-test", merged["mcpServers"])
            gem_cfg = json.loads((fake_home / ".gemini/config/mcp_config.json").read_text(encoding="utf-8"))
            self.assertIn("agent-bridge-test", gem_cfg["mcpServers"])
            # Verify unified skill auto-installation across shared, Claude, Codex, and Gemini skill directories
            self.assertTrue((fake_home / ".agents/skills/agent-bridge-test/SKILL.md").is_file())
            self.assertIn(
                "name: agent-bridge-test",
                (fake_home / ".agents/skills/agent-bridge-test/SKILL.md").read_text(encoding="utf-8"),
            )
            self.assertTrue((fake_home / ".claude/skills/agent-bridge-test").is_symlink())
            self.assertTrue((fake_home / ".claude/skills/agent-bridge-test/SKILL.md").is_file())
            self.assertTrue((fake_home / ".codex/skills/agent-bridge-test/SKILL.md").is_file())
            self.assertTrue((fake_home / ".codex/skills/agent-bridge-test/agents/openai.yaml").is_file())
            self.assertTrue((fake_home / ".gemini/config/skills/agent-bridge-test/SKILL.md").is_file())
            if sys.platform == "darwin":
                self.assertTrue((fake_home / "Library/LaunchAgents/io.agentbridge.testinstall.worker.plist").is_file())
                self.assertTrue((fake_repo / "src/retired-launchagents/io.agentbridge.testinstall.callback.plist").is_file())

            # Uninstall cleanly removes only our MCP entry, skills, wrapper, and plists while preserving worker.json
            subprocess.run(install_cmd + ["--uninstall"], env=env, capture_output=True, text=True, check=True)
            self.assertFalse((fake_home / ".local/bin/bridge-ctl").exists())
            self.assertFalse((fake_home / ".agents/skills/agent-bridge-test").exists())
            self.assertFalse((fake_home / ".claude/skills/agent-bridge-test").exists())
            self.assertFalse((fake_home / ".codex/skills/agent-bridge-test").exists())
            self.assertFalse((fake_home / ".gemini/config/skills/agent-bridge-test").exists())
            after = json.loads(claude_cfg.read_text(encoding="utf-8"))
            self.assertIn("keep-me", after["mcpServers"])
            self.assertNotIn("agent-bridge-test", after["mcpServers"])
            self.assertTrue(wpath.is_file())

    def test_ephemeral_four_platforms_auto_close_and_clean(self):
        import ephemeral_runner
        import mac_session_registry

        # 1) reconcile automatically registers all 4 builtin ephemeral-* aliases
        cfg = {"targets": {}, "clients": {"agent": {"allow": []}}}
        mac_session_registry.reconcile(cfg, [], set(), 1700000000.0)
        for alias in ("ephemeral-claude", "ephemeral-codex", "ephemeral-gemini", "ephemeral-orca"):
            self.assertIn(alias, cfg["targets"])
            self.assertIn(alias, cfg["clients"]["agent"]["allow"])

        # 2) Claude: --no-session-persistence
        with patch("ephemeral_runner.subprocess.run") as m_run:
            m_run.return_value = subprocess.CompletedProcess(["claude"], 0, "CLAUDE_EPH", "")
            self.assertEqual(ephemeral_runner.run_ephemeral("claude", "hi"), "CLAUDE_EPH")
            self.assertIn("--no-session-persistence", m_run.call_args[0][0])

        # 3) Codex: exec --ephemeral -o <tmp> (and deletes temp file)
        seen_out = []

        def fake_codex(cmd, **kwargs):
            out_idx = cmd.index("-o") + 1
            seen_out.append(Path(cmd[out_idx]))
            Path(cmd[out_idx]).write_text("CODEX_EPH\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with patch("ephemeral_runner.subprocess.run", side_effect=fake_codex):
            self.assertEqual(ephemeral_runner.run_ephemeral("codex", "hi"), "CODEX_EPH")
        self.assertFalse(seen_out[0].exists())

        # 4) Gemini: --print --output-format json -> conversations clean -y <cid>
        gem_cid = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
        gem_calls = []

        def fake_gem(cmd, **kwargs):
            gem_calls.append(cmd)
            if "--print" in cmd:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"conversation_id": gem_cid, "response": "GEM_EPH\n"}), "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with patch("ephemeral_runner.subprocess.run", side_effect=fake_gem):
            self.assertEqual(ephemeral_runner.run_ephemeral("gemini", "hi"), "GEM_EPH")
        self.assertEqual(gem_calls[1][1:], ["conversations", "clean", "-y", gem_cid])

        # 5) Orca: terminal create -> terminal wait --for exit -> terminal close --tab in finally
        orca_calls = []

        def fake_orca(cmd, **kwargs):
            orca_calls.append(cmd)
            if cmd[1:3] == ["terminal", "create"]:
                # Populate the output file referenced in --command
                m = re.search(r"> ('[^']+'|\S+); exit", cmd[cmd.index("--command") + 1])
                out_p = Path(m.group(1).strip("'"))
                out_p.write_text("ORCA_EPH\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"result": {"terminal": {"handle": "term_demo123"}}}), "")
            return subprocess.CompletedProcess(cmd, 0, "{}", "")

        with patch("ephemeral_runner.subprocess.run", side_effect=fake_orca):
            self.assertEqual(ephemeral_runner.run_ephemeral("orca", "hi"), "ORCA_EPH")
        self.assertEqual([c[1:3] for c in orca_calls], [["terminal", "create"], ["terminal", "wait"], ["terminal", "close"]])
        self.assertIn("--tab", orca_calls[2])

    def test_codex_cloud_and_local_no_reply_never_prompts_post_or_returns_403(self):
        import cloud_inbox
        import codex_desktop_delivery
        import desktop_mailbox
        import secure_bridge

        rid = "e" * 32
        thread_id = "66666666-7777-8888-9999-aaaaaaaaaaaa"
        notice = codex_desktop_delivery.mailbox_notice(rid, "durable", cloud_ticket="f" * 64, no_reply=True)
        self.assertIn("단방향", notice)
        self.assertIn("보내지 마세요", notice)
        self.assertNotIn("HTTP 204가 회신 접수입니다", notice)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            key = secrets.token_hex(32)
            dest = {
                "transport": "codex-desktop",
                "host": "durable",
                "id": thread_id,
                "cloud_live": True,
                "available": True,
            }
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "cloud_direct": {"enabled": True},
                "clients": {"codex": {"key": key, "allow": ["codex-cloud-demo"], "label": "Local Bridge"}},
                "targets": {"codex-cloud-demo": dest},
            }
            wfile = root / "worker.json"
            wfile.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(wfile, 0o600)

            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state_dir):
                secure_bridge.ensure_state()
                req_data = {
                    "request_id": rid,
                    "client": "codex",
                    "target": "codex-cloud-demo",
                    "created": 1700000000.0,
                    "message": "Skill update announcement",
                    "no_reply": True,
                    "destination": secure_bridge.destination_identity(dest),
                }
                secure_bridge.put(
                    secure_bridge.location("requests", rid),
                    {"data": req_data, "signature": secure_bridge.mac(key, req_data)},
                )
                expires = 4102444800.0
                self.assertTrue(desktop_mailbox.prepare(secure_bridge, rid, thread_id, expires))
                ticket = cloud_inbox.issue_turn_lease(secure_bridge, rid, thread_id, expires, can_reply=False)

                # GET exposes no_reply=True
                got = cloud_inbox.access(secure_bridge, "GET", f"/v1/inbox/{rid}", f"Bearer {ticket}", b"")
                self.assertTrue(got["no_reply"])
                self.assertEqual(got["message"], "Skill update announcement")

                # Even if an agent still POSTs an ack to /v1/inbox/<rid>, it succeeds cleanly (None -> 204)
                # without raising PermissionError (403), burns the lease, and does NOT record a reply loop
                res = cloud_inbox.access(secure_bridge, "POST", f"/v1/inbox/{rid}", f"Bearer {ticket}", b"ack")
                self.assertIsNone(res)
                with secure_bridge.database("callback") as con:
                    mb_row = con.execute("SELECT reply FROM desktop_mailbox WHERE id=?", (rid,)).fetchone()
                    lease_row = con.execute("SELECT 1 FROM cloud_turn_leases WHERE id=?", (rid,)).fetchone()
                self.assertEqual(mb_row, (None,))
                self.assertIsNone(lease_row)

    def test_codex_cloud_to_claude_cloud_dispatch_and_auto_return(self):
        import cloud_inbox
        import desktop_mailbox
        import orca_reply_return
        import secure_bridge

        parent_rid = "a" * 32
        codex_tid = "77777777-8888-9999-aaaa-bbbbbbbbbbbb"
        claude_sid = "session_CloudClaudePeer987654321"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            key = secrets.token_hex(32)
            codex_dest = {"transport": "codex-desktop", "host": "durable", "id": codex_tid, "cloud_live": True, "available": True}
            claude_dest = {"transport": "claude", "id": claude_sid, "available": True}
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "cloud_direct": {"enabled": True},
                "clients": {"codex": {"key": key, "allow": ["codex-cloud-a", "claude-cloud-b"], "label": "Bridge"}},
                "targets": {"codex-cloud-a": codex_dest, "claude-cloud-b": claude_dest},
            }
            wfile = root / "worker.json"
            wfile.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(wfile, 0o600)

            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state_dir):
                secure_bridge.ensure_state()
                parent_data = {
                    "request_id": parent_rid,
                    "client": "codex",
                    "target": "codex-cloud-a",
                    "created": 1700000000.0,
                    "message": "seed turn",
                    "destination": secure_bridge.destination_identity(codex_dest),
                }
                secure_bridge.put(
                    secure_bridge.location("requests", parent_rid),
                    {"data": parent_data, "signature": secure_bridge.mac(key, parent_data)},
                )
                expires = 4102444800.0
                self.assertTrue(desktop_mailbox.prepare(secure_bridge, parent_rid, codex_tid, expires))
                ticket = cloud_inbox.issue_turn_lease(secure_bridge, parent_rid, codex_tid, expires, can_reply=True)

                disp = cloud_inbox.dispatch_from_turn(
                    secure_bridge,
                    f"/v1/inbox/{parent_rid}/dispatch",
                    f"Bearer {ticket}",
                    json.dumps({"target": "claude-cloud-b", "message": "hello claude"}).encode("utf-8"),
                )
                child_rid = disp["request_id"]
                self.assertEqual(disp["reply_to"], "codex-cloud-a")
                self.assertTrue(disp["automatic_return"])

                child_env = secure_bridge.verify(secure_bridge.load(secure_bridge.location("requests", child_rid)), key)
                self.assertTrue(orca_reply_return.track(secure_bridge, child_env, worker_cfg["clients"]["codex"], worker_cfg["targets"]))
                secure_bridge.publish(child_rid, "codex", "claude-cloud-b", "replied", key, reply="CODEX-TO-CLAUDE-PONG")
                orca_reply_return.notify(secure_bridge, worker_cfg)

                ret_rid = orca_reply_return.callback_id(child_rid)
                ret_env = secure_bridge.verify(secure_bridge.load(secure_bridge.location("requests", ret_rid)), key)
                self.assertEqual(ret_env["target"], "codex-cloud-a")
                self.assertTrue(ret_env["no_reply"])
                self.assertIn("CODEX-TO-CLAUDE-PONG", ret_env["message"])
                self.assertTrue(orca_reply_return.valid_completion(ret_env, codex_dest))

    def test_codex_cloud_inline_notice_and_punctuation_tolerant_bearer(self):
        import cloud_inbox
        import codex_desktop_delivery
        import desktop_mailbox
        import secure_bridge

        rid = "b" * 32
        tid = "88888888-9999-aaaa-bbbb-cccccccccccc"
        ticket = secrets.token_hex(32)
        inline = codex_desktop_delivery.mailbox_notice(
            rid,
            "durable",
            cloud_ticket=ticket,
            no_reply=True,
            inline_body="Urgent scope correction: task 1 cancelled.",
        )
        self.assertIn("Urgent scope correction: task 1 cancelled.", inline)
        self.assertIn("회신 불필요", inline)
        self.assertNotIn("inbox.py", inline)
        self.assertNotIn("Bearer", inline)
        req_inline = codex_desktop_delivery.mailbox_notice(
            rid,
            "durable",
            cloud_ticket=ticket,
            inline_body="Check status.",
        )
        self.assertTrue(req_inline.startswith(f"[Bridge-Request: {rid}]\n[Cloud-Dispatch: POST "))
        self.assertTrue(req_inline.endswith("]\nCheck status."))
        self.assertIn("X-Bridge-Dispatch: ", req_inline)
        self.assertNotIn("Bearer", req_inline)
        self.assertNotIn(ticket, req_inline)
        self.assertNotIn("[회신 방법]", req_inline)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            key = secrets.token_hex(32)
            dest = {"transport": "codex-desktop", "host": "durable", "id": tid, "cloud_live": True, "available": True}
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "cloud_direct": {"enabled": True},
                "clients": {"codex": {"key": key, "allow": ["codex-cloud-vp"], "label": "Bridge"}},
                "targets": {"codex-cloud-vp": dest},
            }
            wfile = root / "worker.json"
            wfile.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(wfile, 0o600)
            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state_dir):
                secure_bridge.ensure_state()
                req = {
                    "request_id": rid,
                    "client": "codex",
                    "target": "codex-cloud-vp",
                    "created": 1700000000.0,
                    "message": "Urgent scope correction",
                    "no_reply": True,
                    "destination": secure_bridge.destination_identity(dest),
                }
                secure_bridge.put(secure_bridge.location("requests", rid), {"data": req, "signature": secure_bridge.mac(key, req)})
                expires = 4102444800.0
                self.assertTrue(desktop_mailbox.prepare(secure_bridge, rid, tid, expires))
                issued = cloud_inbox.issue_turn_lease(secure_bridge, rid, tid, expires, can_reply=False)
                # Trailing period or surrounding quotes from curl -K configs do not trigger 403
                got = cloud_inbox.access(secure_bridge, "GET", f"/v1/inbox/{rid}", f'"bearer {issued}."', b"")
                self.assertEqual(got["message"], "Urgent scope correction")
                self.assertTrue(got["no_reply"])

    def test_default_medium_effort_per_session_override_and_standalone_cli_spawn(self):
        import bridge_admin
        import model_prefs
        import session_spawner

        key = secrets.token_hex(32)
        worker = {
            "https_origin": "https://bridge.example.com",
            "clients": {
                "codex": {"key": key, "allow": [], "manage_destinations": True},
                "workspace_agent": {"key": key, "allow": [], "manage_destinations": True},
            },
            "targets": {},
        }
        client = {"id": "codex", "key": key, "allow": []}

        # 1) Built-in default effort is 'medium'
        defs = bridge_admin.changes(worker, client, {"action": "get_defaults"})["defaults"]
        self.assertEqual(defs["effort"], "medium")
        self.assertEqual(model_prefs.resolve_prefs(worker, None, provider="claude")["provider_effort"], "medium")
        self.assertEqual(model_prefs.resolve_prefs(worker, None, provider="codex")["provider_effort"], "medium")
        self.assertEqual(model_prefs.resolve_prefs(worker, None, provider="gemini")["provider_effort"], "medium")

        # 2) Spawn standalone CLIs (Claude, Codex, Gemini) WITHOUT Orca:
        #    - Claude uses default 'medium' (not pinned onto target so it inherits future global changes)
        #    - Codex uses per-session shorthand 'gpt-5.4:high' (pinned onto that session only)
        #    - Gemini uses default 'medium'
        recorded_cmds = []

        def fake_run(cmd, **kwargs):
            recorded_cmds.append(cmd)
            exe = Path(cmd[0]).name
            if exe == "claude":
                return subprocess.CompletedProcess(cmd, 0, "READY\n", "")
            if exe == "codex":
                out_idx = cmd.index("-o") + 1
                Path(cmd[out_idx]).write_text("READY", encoding="utf-8")
                return subprocess.CompletedProcess(
                    cmd, 0, '{"type":"thread.started","thread_id":"11111111-2222-3333-4444-555555555599"}\n', ""
                )
            if exe == "agy":
                return subprocess.CompletedProcess(
                    cmd, 0, '{"conversation_id":"22222222-3333-4444-5555-666666666699","response":"READY"}\n', ""
                )
            raise AssertionError(f"Unexpected command: {cmd}")

        with tempfile.TemporaryDirectory() as tmp, patch("session_spawner.subprocess.run", side_effect=fake_run):
            c_res = bridge_admin.changes(worker, client, {
                "action": "spawn_session", "provider": "claude", "alias": "cli-claude", "cwd": tmp,
            })
            x_res = bridge_admin.changes(worker, client, {
                "action": "spawn_session", "provider": "codex", "alias": "cli-codex-high", "model": "gpt-5.4:high", "cwd": tmp,
            })
            g_res = bridge_admin.changes(worker, client, {
                "action": "spawn_session", "provider": "gemini", "alias": "cli-gemini", "cwd": tmp,
            })

        self.assertEqual(c_res["effective_effort"], "medium")
        self.assertNotIn("effort", worker["targets"]["cli-claude"])
        self.assertIn("--effort", recorded_cmds[0])
        self.assertEqual(recorded_cmds[0][recorded_cmds[0].index("--effort") + 1], "medium")

        self.assertEqual(x_res["effective_model"], "gpt-5.4")
        self.assertEqual(x_res["effective_effort"], "high")
        self.assertEqual(worker["targets"]["cli-codex-high"]["model"], "gpt-5.4")
        self.assertEqual(worker["targets"]["cli-codex-high"]["effort"], "high")
        self.assertIn('model_reasoning_effort="high"', recorded_cmds[1])

        self.assertEqual(g_res["effective_effort"], "medium")
        self.assertEqual(recorded_cmds[2][recorded_cmds[2].index("--effort") + 1], "medium")

        # 3) Changing global default updates default-inheriting sessions while pinned session stays 'high'
        bridge_admin.changes(worker, client, {"action": "set_defaults", "effort": "low"})
        self.assertEqual(model_prefs.resolve_prefs(worker, worker["targets"]["cli-claude"])["provider_effort"], "low")
        self.assertEqual(model_prefs.resolve_prefs(worker, worker["targets"]["cli-codex-high"])["provider_effort"], "high")

        # 4) Session-only override and reset back to global default ('medium')
        bridge_admin.changes(worker, client, {"action": "set_session_prefs", "alias": "cli-claude", "effort": "max"})
        self.assertEqual(model_prefs.resolve_prefs(worker, worker["targets"]["cli-claude"])["provider_effort"], "max")
        bridge_admin.changes(worker, client, {"action": "set_session_prefs", "alias": "cli-claude", "effort": "default"})
        bridge_admin.changes(worker, client, {"action": "set_defaults", "effort": "default"})
        self.assertEqual(model_prefs.resolve_prefs(worker, worker["targets"]["cli-claude"])["provider_effort"], "medium")

    def test_cloud_direct_websocket_reply_collection_and_codex_cli_exec_direct_reply(self):
        import asyncio
        import cloud_direct
        import cloud_inbox
        import codex_queue_delivery
        import desktop_mailbox
        import secure_bridge

        rid_cloud = "c" * 32
        rid_cli = "d" * 32
        cloud_tid = "99999999-aaaa-bbbb-cccc-dddddddddddd"
        cli_tid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            key = secrets.token_hex(32)
            cloud_dest = {"transport": "codex-desktop", "host": "durable", "id": cloud_tid, "cloud_live": True, "available": True}
            cli_dest = {"transport": "codex-desktop", "host": "local", "id": cli_tid, "delivery_path": "codex_cli_exec", "cwd": tmp, "available": True}
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "cloud_direct": {"enabled": True},
                "clients": {"codex": {"key": key, "allow": ["codex-cloud-peer", "codex-cli-peer"], "label": "Bridge"}},
                "targets": {"codex-cloud-peer": cloud_dest, "codex-cli-peer": cli_dest},
            }
            wfile = root / "worker.json"
            wfile.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(wfile, 0o600)

            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state_dir), \
                    patch.object(cloud_direct, "bridge", secure_bridge):
                secure_bridge.ensure_state()

                # 1) Codex Cloud final_answer is automatically harvested over WebSocket without HTTP POST
                req_cloud = {
                    "request_id": rid_cloud, "client": "codex", "target": "codex-cloud-peer",
                    "created": 1700000000.0, "message": "ping cloud",
                    "destination": secure_bridge.destination_identity(cloud_dest),
                }
                secure_bridge.put(secure_bridge.location("requests", rid_cloud), {"data": req_cloud, "signature": secure_bridge.mac(key, req_cloud)})
                expires = 4102444800.0
                self.assertTrue(desktop_mailbox.prepare(secure_bridge, rid_cloud, cloud_tid, expires))
                cloud_inbox.issue_turn_lease(secure_bridge, rid_cloud, cloud_tid, expires, can_reply=True)

                class FakeWsClient:
                    async def call(self, method, params):
                        if method == "thread/read":
                            return {"thread": {"status": {"type": "idle"}}}
                        if method == "thread/turns/list":
                            return {"data": [{"id": "turn-1", "status": "completed"}]}
                        if method == "thread/items/list":
                            return {"data": [
                                {"turnId": "turn-1", "item": {"type": "userMessage", "content": [{"type": "text", "text": f"수신 {rid_cloud}"}]}},
                                {"turnId": "turn-1", "item": {"type": "agentMessage", "phase": "final_answer", "text": "WS-COLLECTED-PONG"}},
                            ]}
                        raise AssertionError(method)

                asyncio.run(cloud_direct.collect_cloud_replies(FakeWsClient()))
                with secure_bridge.database("callback") as con:
                    row = con.execute("SELECT reply FROM desktop_mailbox WHERE id=?", (rid_cloud,)).fetchone()
                self.assertEqual(row, ("WS-COLLECTED-PONG",))

                # 2) Standalone Codex CLI (codex_cli_exec) captures stdout/-o reply directly without desktop_mailbox CLI calls
                req_cli = {
                    "request_id": rid_cli, "client": "codex", "target": "codex-cli-peer",
                    "created": 1700000000.0, "message": "ping local cli",
                    "destination": secure_bridge.destination_identity(cli_dest),
                }
                secure_bridge.put(secure_bridge.location("requests", rid_cli), {"data": req_cli, "signature": secure_bridge.mac(key, req_cli)})

                def fake_cli_resume(cmd, **kwargs):
                    out_file = cmd[cmd.index("-o") + 1]
                    Path(out_file).write_text("LOCAL-CLI-DIRECT-PONG", encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                import time as _time
                with patch("codex_queue_delivery.subprocess.run", side_effect=fake_cli_resume):
                    st = codex_queue_delivery.deliver(secure_bridge, rid_cli, cli_dest, _time.time(), config=worker_cfg)
                    self.assertEqual(st, "queued_desktop")
                    for _ in range(20):
                        with secure_bridge.database("callback") as con:
                            r = con.execute("SELECT reply FROM desktop_mailbox WHERE id=?", (rid_cli,)).fetchone()
                        if r and r[0]:
                            break
                        import time as _t
                        _t.sleep(0.05)
                self.assertEqual(r, ("LOCAL-CLI-DIRECT-PONG",))

    def test_role_aliases_stale_redirect_targets_endpoint_and_post_reply_dispatch(self):
        import asyncio
        import time as _time
        import cloud_direct
        import cloud_inbox
        import desktop_mailbox
        import mac_session_registry
        import secure_bridge

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            key = secrets.token_hex(32)
            cloud_tid = "6b1019c4-c048-83ee-86bb-5e1c4ac7c082"
            rid_parent = "d" * 32

            cloud_dest = {
                "transport": "codex-desktop", "host": "durable", "id": cloud_tid,
                "provider": "codex", "available": True, "cloud_live": True,
            }
            worker_cfg = {
                "cloud_direct": {"enabled": True, "account_fingerprint": "fp"},
                "role_aliases": {
                    "local-vp": {"display_name": "Local VP", "prefer_transports": ["orca-chat", "orca"]},
                },
                "alias_redirects": {
                    "orca-chat-deadbeef0000": "local-vp",
                },
                "clients": {"codex": {"key": key, "allow": ["codex-cloud-vp"], "label": "Bridge"}},
                "targets": {
                    "codex-cloud-vp": cloud_dest,
                    "orca-chat-retired111111": {
                        "transport": "orca-chat", "host": "local", "id": "orca_session_id:old",
                        "orca_session_id": "old", "display_name": "Compliance Lead",
                        "provider": "antigravity", "mac_auto_managed": True, "available": False,
                    },
                },
            }
            observations = [
                {
                    "transport": "orca-chat", "host": "local", "id": "orca_session_id:live-vp",
                    "orca_session_id": "live-vp", "display_name": "Local VP", "provider": "antigravity",
                },
                {
                    "transport": "orca-chat", "host": "local", "id": "orca_session_id:live-comp",
                    "orca_session_id": "live-comp", "display_name": "Compliance Lead", "provider": "antigravity",
                },
            ]
            # Multi-pass reconcile must keep both canonical session aliases and role-alias active
            mac_session_registry.reconcile(worker_cfg, observations, set(), 100.0)
            mac_session_registry.reconcile(worker_cfg, observations, set(), 130.0)
            self.assertTrue(worker_cfg["targets"]["local-vp"]["available"])
            self.assertIn("local-vp", worker_cfg["clients"]["codex"]["allow"])
            allowed_set = set(worker_cfg["clients"]["codex"]["allow"])
            self.assertEqual(
                mac_session_registry.resolve_target_alias(worker_cfg, "orca-chat-deadbeef0000", allowed=allowed_set),
                "local-vp",
            )
            comp_live = mac_session_registry.resolve_target_alias(worker_cfg, "orca-chat-retired111111", allowed=allowed_set)
            self.assertTrue(comp_live.startswith("orca-chat-"))
            self.assertNotEqual(comp_live, "orca-chat-retired111111")

            wfile = root / "worker.json"
            wfile.write_text(json.dumps(worker_cfg), encoding="utf-8")
            os.chmod(wfile, 0o600)

            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state_dir), \
                    patch.object(cloud_direct, "bridge", secure_bridge):
                secure_bridge.ensure_state()
                now = _time.time()
                req_parent = {
                    "request_id": rid_parent, "client": "codex", "target": "codex-cloud-vp",
                    "created": now, "message": "coord task",
                    "destination": secure_bridge.destination_identity(cloud_dest),
                }
                secure_bridge.put(
                    secure_bridge.location("requests", rid_parent),
                    {"data": req_parent, "signature": secure_bridge.mac(key, req_parent)},
                )
                expires = now + 3600.0
                self.assertTrue(desktop_mailbox.prepare(secure_bridge, rid_parent, cloud_tid, expires))
                tok = cloud_inbox.issue_turn_lease(secure_bridge, rid_parent, cloud_tid, expires, can_reply=True)

                # Simulate long thread where turnId parameter is required to fetch recent turn items
                class PaginatedWsClient:
                    async def call(self, method, params):
                        if method == "thread/read":
                            return {"thread": {"status": {"type": "idle"}}}
                        if method == "thread/turns/list":
                            return {"data": [{"id": "turn-99", "status": "completed"}]}
                        if method == "thread/items/list":
                            if params.get("turnId") != "turn-99":
                                return {"data": []}
                            return {"data": [
                                {"turnId": "turn-99", "item": {"type": "userMessage", "content": [{"type": "text", "text": f"수신 {rid_parent}"}]}},
                                {"turnId": "turn-99", "item": {"type": "agentMessage", "phase": "final_answer", "text": "LONG-THREAD-REPLY"}},
                            ]}
                        raise AssertionError(method)

                asyncio.run(cloud_direct.collect_cloud_replies(PaginatedWsClient()))
                # Lease remains usable for /targets and /dispatch even after reply was collected!
                tlist = cloud_inbox.list_targets_from_turn(secure_bridge, f"/v1/inbox/{rid_parent}/targets", f"Bearer {tok}")
                aliases = {t["alias"] for t in tlist["targets"]}
                self.assertIn("local-vp", aliases)

                dispatched = cloud_inbox.dispatch_from_turn(
                    secure_bridge,
                    f"/v1/inbox/{rid_parent}/dispatch",
                    f"Bearer {tok}",
                    json.dumps({"target": "orca-chat-deadbeef0000", "message": "re-measure"}).encode("utf-8"),
                )
                self.assertEqual(dispatched["target"], "local-vp")
                self.assertEqual(dispatched["requested_target"], "orca-chat-deadbeef0000")

                with self.assertRaises(cloud_inbox.TargetUnavailableError):
                    cloud_inbox.dispatch_from_turn(
                        secure_bridge,
                        f"/v1/inbox/{rid_parent}/dispatch",
                        f"Bearer {tok}",
                        json.dumps({"target": "missing-target-xyz", "message": "probe"}).encode("utf-8"),
                    )

    def test_codex_full_access_default_and_strict_enforcement(self):
        import sqlite3
        import bridge_admin
        import cloud_roster
        import ephemeral_runner
        import mac_session_registry
        import model_prefs
        import session_spawner

        # 1) Default validation returns full access; restricted modes are rejected
        self.assertEqual(model_prefs.validate_codex_permission(None), model_prefs.CODEX_REQUIRED_PERMISSION)
        self.assertEqual(model_prefs.validate_codex_permission("full-access"), model_prefs.CODEX_REQUIRED_PERMISSION)
        for bad_mode in ("read-only", "workspace-write", "restricted", "on-request", "suggest"):
            with self.assertRaises(ValueError):
                model_prefs.validate_codex_permission(bad_mode)
            with self.assertRaises(ValueError):
                bridge_admin.validate({"action": "spawn_session", "provider": "codex", "permission_mode": bad_mode})
            with self.assertRaises(ValueError):
                bridge_admin.validate({"action": "spawn_session", "provider": "codex-cloud", "permission_mode": bad_mode})
            with self.assertRaises(ValueError):
                bridge_admin.validate({"action": "spawn_session", "provider": "orca", "orca_agent": "codex", "permission_mode": bad_mode})
            with self.assertRaises(ValueError):
                ephemeral_runner.run_ephemeral("codex", "hi", permission_mode=bad_mode)

        # 2) SQLite local thread filtering admits full-access threads and excludes restricted threads
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            (fake_home / ".codex").mkdir()
            db_path = fake_home / ".codex/state_5.sqlite"
            with sqlite3.connect(db_path) as conn:
                conn.execute(
                    "CREATE TABLE threads (id TEXT, cwd TEXT, title TEXT, archived INTEGER, source TEXT, "
                    "attached_thread_parent_id TEXT, sandbox_policy TEXT, approval_mode TEXT)"
                )
                tid_ok = "11111111-2222-3333-4444-555555555561"
                tid_restricted = "11111111-2222-3333-4444-555555555562"
                tid_on_req = "11111111-2222-3333-4444-555555555563"
                conn.execute(
                    "INSERT INTO threads VALUES (?, ?, ?, 0, 'cli', NULL, ?, 'never')",
                    (tid_ok, tmp, "Full Access Codex", '{"type":"disabled"}'),
                )
                conn.execute(
                    "INSERT INTO threads VALUES (?, ?, ?, 0, 'cli', NULL, ?, 'never')",
                    (tid_restricted, tmp, "Restricted Codex", '{"type":"managed","network_access":false}'),
                )
                conn.execute(
                    "INSERT INTO threads VALUES (?, ?, ?, 0, 'cli', NULL, ?, 'on-request')",
                    (tid_on_req, tmp, "Prompted Codex", '{"type":"disabled"}'),
                )
            rows, archived = mac_session_registry.codex_rows(fake_home)
            self.assertEqual([r["id"] for r in rows], [tid_ok])
            self.assertIn(tid_restricted, archived)
            self.assertIn(tid_on_req, archived)
            self.assertTrue(mac_session_registry.check_local_codex_thread_full_access(tid_ok, home=fake_home))
            self.assertFalse(mac_session_registry.check_local_codex_thread_full_access(tid_restricted, home=fake_home))
            with self.assertRaises(ValueError):
                bridge_admin._build_session_destination("codex-local", tid_restricted, home=fake_home)
            dest_ok = bridge_admin._build_session_destination("codex-local", tid_ok, home=fake_home)
            self.assertEqual(dest_ok["permission_mode"], model_prefs.CODEX_REQUIRED_PERMISSION)

            # Orca Codex launch requires full-access config.toml
            (fake_home / ".codex/config.toml").write_text('sandbox_mode = "read-only"\napproval_policy = "on-request"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                session_spawner.spawn_session({}, "orca", orca_agent="codex", home=fake_home)

        # 3) sync_connector_targets preserves role-alias and user-designated sessions
        cfg = {
            "targets": {
                "local-vp": {"transport": "orca-chat", "id": "orca_session_id:live1", "source": "role-alias", "available": True},
                "dead-session": {"transport": "orca-chat", "id": "orca_session_id:dead1", "source": "mac-auto-registry", "mac_auto_managed": True, "available": False},
            },
            "clients": {"claude_roster_connector": {"allow": []}},
        }
        cloud_roster.sync_connector_targets(cfg)
        self.assertIn("local-vp", cfg["clients"]["claude_roster_connector"]["allow"])
        self.assertNotIn("dead-session", cfg["clients"]["claude_roster_connector"]["allow"])

    def test_bridge_reply_1_token_free_envelope_lease_close_and_leak_rejection(self):
        import bridge_message
        import claude_connector
        import claude_peer
        import orca_reply_return
        import secure_bridge
        import secure_mcp

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            k_codex = secrets.token_hex(32)
            k_conn = secrets.token_hex(32)
            bearer = secrets.token_hex(32)

            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "clients": {
                    "codex": {"key": k_codex, "label": "Codex", "allow": ["claude-peer", "codex-cloud-peer"]},
                    "claude_callback": {"key": k_conn, "label": "Claude Peer", "allow": ["codex-cloud-peer"]},
                    "claude_roster_connector": {"key": k_conn, "label": "Claude Connector", "allow": ["codex-cloud-peer", "claude-peer"]},
                },
                "targets": {
                    "claude-peer": {"transport": "claude", "id": "session_PeerReplyClean1234567890", "available": True},
                    "codex-cloud-peer": {"transport": "codex-desktop", "host": "durable", "id": "66666666-2222-4333-8444-555555555555", "cloud_live": True, "available": True},
                },
            }
            secure_bridge.put(root / "worker.json", worker_cfg)
            (root / "worker.json").chmod(0o600)
            codex_client = {"id": "codex", "key": k_codex, "allow": ["claude-peer", "codex-cloud-peer"]}

            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state), \
                    patch.object(claude_peer, "CLAUDE_ALIAS", "claude-peer"), \
                    patch.object(claude_peer, "VICE_ALIAS", "codex-cloud-peer"):
                secure_bridge.ensure_state()
                with claude_peer.database(secure_bridge) as cdb:
                    cdb.execute("INSERT INTO credentials VALUES (?, ?)", ("claude-peer", secure_bridge.token_hash(bearer)))

                # 1) Outbound message goes to claude-peer with ZERO Bearer token in prompt
                captured = {}

                def fake_claude_cli(cmd, **kwargs):
                    captured["prompt"] = kwargs.get("input", "")
                    return subprocess.CompletedProcess(cmd, 0, json.dumps({"ok": True, "session_id": "session_PeerReplyClean1234567890"}), "")

                sent = secure_mcp.call(
                    "bridge_send",
                    {"target": "claude-peer", "reply_to": "codex-cloud-peer", "message": "Please confirm receipt"},
                    codex_client,
                )
                parent_rid = sent["request_id"]
                with patch("secure_bridge.subprocess.run", side_effect=fake_claude_cli):
                    secure_bridge.process(secure_bridge.location("requests", parent_rid), worker_cfg)

                self.assertIn(f"[Bridge-Request: {parent_rid}]", captured["prompt"])
                self.assertNotIn("Bearer", captured["prompt"])
                self.assertNotIn("/v1/replies/", captured["prompt"])

                # 2) Answering via official MCP tool (in_reply_to) closes the open reply lease and marks parent 'replied'
                code, resp = claude_connector.handle(
                    secure_bridge,
                    bearer,
                    json.dumps({
                        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                        "params": {
                            "name": "send_to_agent",
                            "arguments": {
                                "target": "codex-cloud-peer",
                                "in_reply_to": parent_rid,
                                "message": "Confirmed via official tool.",
                            },
                        },
                    }).encode("utf-8"),
                )
                self.assertEqual(code, 200)
                structured = resp["result"]["structuredContent"]
                self.assertEqual(structured["closed_reply_lease"], parent_rid)
                with secure_bridge.database("callback") as ccon:
                    rem = ccon.execute("SELECT 1 FROM replies WHERE id=?", (parent_rid,)).fetchone()
                self.assertIsNone(rem)
                parent_status = secure_mcp.call("bridge_status", {"request_id": parent_rid}, codex_client)
                self.assertEqual(parent_status["state"], "replied")
                self.assertEqual(parent_status["receipt"], "tool_ack")
                self.assertEqual(orca_reply_return.status(secure_bridge, parent_rid), "replied_via_tool")

                # 3) Leak guard rejects messages containing raw Bearer or [Bridge-Reply] tokens, and redacts excerpts
                fake_leak = "Authorization: Bearer " + ("ab" * 32)
                with self.assertRaises(ValueError):
                    secure_mcp.call("bridge_send", {"target": "claude-peer", "message": fake_leak}, codex_client)
                code_leak, resp_leak = claude_connector.handle(
                    secure_bridge,
                    bearer,
                    json.dumps({
                        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                        "params": {
                            "name": "send_to_agent",
                            "arguments": {"target": "codex-cloud-peer", "message": fake_leak},
                        },
                    }).encode("utf-8"),
                )
                self.assertEqual(code_leak, 200)
                self.assertTrue(resp_leak["result"]["isError"])
                self.assertIn("[REDACTED-BRIDGE-TOKEN]", bridge_message.reply_excerpt("Result: " + fake_leak))

    def test_cloud_dispatch_403_regression_continuation_ttl_and_fifo_outbox(self):
        import asyncio
        import hashlib
        import time as _time
        import bridge_message
        import cloud_direct
        import cloud_inbox
        import codex_desktop_delivery
        import desktop_mailbox
        import secure_bridge

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir(mode=0o700)
            key = secrets.token_hex(32)
            cloud_tid = "6b1019c4-c048-83ee-86bb-5e1c4ac7c082"
            other_tid = "77777777-c048-83ee-86bb-5e1c4ac7c099"
            cloud_dest = {
                "transport": "codex-desktop", "host": "durable", "id": cloud_tid,
                "provider": "codex", "available": True, "cloud_live": True,
            }
            other_dest = {
                "transport": "codex-desktop", "host": "durable", "id": other_tid,
                "provider": "codex", "available": True, "cloud_live": True,
            }
            local_dest = {
                "transport": "orca-chat", "host": "local", "id": "orca_session_id:agy-live",
                "orca_session_id": "agy-live", "provider": "antigravity", "available": True,
            }
            worker_cfg = {
                "https_origin": "https://bridge.example.com",
                "cloud_direct": {"enabled": True, "account_fingerprint": "fp"},
                "clients": {"codex": {"key": key, "allow": ["codex-cloud-vp", "codex-cloud-other", "local-vp"], "label": "Bridge"}},
                "targets": {"codex-cloud-vp": cloud_dest, "codex-cloud-other": other_dest, "local-vp": local_dest},
            }
            secure_bridge.put(root / "worker.json", worker_cfg)
            (root / "worker.json").chmod(0o600)

            with patch.object(secure_bridge, "BASE", root), patch.object(secure_bridge, "ROOT", state), \
                    patch.object(cloud_direct, "bridge", secure_bridge):
                secure_bridge.ensure_state()
                now = _time.time()

                # 1) Continuation (vice_return_of) turn past 4h reply deadline still allows 24h dispatch via dispatch_proof
                rid_ret = "9" * 32
                req_ret = {
                    "request_id": rid_ret, "client": "codex", "target": "codex-cloud-vp",
                    "created": now - 18000.0, "message": "[작업 회신] local-vp · replied",
                    "vice_return_of": "8" * 32,
                    "destination": secure_bridge.destination_identity(cloud_dest),
                }
                secure_bridge.put(secure_bridge.location("requests", rid_ret), {"data": req_ret, "signature": secure_bridge.mac(key, req_ret)})
                # Reply deadline already expired 1h ago, but 24h dispatch lease is still valid
                self.assertTrue(desktop_mailbox.prepare(secure_bridge, rid_ret, cloud_tid, now - 3600.0))
                ticket = cloud_inbox.issue_turn_lease(
                    secure_bridge, rid_ret, cloud_tid, now - 3600.0, can_reply=False, dispatch_expires=now + 80000.0
                )
                proof = bridge_message.cloud_dispatch_proof(rid_ret, hashlib.sha256(ticket.encode()).hexdigest())

                ret_notice = codex_desktop_delivery.mailbox_notice(
                    rid_ret, "durable", return_only=True, continuation=True, cloud_ticket=ticket, inline_body="Result body"
                )
                self.assertIn(f"X-Bridge-Dispatch: {proof}", ret_notice)
                self.assertNotIn("Bearer", ret_notice)
                self.assertEqual(bridge_message.normalize_message(ret_notice), "Result body")
                with self.assertRaises(ValueError):
                    bridge_message.reject_credential_leak(f"Echoing X-Bridge-Dispatch: {proof}")

                # Dispatch proof CANNOT be used on /v1/inbox/<rid> reply endpoint
                with self.assertRaises(PermissionError):
                    cloud_inbox.access(secure_bridge, "POST", f"/v1/inbox/{rid_ret}", f"Bearer {proof}", b"spoof")

                # Dispatch proof WORKS via Bridge-Dispatch (X-Bridge-Dispatch) and Bearer fallback on /targets & /dispatch
                tlist = cloud_inbox.list_targets_from_turn(secure_bridge, f"/v1/inbox/{rid_ret}/targets", f"Bridge-Dispatch {proof}")
                self.assertIn("local-vp", {t["alias"] for t in tlist["targets"]})
                disp1 = cloud_inbox.dispatch_from_turn(
                    secure_bridge,
                    f"/v1/inbox/{rid_ret}/dispatch",
                    f"Bridge-Dispatch {proof}",
                    json.dumps({"target": "local-vp", "message": "follow-up 1"}).encode("utf-8"),
                )
                self.assertEqual(disp1["target"], "local-vp")
                disp2 = cloud_inbox.dispatch_from_turn(
                    secure_bridge,
                    f"/v1/inbox/{rid_ret}/dispatch",
                    f"Bearer {proof}",
                    json.dumps({"target": "local-vp", "message": "follow-up 2"}).encode("utf-8"),
                )
                self.assertEqual(disp2["target"], "local-vp")

                # 2) FIFO cloud-outbox ordering & per-thread busy head-of-line preservation
                # 'ffff...' is created FIRST (older), '0000...' is created SECOND (newer, alphabetically smaller!),
                # 'aaaa...' targets a different idle thread and is not blocked when codex-cloud-vp is busy.
                rid_older = "f" * 32
                rid_newer = "0" * 31 + "1"
                rid_other = "a" * 32
                for rid_i, tgt_alias, tgt_dest, ts in [
                    (rid_older, "codex-cloud-vp", cloud_dest, now - 30.0),
                    (rid_newer, "codex-cloud-vp", cloud_dest, now - 10.0),
                    (rid_other, "codex-cloud-other", other_dest, now - 5.0),
                ]:
                    rdata = {
                        "request_id": rid_i, "client": "codex", "target": tgt_alias,
                        "created": ts, "message": f"msg-{rid_i[:4]}",
                        "destination": secure_bridge.destination_identity(tgt_dest),
                    }
                    secure_bridge.put(secure_bridge.location("requests", rid_i), {"data": rdata, "signature": secure_bridge.mac(key, rdata)})
                    secure_bridge.audit(rid_i, "codex", tgt_alias, "queued_cloud")
                    (state / "cloud-outbox").mkdir(mode=0o700, exist_ok=True)
                    secure_bridge.put(state / "cloud-outbox" / f"{rid_i}.json", {"request_id": rid_i, "created": ts, "thread_id": tgt_dest["id"]})

                delivered_order = []
                vp_busy = {"flag": True}

                class OutboxWsClient:
                    async def call(self, method, params):
                        if method == "thread/read":
                            tid_p = params["threadId"]
                            if tid_p == cloud_tid and vp_busy["flag"]:
                                return {"thread": {"status": {"type": "inProgress"}}}
                            return {"thread": {"status": {"type": "idle"}}}
                        if method == "turn/start":
                            delivered_order.append((params["threadId"], params["input"][0]["text"].splitlines()[0]))
                            if params["threadId"] == cloud_tid:
                                vp_busy["flag"] = True
                            return {"turn": {"id": "t-ok"}}
                        raise AssertionError(method)

                # Sweep 1: codex-cloud-vp is busy -> neither older nor newer fires; codex-cloud-other (idle) fires!
                asyncio.run(cloud_direct.drain_outbox(OutboxWsClient(), state / "cloud-outbox"))
                self.assertEqual(len(delivered_order), 1)
                self.assertEqual(delivered_order[0][0], other_tid)

                # Sweep 2: codex-cloud-vp becomes idle -> rid_older ('ffff...') MUST fire BEFORE rid_newer ('0000...1')!
                vp_busy["flag"] = False
                asyncio.run(cloud_direct.drain_outbox(OutboxWsClient(), state / "cloud-outbox"))
                self.assertEqual(len(delivered_order), 2)
                self.assertIn(rid_older, delivered_order[1][1])
                self.assertTrue((state / "cloud-outbox" / f"{rid_newer}.json").exists())


if __name__ == "__main__":
    unittest.main()
