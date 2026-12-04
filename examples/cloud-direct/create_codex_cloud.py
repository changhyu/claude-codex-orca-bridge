#!/usr/bin/env python3
"""Optional helper to create a Codex Cloud thread via wss://codex-cloud-backend.chatgpt.com/.

Requires `websockets` (e.g., inside an optional virtualenv) and an active ChatGPT login in ~/.codex/auth.json.
"""

import argparse
import asyncio
import base64
import json
import os
import pathlib
import time
import uuid

URL = "wss://codex-cloud-backend.chatgpt.com/"


def load_codex_headers():
    auth_path = pathlib.Path(os.environ.get("CODEX_HOME", pathlib.Path.home() / ".codex")) / "auth.json"
    data = json.loads(auth_path.read_text(encoding="utf-8"))
    if data.get("auth_mode") != "chatgpt":
        raise PermissionError("ChatGPT login required in ~/.codex/auth.json")
    tokens = data["tokens"]
    token = tokens["access_token"]
    account = tokens["account_id"]
    claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==="))
    if claims.get("exp", 0) < time.time() + 30:
        raise PermissionError("Codex login token expired; run `codex cloud list --limit 1` to refresh.")
    return {"Authorization": f"Bearer {token}", "ChatGPT-Account-Id": account, "X-OpenAI-Product-Sku": "codex"}


async def create_thread(title, prompt, cwd, *, model=None, effort="medium"):
    from websockets.asyncio.client import connect

    headers = load_codex_headers()
    async with connect(URL, additional_headers=headers, open_timeout=15) as ws:
        seq = 0

        async def call(method, params):
            nonlocal seq
            seq += 1
            rid = seq
            await ws.send(json.dumps({"id": rid, "method": method, "params": params}))
            while True:
                item = json.loads(await asyncio.wait_for(ws.recv(), 45))
                if item.get("id") == rid:
                    if "error" in item:
                        raise RuntimeError(item["error"])
                    return item.get("result", {})

        await call("initialize", {"clientInfo": {"name": "claude_codex_orca_bridge", "version": "1.0.0"}, "capabilities": {"experimentalApi": True}})
        await ws.send(json.dumps({"method": "initialized"}))
        start_params = {"cwd": cwd, "ephemeral": False}
        if model:
            start_params["model"] = model
        if effort:
            start_params["config"] = {"model_reasoning_effort": effort}
        res = await call("thread/start", start_params)
        tid = res["thread"]["id"]
        if title:
            await call("thread/name/set", {"threadId": tid, "name": title})
        if prompt:
            turn_params = {
                "threadId": tid,
                "clientUserMessageId": str(uuid.uuid4()),
                "input": [{"type": "text", "text": prompt, "text_elements": []}],
            }
            if model:
                turn_params["model"] = model
            if effort:
                turn_params["effort"] = effort
            await call("turn/start", turn_params)
        return tid


def main():
    p = argparse.ArgumentParser(description="Create a Codex Cloud thread via Codex Cloud WebSocket.")
    p.add_argument("--title", default="Codex Cloud Session")
    p.add_argument("--prompt", default="")
    p.add_argument("--cwd", default="/workspace")
    p.add_argument("--model", default=None)
    p.add_argument("--effort", default="medium")
    args = p.parse_args()
    tid = asyncio.run(create_thread(args.title, args.prompt, args.cwd, model=args.model, effort=args.effort))
    print(json.dumps({"thread_id": tid, "title": args.title, "effective_model": args.model, "effective_effort": args.effort}, ensure_ascii=False))


if __name__ == "__main__":
    main()
