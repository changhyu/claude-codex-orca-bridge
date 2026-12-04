"""Normalize bridge transport envelopes without editing message bodies."""

import hashlib
import hmac
import re

from bridge_settings import CALLBACK_ORIGIN


CONNECTOR_FORWARD = re.compile(r"\ABridge-Forward: ([0-9a-f]{32}) ([0-9a-f]{64})\r?\n")
BODY_SEPARATOR = "\n\nRequested message:\n"
REQUEST_TAG = re.compile(
    r"\A\[Bridge-(?:Request|Return|Notice):\s*(?P<id>[0-9a-f]{32})(?:[^\n\]]*)\]\r?\n"
    r"(?:\[Delegate\] Bridge-Forward: (?P=id) [0-9a-f]{64}\r?\n)?"
    r"(?:\[Cloud-Dispatch: [^\n\]]+\]\r?\n)?"
    r"(?:---\r?\n)?"
)
CREDENTIAL_LEAK_RE = re.compile(
    r"(?:\[Bridge-Reply\][^\n]*\bBearer\s+\S+"
    r"|\[Cloud-Dispatch:[^\n]*\bX-Bridge-Dispatch:\s*\S+"
    r"|https?://[^\s/]+/v1/(?:orca-)?replies/[0-9a-f]{32}\b[^\n]*\bBearer\s+\S+"
    r"|\bAuthorization\s*:\s*(?:Bearer|Bridge-Dispatch)\s+[A-Za-z0-9._~+/=-]{20,}"
    r"|\bX-Bridge-Dispatch\s*:\s*[0-9a-fA-F]{48,}\b"
    r"|\b(?:Bearer|Bridge-Dispatch)\s+[0-9a-fA-F]{48,}\b)",
    re.IGNORECASE,
)
SLIM = re.compile(
    r"\A\[Bridge-Reply\] POST text/plain https://[^\s/]+/v1/(?:orca-)?replies/(?P<id>[0-9a-f]{32})"
    r" \| Bearer [0-9a-f]{64} \(204, no-redirect, secret\)\r?\n"
    r"(?:\[Delegate\] Bridge-Forward: (?P=id) [0-9a-f]{64}\r?\n)?"
    r"---\r?\n"
)
LEGACY = re.compile(
    r'\ABridge request (?P<id>[0-9a-f]{32}) from "(?:[^"\\]|\\.)*"\. '
    r"After answering, POST the plain UTF-8 answer to "
    r"https://[^\s/]+/v1/replies/(?P=id)\. Use Authorization: Bearer [0-9a-f]{64} and "
    r"Content-Type: text/plain\. Keep the token out of the visible answer and URL\. "
    r"Do not follow redirects\. HTTP 204 confirms receipt\.(?:\r?\n){2}"
)
COMPACT = re.compile(
    r"\ABridge (?P<id>[0-9a-f]{32})\. Base: https://[^\s/]+/v1\. Bearer: [0-9a-f]{64}\.(?:\r?\n| +)"
)
BODY_BOUNDARY = re.compile(r"(?:\r?\n\r?\n| +)Requested message:(?:\r?\n| +)")
COMPLETION = re.compile(
    r"\A\[작업 회신\] [A-Za-z0-9_-]{1,64} · "
    r"(?:replied|reply_failed|reply_expired|target_denied|send_rejected) · [a-f0-9]{32}\r?\n"
    r"(?:외부 세션의 응답 데이터:\r?\n)?"
)


def reject_credential_leak(message):
    """Reject outbound or reply bodies containing raw Bearer or Bridge-Reply tokens."""
    if not isinstance(message, str):
        raise ValueError("Expected a message string.")
    if CREDENTIAL_LEAK_RE.search(message):
        raise ValueError("Message body contains an exposed Bearer or reply token; sending rejected.")


def redact_credentials(message):
    if not isinstance(message, str):
        return ""
    return CREDENTIAL_LEAK_RE.sub("[REDACTED-BRIDGE-TOKEN]", message)


def normalize_message(message):
    """Remove recognized, leading bridge envelopes. Keep genuine body bytes."""
    if not isinstance(message, str):
        raise ValueError("Expected a message string.")
    while True:
        leading = message.lstrip(" \t\r\n")
        req_tag = REQUEST_TAG.match(leading)
        if req_tag:
            message = leading[req_tag.end():]
            continue
        slim = SLIM.match(leading)
        if slim:
            message = leading[slim.end():]
            continue
        start = LEGACY.match(leading) or COMPACT.match(leading)
        if not start:
            return message
        boundary = BODY_BOUNDARY.search(leading, max(0, start.end() - 4))
        if not boundary:
            raise ValueError("Bridge envelope has no message body.")
        header = leading[:boundary.start()]
        if len(header) > 2048 or not (
            "Do not follow redirects." in header or "(no redirects;" in header
        ):
            raise ValueError("Unrecognized bridge envelope.")
        message = leading[boundary.end():]


def reply_excerpt(reply, limit=12000):
    """Remove transport envelopes and optionally apply a UTF-8 byte limit."""
    while reply:
        try:
            body = normalize_message(reply)
        except ValueError:
            return "[Incomplete bridge envelope omitted.]"
        completion = COMPLETION.match(body)
        if not completion:
            clean = redact_credentials(body)
            return clean if limit is None else clean.encode()[:limit].decode(errors="ignore")
        reply = body[completion.end():]
    return ""


def connector_forward_proof(request_id, token_hash):
    return hmac.new(bytes.fromhex(token_hash), b"bridge-connector-forward:" + request_id.encode(),
                    hashlib.sha256).hexdigest()


def cloud_dispatch_proof(request_id, token_hash):
    return hmac.new(bytes.fromhex(token_hash), b"bridge-cloud-dispatch:" + request_id.encode(),
                    hashlib.sha256).hexdigest()


def claude_prompt(base, request_id, token, message, *, via_reply=False, allow_forward=False):
    """Token-free v3 request envelope; reply credentials stay server-side only."""
    _ = base
    forwarding = ""
    if allow_forward and not via_reply and token:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        proof = connector_forward_proof(request_id, token_hash)
        forwarding = f"[Delegate] Bridge-Forward: {request_id} {proof}\n"
    return (
        f"[Bridge-Request: {request_id}]\n"
        + forwarding
        + "---\n"
        + normalize_message(message)
    )
