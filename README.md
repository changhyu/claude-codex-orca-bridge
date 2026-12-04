# claude-codex-orca-bridge

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero%20Stdlib-brightgreen.svg)](#english-overview)
[![Protocol: MCP](https://img.shields.io/badge/Protocol-MCP%202025--11--25-orange.svg)](#english-overview)

**[English](#english-overview) · [한국어 가이드](#한국어-가이드)**

---

## English Overview

**Zero-dependency, HMAC-signed async bridge between cloud coding sessions (Claude Code Cloud, Codex Cloud) and local multi-agent workspaces (Orca IDE terminals, local CLI agents).**

Cloud AI coding sessions and local multi-agent terminals operate in separate sandboxes. Moving tasks, review results, or build artifacts between them usually means manual copy-pasting across browser tabs or running brittle polling loops.

`claude-codex-orca-bridge` connects them over **Model Context Protocol (MCP)** and **one-time expiring HTTPS callbacks** using only the Python 3.10+ standard library:

- **Zero External Runtime Dependencies**: Pure Python standard library core so you can audit every line before connecting cloud and local environments. *(Optional: `cryptography` is only used if you enable Ed25519 Cloud Inbox verification.)*
- **Per-Client HMAC-SHA256 Signed Queue**: Every queued request and result is signed with a dedicated 256-bit client key (`0600` file mode enforced) and verified fail-closed.
- **Dedicated Callback HTTPS Origin (`127.0.0.1:8766`)**:
  - Receives plain-text replies via single-use expiring tokens (stored only as SHA-256 hashes in SQLite).
  - Exposes a Remote MCP connector (`/mcp/claude`) so authorized Claude Cloud sessions can discover allowed local/cloud peers and dispatch tasks.
- **Integrity-Checked File Bundles**: Transfer up to 5 attachments (5 MiB combined) in either direction (`/v1/files/...`, `/v1/return-files/...`) with SHA-256 verification and 4-hour expiry.
- **Direct Local Desktop App Integration (Zero Browser / Zero Busy-Polling)**:
  - **Claude.app (`claude-app`)**: Scans `~/Library/Application Support/Claude/claude-code-sessions/**/local_*.json` directly and resumes via `claude -p --resume <id>` with direct stdout reply capture and immediate `kqueue` wakeup.
  - **Codex (`codex-desktop`)**: Scans `~/.codex/state_*.sqlite`, registers local stdio MCP (`codex mcp add`), and delivers via `codex queue --resume` with automatic fallback to `codex exec resume`.
  - **Gemini / Antigravity (`gemini-app`)**: Scans `~/.gemini/antigravity-cli/conversation_summaries.db` (read-only) and resumes via `agy --resume <id> --print ...` with direct stdout reply capture.
  - **Ephemeral Auto-Close Sessions (`ephemeral-*` & `run-once`)**: Send one-shot tasks to `ephemeral-claude`, `ephemeral-codex`, `ephemeral-gemini`, or `ephemeral-orca` (or `bridge-ctl run-once <provider> "<prompt>"`) — spawns a fresh local worker, returns the reply, and automatically closes/cleans up the session and tab on completion.
  - **Lightweight Controller (`scripts/bridge-ctl`)**: Toggle between local-only single-worker mode (`bridge-ctl on`, 0 ports/tunnels/browsers) and full cloud bidirectional mode (`bridge-ctl on --cloud`: `worker` + `callback` + `tunnel` + `cloud-direct`).
- **Process-Incarnation Pinned Orca Routing**: Verifies both terminal `handle` and process `incarnationId` so messages are never misrouted if a terminal restarts.

### Quickstart (English)

**One-command local setup (macOS / Linux — auto-configures `0600` keys, LaunchAgents, `bridge-ctl`, MCP, and unified agent skills for Claude / Codex / Gemini):**

```bash
git clone https://github.com/changhyu/claude-codex-orca-bridge.git
cd claude-codex-orca-bridge
./scripts/install.sh --project /path/to/your/project --start
# To also enable bidirectional Claude/Codex Cloud mode later:
bridge-ctl on --cloud
# Clean uninstall (preserves worker.json keys):
./scripts/install.sh --uninstall
```

Or configure manually step-by-step:

```bash
# 1. List eligible local Orca agent terminals (optional)
python3 src/secure_bridge.py list-orca

# 2. Generate initial 0600-mode worker.json & client.json with unique 256-bit keys
python3 src/secure_bridge.py configure \
  --origin https://bridge.example.com \
  --claude session_YourClaudeCloudSessionId \
  --workspace-agent \
  --claude-connector

# 3. Start the local callback HTTP server (expose via Cloudflare Tunnel / reverse proxy)
BRIDGE_CALLBACK_ORIGIN=https://bridge.example.com \
  python3 src/secure_bridge.py callback --port 8766

# 4. Start the signed queue worker (uses macOS kqueue wakeup, zero busy-polling)
BRIDGE_CALLBACK_ORIGIN=https://bridge.example.com \
BRIDGE_PROJECT_DIR=/path/to/your/project \
  python3 src/secure_bridge.py worker src/worker.json
```

Add `src/agent_mesh_mcp.py` or `src/secure_mcp.py` to your MCP config (see [examples/mcp-config.example.json](examples/mcp-config.example.json)) to unlock `bridge_list`, `bridge_send` (including `no_reply: true` for token-free one-way notifications), `bridge_status`, `bridge_wait_for_reply`, `bridge_receive_files`, and `bridge_manage` (`add_claude`, `rebind_claude`, `rename`, `sync_orca`).

---

## 한국어 가이드

**Claude Cloud · Codex · Orca · Antigravity 세션 간 서명 기반 비동기 브릿지 (Zero-Dependency Python 3)**

클라우드 AI 코딩 세션(Claude Code on the Web, Codex Cloud)과 로컬 멀티에이전트 워크스페이스(Orca 터미널, 로컬 CLI 에이전트) 사이에서 **폴링 루프 없이 안전하게 작업을 위임·회신·첨부 전달**하기 위한 경량 브릿지입니다.

---

## 주요 특징

- **순수 Python 표준 라이브러리**: 외부 필수 패키지 없이 Python 3.10+ 표준 라이브러리만으로 동작합니다. *(선택 사항: Ed25519 Cloud Inbox 서명 검증을 사용할 때만 `cryptography` 필요)*
- **클라이언트별 HMAC-SHA256 서명 큐**: 모든 요청과 결과는 클라이언트 고유 256-bit 키(`0600` 권한 강제)로 서명·검증되며, 위변조·재전송·심볼릭 링크 우회를 거부합니다(Fail-Closed).
- **분리된 콜백 전용 HTTPS 오리진 (`127.0.0.1:8766`)**:
  - 요청당 일회성 만료 토큰(SHA-256 해시만 DB 저장)으로 응답을 수신합니다.
  - Claude Remote MCP 커넥터(`/mcp/claude`)를 통해 클라우드 세션이 승인된 로컬/클라우드 에이전트 목록 조회 및 메시지 발송을 수행할 수 있습니다.
- **양방향 파일 번들 전송**: 최대 5개(합계 5 MiB) 첨부 파일 다운로드 및 작업 결과 파일 업로드(`/v1/files/...`, `/v1/return-files/...`)를 SHA-256 무결성 검증과 함께 지원합니다.
- **3대 로컬 앱 직결 연동 (브라우저·폴링 0개)**:
  - **Claude.app (`claude-app`)**: 로컬 세션 JSON 직접 스캔 → `claude -p --resume <id>` stdout 직결 회신 수집 + `kqueue` 즉시 깨우기.
  - **Codex (`codex-desktop`)**: `~/.codex/state_*.sqlite` 직접 스캔 + 로컬 stdio MCP (`codex mcp add`) + `codex queue --resume` (실패 시 `codex exec resume` 자동 fallback).
  - **Gemini / Antigravity (`gemini-app`)**: `~/.gemini/antigravity-cli/conversation_summaries.db` 읽기 전용 스캔 → `agy --resume <id> --print ...` stdout 직결 회신 수집.
  - **일회용 자동종료 임시 세션 (`ephemeral-*` & `run-once`)**: 사전 세션 등록 없이 `ephemeral-claude`, `ephemeral-codex`, `ephemeral-gemini`, `ephemeral-orca` 별칭(또는 `bridge-ctl run-once`)으로 작업을 보내면 즉석에서 임시 세션을 띄워 결과만 회수한 뒤 **완료 즉시 프로세스 종료·임시 대화 삭제·Orca 탭 닫기**까지 자동 수행합니다.
  - **초경량 통합 제어기 (`scripts/bridge-ctl`)**: 로컬 전용 단일 워커 모드(`bridge-ctl on`, 포트·터널·브라우저 0개)와 클라우드 양방향 모드(`bridge-ctl on --cloud`: `worker` + `callback` + `tunnel` + `cloud-direct`)를 한 명령으로 전환합니다.
- **Orca 터미널 프로세스 Incarnation 고정**: 로컬 및 페어링된 Orca 에이전트 터미널의 `handle`과 `incarnationId`를 함께 검증하여, 터미널 재시작 시 다른 세션으로 오배송되는 문제를 차단합니다.

---

## 아키텍처 개요

```mermaid
flowchart LR
    subgraph Cloud["Cloud Sessions"]
        CC["Claude Code Cloud"]
        CX["Codex Cloud"]
    end

    subgraph Tunnel["HTTPS Callback Origin"]
        CF["Cloudflare Tunnel / Reverse Proxy"]
    end

    subgraph LocalMac["Local Host (macOS / Linux)"]
        CB["Callback HTTP Server (127.0.0.1:8766)"]
        Q[("Signed Queue & SQLite State (0700)")]
        WK["Bridge Worker (kqueue wakeup)"]
        MCP["Stdio MCP Servers (secure_mcp / agent_mesh_mcp)"]
        ORCA["Orca Multi-Agent Terminals"]
    end

    CC -- "Remote MCP (/mcp/claude) & Reply POST (/v1/replies/:id)" --> CF
    CX -- "Inbox GET/POST (/v1/inbox/:id)" --> CF
    CF --> CB
    CB <--> Q
    MCP <--> Q
    Q <--> WK
    WK -- "claude -p --cloud" --> CC
    WK -- "orca terminal send" --> ORCA
    ORCA -- "MCP bridge_send / secure_bridge.py read|reply" --> MCP
```

---

## 디렉터리 구조

```text
.
├── LICENSE                        # MIT License
├── README.md                      # 설치·보안·연동 가이드
├── .env.example                   # 환경변수 템플릿
├── examples/
│   ├── worker.example.json        # 워커 라우팅·클라이언트 정책 예시 (실사용 시 0600 권한)
│   ├── client.example.json        # 단일 관리자 MCP 클라이언트 설정 예시
│   ├── agent-client.example.json  # 로컬 워크스페이스 에이전트 공용 MCP 설정 예시
│   └── mcp-config.example.json    # Claude Desktop / Codex / Antigravity MCP 등록 예시
├── scripts/
│   ├── install.sh                 # 원커맨드 설치·제거기 (0600 키·LaunchAgents·4대 앱 MCP·통합 스킬 자동 등록)
│   └── bridge-ctl                 # 초경량 로컬/클라우드 전환 제어기 (on / on --cloud / off / sync / status)
├── skills/
│   └── agent-bridge/              # Claude · Codex · Gemini · Orca 공용 에이전트 스킬 (SKILL.md + openai.yaml)
├── src/
│   ├── secure_bridge.py           # 메인 CLI (configure, worker, callback, list-orca, read, reply)
│   ├── ephemeral_runner.py        # 4대 플랫폼 일회용 실행·자동 종료·자동 정리 (ephemeral-*)
│   ├── mac_session_registry.py    # 브라우저 없는 디스크 직접 스캔 (Claude.app / Codex / Gemini·agy / Orca)
│   ├── codex_queue_delivery.py    # Codex queue --resume 배달 + exec resume 로컬 CLI fallback
│   ├── cloud_direct.py            # OpenAI Codex Cloud WebSocket 직결 클라이언트 (브라우저 0개)
│   ├── secure_mcp.py              # 단일 클라이언트용 Stdio MCP 서버
│   ├── agent_mesh_mcp.py          # 로컬 앱(Claude/Gemini/ChatGPT) 공용 Stdio MCP 서버 (libproc 검증)
│   ├── claude_connector.py        # Claude Remote MCP 엔드포인트 핸들러 (/mcp/claude)
│   ├── claude_peer.py             # Claude 피어 등록·발송·회신 관리
│   ├── orca_bridge.py             # Orca CLI 터미널 제어 어댑터
│   ├── orca_reply_return.py       # 비동기 완료 회신(역콜백) 라우터
│   ├── bridge_files.py            # 발신 첨부 파일 스테이징 및 단기 HTTPS 다운로드
│   ├── bridge_return_files.py     # 수신 에이전트 결과 파일 업로드 및 회수
│   ├── bridge_settings.py         # 환경변수 기반 중앙 설정 모듈
│   └── ...                        # 로스터 동기화·워치독·Codex 데스크톱 실험적 IPC 모듈
└── tests/
    └── test_bridge_smoke.py       # 서명·큐·MCP·첨부파일·민감정보 무결성 자동 검증 테스트
```

---

## 빠른 시작 (Quickstart)

### 0. 원커맨드 설치 (권장)

저장소를 받은 뒤 한 줄만 실행하면 `0600` 서명 키 생성, `LaunchAgents` 등록(`RunAtLoad=false`), `~/.local/bin/bridge-ctl` 설치, 설치된 앱(Claude.app · Claude CLI · Codex · Gemini/`agy`) MCP 자동 병합 및 **공용 브릿지 에이전트 스킬(`~/.agents/skills/`, `~/.claude/skills/`, `~/.codex/skills/`, `~/.gemini/config/skills/`) 자동 배포**까지 한 번에 끝납니다(기존 설정 보존, 멱등 실행):

```bash
git clone https://github.com/changhyu/claude-codex-orca-bridge.git
cd claude-codex-orca-bridge
./scripts/install.sh --project /path/to/your/project --start

# 클라우드 양방향까지 켤 때 (worker + callback + tunnel + cloud-direct, 브라우저 0개)
bridge-ctl on --cloud

# 깔끔하게 제거할 때 (기존 키 파일 worker.json은 안전하게 보존)
./scripts/install.sh --uninstall
```

### 1. 수동 초기 설정 생성 (`0600` 권한 자동 적용)

콜백 수신용 HTTPS 도메인(예: Cloudflare Tunnel로 `http://127.0.0.1:8766`에 연결된 도메인)과 연결할 Claude Cloud 세션 또는 Orca 터미널 핸들을 지정해 초기 설정(`src/worker.json`, `src/client.json`)을 생성합니다.

```bash
# 연결 가능한 로컬 Orca 에이전트 터미널 확인
python3 src/secure_bridge.py list-orca

# 초기 설정 파일 생성 (worker.json, client.json — 모드 0600)
python3 src/secure_bridge.py configure --origin https://bridge.example.com --claude session_YourClaudeCloudSessionId
```

기본 설정은 `codex` 클라이언트와 `claude-peer` 수신처를 만듭니다. 로컬 워크스페이스 MCP도 쓸 때는 첫 실행에 `--workspace-agent`를 추가하세요. Claude Remote MCP를 사용할 때는 `--claude-connector`를 함께 지정하세요. 필요한 클라이언트마다 독립된 난수 키가 생성되며, 커넥터의 초기 발송 허용 목록은 비어 있습니다. JSON 예제의 키는 형식을 보여 주는 자리표시자입니다.

기존 설치는 설정 파일을 유지합니다. 기존 Claude 별칭이 `claude`라면 워커와 콜백 서비스에 `BRIDGE_CLAUDE_PEER_ALIAS=claude`를 지정하세요. 기존 예제의 반복 숫자 키를 사용했다면 서비스를 중지하고 클라이언트별로 서로 다른 32바이트 난수 키를 만든 뒤 `worker.json`과 해당 클라이언트 파일의 키를 일치시키세요.

### 2. 콜백 서버 및 워커 실행

두 프로세스를 각각 백그라운드 서비스(`launchd` / `systemd` / `tmux`)로 실행합니다:

```bash
# 1) 로컬 콜백 HTTP 서버 (127.0.0.1:8766 바인딩 전용 — 외부 노출은 반드시 HTTPS 터널/리버스 프록시 사용)
BRIDGE_CALLBACK_ORIGIN=https://bridge.example.com   python3 src/secure_bridge.py callback --port 8766

# 2) 서명 큐 디스패치 워커
BRIDGE_CALLBACK_ORIGIN=https://bridge.example.com BRIDGE_PROJECT_DIR=/path/to/your/project   python3 src/secure_bridge.py worker src/worker.json
```

### 3. Cloudflare Tunnel 연결 예시

`127.0.0.1:8766`을 외부 HTTPS 오리진으로 안전하게 연결합니다:

```yaml
tunnel: <YOUR_TUNNEL_UUID>
credentials-file: /path/to/credentials.json
ingress:
  - hostname: bridge.example.com
    service: http://127.0.0.1:8766
  - service: http_status:404
```

### 4. MCP 클라이언트 등록 (Codex / Claude Code / Antigravity)

[examples/mcp-config.example.json](examples/mcp-config.example.json)을 참고하여 에이전트의 MCP 설정에 추가하면 다음 도구들을 즉시 사용할 수 있습니다:
- `bridge_list`: 전송 가능한 에이전트 별칭(alias) 및 전송 수단 목록 조회
- `bridge_send`: 대상 에이전트에 메시지(및 선택적 `attachments`, `receive_files`, `reply_to`, 단방향 공지용 `no_reply`) 전송
- `bridge_manage`: 로컬 대상 등록·동기화·세션 교체(`rebind_claude`)·표시 이름 변경(`rename`)
- `bridge_status` / `bridge_wait_for_reply`: 전달·응답 상태 조회
- `bridge_receive_files`: 원격 에이전트가 업로드한 결과 파일 회수

### 4-1. 3대 로컬 앱 직결 제어 (`scripts/bridge-ctl`)

브라우저 폴링 데몬 없이 로컬 3대 앱(`Claude.app` · `Codex` · `Gemini/agy`)과 클라우드 양방향 세션을 필요에 따라 전환할 수 있습니다:

```bash
# 로컬 3대 앱 직결 전용 (worker 단일 프로세스, 포트·터널·브라우저 0개)
./scripts/bridge-ctl on

# 로컬 3대 앱 + Claude/Codex 클라우드 양방향 (worker + callback + tunnel + cloud-direct, 브라우저 0개)
./scripts/bridge-ctl on --cloud

# 디스크 세션 목록 1회 동기화 / 상태 확인 / 전체 중지
./scripts/bridge-ctl sync
./scripts/bridge-ctl status
./scripts/bridge-ctl off

# 4대 플랫폼(Claude · Codex · Gemini · Orca) 세션 조회·추가·이름변경·제거·Orca 채팅 생성
./scripts/bridge-ctl list [filter]
./scripts/bridge-ctl add <alias> <claude|claude-app|gemini-app|codex-local|codex-cloud|orca-chat> <id> [display_name] [cwd]
./scripts/bridge-ctl rename <alias> <new_name>
./scripts/bridge-ctl remove <alias>
./scripts/bridge-ctl launch-orca <antigravity|claude|codex> [worktree] [prompt]

# 일회용 임시 세션 실행 후 완료 즉시 자동 종료·삭제 (MCP에서도 target: ephemeral-claude|codex|gemini|orca 사용 가능)
./scripts/bridge-ctl run-once <claude|codex|gemini|orca> "<작업 지시>" [cwd]
```

Codex CLI 로컬 stdio MCP 등록 예시:

```bash
codex mcp add agent-bridge -- python3 -B /absolute/path/to/claude-codex-orca-bridge/src/agent_mesh_mcp.py
```

### 5. Claude Remote MCP 피어 등록 (선택)

1. `--claude-connector`로 초기화한 설정과 HTTPS 콜백을 사용합니다. 비밀번호 관리자에 커넥터 전용 비밀값을 보관하세요. 값은 암호학적으로 무작위인 **소문자 16진수 64자**여야 합니다. 아래 명령은 입력을 가린 채 비밀값 문자열의 SHA-256 지문을 출력합니다.

   ```bash
   python3 -c 'import getpass, hashlib; print(hashlib.sha256(getpass.getpass("Connector key: ").encode("ascii")).hexdigest())'
   ```

2. 로컬 `codex` MCP의 `bridge_send`로 `claude-peer`에 등록 요청을 보냅니다. 메시지 첫 줄을 정확히 `BRIDGE_CLAUDE_PEER_ENROLL_V1`로 쓰고 다음 줄부터 지문과 등록 지시를 적으세요. 수신 세션은 일반 회신 전에 요청 봉투의 일회용 Bearer로 `POST /v1/agents/claude-peer/enroll`을 호출합니다. JSON 본문은 `{"request_id":"<봉투의 요청 ID>","fingerprint":"<지문>"}`입니다. HTTP 201이 등록 성공입니다. 별칭을 바꾼 설치는 해당 별칭을 URL에 사용합니다.
3. 사용자 지정 헤더를 지원하는 Remote MCP 클라이언트에 `https://<콜백 도메인>/mcp/claude`를 등록하고, `x-api-key` 헤더에는 비밀번호 관리자에 저장한 원본 값을 지정하세요. `list_agents`로 실제 발송 허용 목록을 확인하세요. 워크스페이스 탐색을 함께 켜면 해당 프로젝트에서 발견된 Orca 에이전트도 목록에 추가됩니다.

### Codex Cloud 자동 탐색 범위

탐색할 환경 ID를 쉼표로 구분해 `BRIDGE_CODEX_ENVIRONMENTS`에 지정하세요. 빈 값은 클라우드 자동 탐색을 끕니다. 워커, 콜백, MCP 서버와 탐색 프로세스에 동일한 값을 적용하세요. 환경을 제외하거나 예전 버전에서 업그레이드할 때는 서비스를 중지하고 `worker.json`에서 해당 환경 또는 환경 ID가 기록되지 않은 `source: codex-bridge-environment` 대상을 제거하세요. 관련 별칭도 각 클라이언트의 `allow`에서 제거한 뒤 재시작하면 허용된 환경을 다시 탐색할 수 있습니다. 수동으로 등록한 수신처는 별도로 관리합니다.

### Codex Cloud / ChatGPT Web 선택적 어댑터 (`examples/`)

로컬 `Codex.app` IPC 소켓(`~/.codex/ipc/ipc.sock`)이 비활성 상태이거나 `/local/<thread_id>` 웹 스레드를 연결해야 할 때는 아래 선택적 예제를 사용할 수 있습니다(코어 stdlib 정책을 유지하기 위해 `examples/`에 분리되어 있습니다):
- [examples/chatgpt-web/chatgpt_web_bridge.mjs](examples/chatgpt-web/chatgpt_web_bridge.mjs): `ego-browser` 기반 ChatGPT Web(`/c/<id>`) 및 Codex Cloud 웹(`/local/<id>`, `[data-turn-key]`) 통합 전달/회신 스크립트(`secure_bridge.py`에서 `chatgpt-web` 전송은 `callback.sqlite3` 미존재로 즉시 `reply_expired` 처리하지 않도록 지원).
- [examples/cloud-direct/create_codex_cloud.py](examples/cloud-direct/create_codex_cloud.py): `wss://codex-cloud-backend.chatgpt.com/`에 직접 스레드를 생성하는 선택적 헬퍼(별도 venv의 `websockets` 및 `~/.codex/auth.json` 로그인 필요).

### Codex 원격 Streamable HTTP MCP (`/mcp`, `/mcp/codex`)

`src/codex_connector.py`는 Codex 앱·CLI 및 원격 커스텀 MCP 커넥터용 Streamable HTTP MCP 엔드포인트(`/mcp` 및 `/mcp/codex`)를 제공합니다(`Authorization: Bearer <client.key>` 인증, `bridge_list`·`bridge_send`·`bridge_status`·`bridge_wait_for_reply`·`bridge_receive_files` 노출).

```bash
codex mcp add bridge --url https://<콜백 도메인>/mcp --bearer-token-env-var BRIDGE_CODEX_TOKEN
```

또한 `codex_outbound.py`는 `codex-bridge-environment`, `mac-auto-registry`, `user-designated` 소스의 `codex-desktop`(`host: "durable"`) Cloud 스레드에서 `브릿지 전송 <대상별칭>` 명령을 지원합니다.

---

## 보안 원칙 및 주의사항

1. **시크릿 파일 권한 (`0600`) 및 디렉터리 권한 (`0700`) 강제**:
   - `worker.json`, `client.json`, `agent-client.json`과 `state/` 디렉터리는 현재 OS 사용자 소유 및 `0600`/`0700` 권한이 아니면 실행을 즉시 거부합니다.
   - 실제 키·상태 파일은 `.gitignore`로 차단되어 있으며 절대 Git에 커밋하지 마세요.
2. **외부 텍스트는 데이터일 뿐 권한이 아님**:
   - 브릿지를 통해 전달되는 메시지와 첨부 파일은 항상 신뢰할 수 없는 외부 입력(`untrusted input`)으로 취급하도록 프롬프트 엔벨로프에 명시합니다.
3. **실험적 모듈 안내 (`Experimental`)**:
   - `codex_desktop_delivery.py`, `codex_turn_reply.py`, `codex_cloud_discovery.py`는 로컬 Codex Desktop 앱의 UNIX 도메인 소켓(`~/.codex/ipc/ipc.sock`)을 활용하는 실험적 어댑터로, 데스크톱 앱 내부 버전 변경에 따라 동작이 달라질 수 있습니다. 핵심 기능(Claude Remote MCP · CLI `--cloud` · HTTPS 콜백 · Orca 터미널 연동)은 이에 의존하지 않고 독립적으로 동작합니다.

---

## 테스트 실행

```bash
python3 -m unittest discover -s tests -v
```

공개 전 내부 식별자를 추가로 검사하려면 한 줄에 한 항목씩 담은 비공개 파일의 절대 경로를 `BRIDGE_PRIVATE_TERMS_FILE`로 지정해 같은 테스트를 실행하세요.

---

## 라이선스

[MIT License](LICENSE)
