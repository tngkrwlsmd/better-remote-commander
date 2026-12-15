# BRC 시스템 구성

## 구성요소

| 구성요소 | 역할 |
| --- | --- |
| 에이전트 (`packages/agent`, brc-agent) | 관리 대상 기기에서 실행합니다. Desktop Commander(MIT) 기반 도구 코어와 외부 방향 WebSocket, 기기 등록, 로컬 연결 정보 저장 기능을 제공합니다. 상태 경로는 `BRC_HOME`(기본 ~/.brc)입니다. |
| 릴레이 (`packages/relay`, brc-relay) | Express와 MCP SDK를 사용해 인증, 기기 라우팅, 웹 관리를 처리합니다. |
| 공통 모듈 (`packages/shared`) | 두 프로그램이 사용하는 통신 규약과 자료형입니다. |
| 저장소 | Node.js의 node:sqlite를 사용합니다. 경로는 `BRC_DB`입니다. 단일 릴레이 운영에는 별도 DB 서버가 필요하지 않습니다. |

```mermaid
flowchart LR
    C["AI 클라이언트"] -->|HTTPS · OAuth Bearer · /mcp| R["릴레이: Express / MCP SDK"]
    A["에이전트"] -->|WSS /ws · 기기 토큰| R
    R -->|대상별 요청| A
    A -->|결과| R
    R <-->|등록·인증·감사| D[("SQLite")]
    A --> O["대상 기기의 운영체제"]
```

## 릴레이 경로

- `/mcp`: 인증된 MCP Streamable HTTP 요청.
- `/.well-known/*`, `/authorize`, `/token`, `/register`, `/revoke`: OAuth 2.0/2.1 호환 흐름, S256 PKCE, 동적 클라이언트 등록.
- `/device/start`, `/device/poll`, `/device/verify`, `/device/approve`: 기기 등록.
- `/auth/*`, `/`, `/admin`: 웹 로그인·동의·관리 화면.
- `/ws`: 기기 토큰으로 인증하는 에이전트 연결.

## 명령 및 등록 흐름

```mermaid
sequenceDiagram
    participant A as 에이전트
    participant R as 릴레이
    participant U as 사용자
    participant C as AI 클라이언트
    A->>R: HTTPS POST /device/start
    R-->>A: 등록 코드
    U->>R: 로그인 후 등록 승인
    A->>R: HTTPS POST /device/poll
    R-->>A: 기기 토큰
    A->>R: WSS /ws (기기 토큰)
    C->>R: HTTPS OAuth 인증 및 접근 동의
    R-->>C: 접근 토큰
    C->>R: POST /mcp (Bearer)
    R->>R: 토큰·권한·기기 상태 검사
    R->>A: call (id, tool, args)
    A->>A: 로컬 권한 및 도구 정책 검사
    A-->>R: result
    R->>R: 감사 기록
    R-->>C: MCP 결과
```

에이전트는 토큰을 로컬 `device.json`에 보관합니다. 서버는 기기 토큰과 OAuth 토큰을 해시로 저장합니다. OAuth 메타데이터, RFC 9207의 `iss`, 요청된 MCP `resource`를 검증하며 갱신 토큰은 사용 시 교체합니다. 기기 일시 중지와 클라이언트 폐기는 관리 화면에서 처리합니다. 현재 도구 목록은 [README](../README.md#ai가-사용할-수-있는-도구)를 참고하세요.

## 병렬 개발

`worktrees`의 `action: "create"`로 편집 작업마다 독립 브랜치와 작업 디렉터리를 생성할 수 있습니다. `path`, `destination`, `branch`, 선택적 `base`(기본 HEAD)를 지정합니다. 대상은 허용 디렉터리 안의 사용하지 않는 절대 경로여야 합니다. Git 2.36 이상이 필요하며 체크아웃 훅, smudge/process 필터, 네트워크 fetch는 실행하지 않습니다. 변경 통합 전 Git diff를 검토하고 통합 뒤 검사를 다시 수행합니다. 검증된 변경을 기본 브랜치에 반영한 다음 해당 작업의 임시 브랜치와 작업 트리를 정리합니다.

## 배포 방식

| 프로필 | 실행 위치 | 외부 주소 | 에이전트 연결 |
| --- | --- | --- | --- |
| `local` | 개인 PC Docker | http://localhost:PORT (시험 전용) | ws://localhost |
| `tunnel` + `cloudflare` 또는 `ngrok` | 개인 PC Docker 및 터널 | 터널의 HTTPS 도메인 | wss://공개주소 또는 로컬 ws |
| `cloud` | VPS Docker 및 Caddy | 사용자 도메인, 자동 TLS | wss://공개주소 |

모든 에이전트는 외부로만 연결합니다. 여러 기기가 등록된 경우 `deviceId`로 대상을 지정합니다. 실제 운영 구성은 환경별 설정에 따라 다릅니다.

## 주요 설정

- `PUBLIC_URL`: OAuth 발급자, 리다이렉트 검증, 등록 링크에 사용하는 정확한 외부 주소.
- `TRUST_PROXY=true`: 신뢰할 Caddy/ngrok/Cloudflare 등 프록시 뒤에서 사용. `PORT`, `HOST`, `BRC_DB`, `LOG_LEVEL`은 실행·저장·로그 설정입니다.
- `BRC_ADMIN_USER`, `BRC_ADMIN_PASSWORD`, `BRC_SESSION_SECRET`: 관리자 계정과 세션 보호.
- 에이전트: `BRC_RELAY`, `BRC_NAME`, `BRC_HOME`, `BRC_DEBUG`, `--logout`, `--no-browser`.

## WebSocket 통신 규약

기기는 `wss://<릴레이 주소>/ws`에 `Authorization: Bearer <기기 토큰>` 헤더로 연결합니다. JSON 프레임을 교환합니다.

| 프레임 | 방향 | 주요 필드 |
| --- | --- | --- |
| hello | 에이전트 → 릴레이 | deviceId, name, os, version, tools |
| welcome | 릴레이 → 에이전트 | 등록된 연결 확인 |
| call | 릴레이 → 에이전트 | id, tool, args |
| result | 에이전트 → 릴레이 | id, ok, content 또는 error |
| ping / pong | 양방향 | 20초 주기 연결 확인; 2회 누락 시 오프라인 처리 |
| plugins | 에이전트 → 릴레이 | plugins: PluginStatusSummary[] |
| plugin_admin | 릴레이 → 에이전트 | id, action, pluginId, plugin, env, unsetEnv |
| plugin_admin_result | 에이전트 → 릴레이 | id, ok, error, plugin |

플러그인 프레임은 프로토콜 v1과 호환됩니다. 기존 에이전트가 plugins 프레임을 보내지 않으면 플러그인 미지원으로 간주합니다. 기존 릴레이는 모르는 프레임을 무시합니다. plugins는 welcome 후와 변경 시(250ms 지연 병합) 전송하며 환경 변수 이름만 포함합니다. 마지막 상태는 메모리와 device_plugins에 저장합니다.

plugin_admin은 install, enable, disable, remove, set_env, refresh를 지원합니다. install은 정확한 버전의 정의 및 초기 환경 변수, set_env는 환경 변수 추가·제거, refresh는 상태와 선택적 도구 목록 새로고침입니다. 인증 및 CSRF 확인을 통과한 관리자 작업에서만 전송하며 에이전트에서 validatePluginDefinition으로 다시 검증합니다. `BRC_PLUGIN_REMOTE_ADMIN=0`이면 원격 변경을 거부합니다.

## 플러그인 관리

`/admin`에서 설치 요청, 기기별 상태, 활성화·비활성화·제거·새로고침, 환경 변수 설정을 처리합니다. 값은 기기로만 보내며 릴레이에 저장하거나 기록하지 않습니다.

`/admin/marketplace`는 공식 MCP 레지스트리를 서버에서 조회합니다. 기본 제한 시간은 8초, 캐시는 5분입니다. `BRC_MCP_REGISTRY_URL`, `BRC_MCP_REGISTRY_FIXTURE`는 환경·시험 설정입니다. 정확한 버전의 npm/PyPI 및 HTTPS 원격 서버를 지원하며 OCI 전용 서버는 미지원입니다. 사용자가 설치를 승인하기 전에는 설치하지 않습니다. 현재 기본 MCP 도구 목록에는 플러그인 관리 도구를 추가하지 않습니다.

관리 POST 요청은 SameSite=Lax 세션 쿠키와 세션에 결합된 HMAC CSRF 토큰으로 보호합니다. 관련 검사: packages/relay/test/plugins.test.mjs, packages/agent/test/plugin-admin.test.mjs, scripts/e2e-plugins.mjs.

## 보안과 검증

에이전트의 경로 제한 및 차단 명령 정책, 기기 토큰 폐기, 도구 호출 감사 기록을 사용합니다. 일반 모드에서 셸과 플러그인은 실행 계정 권한을 사용하므로 별도 운영체제 격리가 필요합니다. [보안 안내](../SECURITY.md) 및 [개인정보 보호 설정](privacy-service.ko.md)을 참고하세요.

`pnpm test`는 단위 테스트 및 연동 테스트를 실행합니다. 연동 테스트는 별도 포트와 임시 DB에서 릴레이와 에이전트를 시작하고 OAuth·MCP·관리·플러그인 기능을 확인합니다. 운영 서버를 대상으로 실행하지 않습니다. 테스트용 로그인 제한 때문에 같은 시험 서버에서 즉시 반복 실행하면 제한이 걸릴 수 있습니다.

GitHub Actions에서는 Linux와 Windows 빌드·테스트, 패키지 생성, BRC 및 ARC 컨테이너 이미지 생성·검사, 운영 의존성 감사를 수행합니다. 자세한 사용법은 [개발 및 운영 안내](development.ko.md)를 참고하세요.

## 이전 개발 단계 (참고용)

초기 단계에는 24개 도구, Fastify 기반 릴레이, 개발용 debug 경로를 사용했습니다. 이후 Express 및 SQLite, OAuth와 웹 등록, Docker Compose, 다중 기기, 관리 화면·로그인 제한, 자동 시작, 자동 검사, 플러그인 관리가 추가되었습니다. 초기 단계의 도구 수, debug 경로, 임시 시험 토큰과 오래된 실행 예제는 현재 버전의 설치 방법이 아닙니다. 현재 소스 및 [버전 변경 안내](releases/v2.0.18.md)를 우선합니다.

Postgres 및 다중 인스턴스 저장소는 단일 릴레이 운영의 필수 사항이 아닙니다. 에이전트의 PDF 생성 관련 md-to-pdf/Puppeteer는 기존 구성의 일부이며 필요한 브라우저 환경을 별도로 준비할 수 있습니다.
