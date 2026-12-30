# Better Remote Commander (BRC)

ChatGPT와 Claude에서 사용자가 소유하거나 관리하도록 허가받은 컴퓨터의 파일, 명령 실행, 개발 및 시스템 관리 작업을 수행할 수 있는 자체 호스팅 원격 제어 프로그램입니다.

- [GitHub 개발·빌드·운영 안내](docs/development.ko.md)
- [보안 및 권한 관리](SECURITY.md)
- [기기별 개인정보 보호 설정](docs/privacy-service.ko.md)
- [시스템 구성](docs/architecture.md)
- [이 저장소의 자동 빌드 결과](https://github.com/tngkrwlsmd/better-remote-commander/actions)
- [원본 프로젝트의 릴리스](https://github.com/shahidx0x/better-remote-commander/releases/latest)

## 구성과 주요 기능

```mermaid
flowchart LR
    AI["ChatGPT / Claude"] -->|HTTPS · OAuth 2.0 · MCP| R["사용자가 운영하는 BRC 릴레이"]
    A["기기 에이전트"] -->|외부로 연결하는 WebSocket · 기기 토큰| R
    R -->|요청과 결과| A
    R --- DB["SQLite · 등록 및 감사 정보"]
```

- **자체 호스팅:** VPS 또는 개인 PC에서 릴레이를 운영합니다. SQLite를 사용하며 별도 데이터베이스 서버가 필요하지 않습니다.
- **기기 등록:** 에이전트가 표시하는 등록 코드를 웹에서 승인합니다. 서버의 기기 토큰은 해시로 저장합니다.
- **다중 기기:** 하나의 릴레이에 Windows, Linux, macOS 기기와 컨테이너를 등록할 수 있습니다. 대상 기기는 `deviceId`로 지정합니다.
- **연결:** 에이전트는 외부로 WebSocket을 연결하며 수신 포트를 열지 않습니다. 연결 끊김 감지 및 재연결을 지원합니다.
- **관리 화면:** `/admin`에서 기기 이름 변경, 일시 중지, 재개, 등록 해제, 감사 기록을 관리합니다. OAuth 클라이언트는 `/auth/clients`, API 키는 `/auth/apikeys`에서 관리합니다.
- **개발 및 유지보수:** 파일 검색·읽기·편집, Git 조회, 명령 실행, 장시간 작업, 테스트 및 독립 작업 트리를 지원합니다.
- **보안:** OAuth 2.0과 PKCE, API 키, 로그인 시도 제한, 기기별 권한, 요청 크기 제한, 보호 모드와 감사 기록을 제공합니다. 운영체제 권한에 따른 한계는 [보안 안내](SECURITY.md)를 참고하세요.
- **자동 시작:** `--install-service`로 등록된 에이전트를 백그라운드 서비스로 실행할 수 있습니다.
- **배포:** Docker Compose의 로컬, Caddy, Cloudflare Tunnel 및 ngrok 구성을 지원합니다.

Android용 BRC 네이티브 에이전트는 원본 프로젝트의 별도 개발 기능입니다. [Android 에이전트 참고 문서](docs/android-agent.md)를 확인하세요. 현재 이 저장소의 기본 브랜치에서 Android APK가 제공된다는 의미는 아닙니다.

## AI가 사용할 수 있는 도구

호환되는 기기가 연결되고 접근 권한이 허용된 경우 다음 10개 도구를 사용할 수 있습니다. 기기 목록을 먼저 확인하고 여러 기기가 연결된 경우 대상 ID를 명시합니다.

| 도구 | 기능 |
| --- | --- |
| `list_devices` | 접근할 수 있는 기기와 연결 상태 조회 |
| `project_context` | 프로젝트 구조, 실행 스크립트, 저장소 지침 파악 |
| `search` | `action: "text"`, `"files"`, `"symbols"`로 내용·파일·심볼 검색. 검색어는 `query` |
| `read_files` | 여러 파일의 지정 범위 읽기. `path`는 프로젝트 루트, `files: [{path, offset, length}]`의 offset은 0부터 시작. 큰 결과는 `nextRange`로 이어서 읽으며 파일 SHA-256 변경을 검사 |
| `edit_files` | `changes`에 지정한 변경을 해시로 검증하고 미리보기. 이전 읽기의 `expected_sha256` 사용, 새 파일은 null과 전체 내용 지정. 반복되는 문장은 `line_range: {offset, length}`로 구분. `dryRun: false`일 때 반영 |
| `git` | `action: "status"`, `"diff"`, `"log"`로 저장소 조회 |
| `run_command` | 셸 명령 또는 실행 파일 실행. Windows PowerShell 세션 지원 |
| `jobs` | `start`, `wait`, `get`, `list`, `cancel`로 장시간 작업 실행·추적 |
| `checks` | `discover`, `preview`, `run`으로 프로젝트 검사 검색·미리보기·실행 |
| `worktrees` | `list`, `create`로 Git 작업 트리 조회·생성 |

읽기 전용 연결은 기기, 프로젝트, 파일, 검색, Git 기록, 작업 트리 조회 및 검사 미리보기에 한정됩니다. v2.0.17 이전에서 업그레이드할 때는 [v2.0.18 변경 안내](docs/releases/v2.0.18.md)를 참고하세요.

`--debug` 모드의 `call_metadata`에는 대상 기기, 클라이언트, 인자 이름, 대기·실행 시간, 제한 시간, 결과 상태가 기록됩니다. 제공된 경우 클라이언트 버전과 모델 정보도 포함됩니다. 인자 값, 명령 출력, 인증정보는 이 기록에 포함하지 않습니다. 파일 도구는 `allowedDirectories`, 명령 도구는 `blockedCommands` 정책을 적용하지만 운영체제 수준 격리를 대신하지는 않습니다.

### 명령 실행

셸 문법은 `command`로 전달합니다. 실행 파일을 직접 호출할 때는 `program`과 `argv`를 사용합니다. 배열의 각 인자는 공백과 특수문자를 포함해 그대로 전달됩니다. Windows에서는 직접 실행 시 .exe를 사용하고 PowerShell 내장 명령이나 .cmd는 셸 방식으로 실행합니다. `cwd`는 대상 기기의 절대 경로이며 두 방식 모두 종료 코드·표준 출력·표준 오류와 선택적 `timeout_ms`를 지원합니다.

```json
{"cwd":"C:\\projects\\app","program":"git","argv":["status","--short"]}
```

Windows의 PowerShell 세션은 작업 디렉터리, 변수, 함수를 여러 호출에서 재사용합니다. 반환된 `sessionId`를 동일 기기에 전달하고 작업 종료 시 닫습니다. 병렬 작업에는 별도 세션을 사용합니다. 5분 동안 사용하지 않으면 만료됩니다.

```json
{"action":"start_session","cwd":"C:\\projects\\app"}
```

```json
{"action":"session_command","sessionId":"<반환된 세션 ID>","command":"$project = (Get-Location).Path"}
```

```json
{"action":"session_command","sessionId":"<반환된 세션 ID>","command":"Write-Output $project"}
```

```json
{"action":"close_session","sessionId":"<반환된 세션 ID>"}
```

오래 걸리는 작업은 `jobs`로 시작하고 같은 ID의 결과와 종료 코드를 확인합니다.

### 플러그인

일반 모드의 기본 플러그인은 최초 실행 시 백그라운드에서 설치하며 이후에는 기존 파일을 확인합니다. 보호 모드에서는 플러그인 사용이 제한됩니다.

| 플러그인 | 기능 | 기본 조건 |
| --- | --- | --- |
| [Playwright MCP](https://github.com/microsoft/playwright-mcp) | 실제 브라우저 자동화 | 활성화 |
| [computer-use](https://github.com/domdomegg/computer-use-mcp) | 화면 캡처·마우스·키보드 | Windows/Linux, 화면 필요. macOS 기본 비활성 |
| ast-grep | 코드 구조 검색 | 활성화 |
| [rtk](https://github.com/rtk-ai/rtk) | 명령 출력 축약, `raw=true`로 전체 출력 | 활성화 |
| [Serena](https://github.com/oraios/serena) | 정의·참조 검색 및 심볼 편집 | Python 필요, GPL-3.0 |
| [MarkItDown](https://github.com/microsoft/markitdown) | 문서의 Markdown 변환 | Python 필요 |

플러그인은 `~/.brc` 또는 `BRC_HOME`에 설치합니다. 관리자 권한이나 PATH 변경이 필요하지 않습니다. 고정 버전과 SHA-256 검증을 사용합니다. Python 플러그인은 Python 3.10 이상을 사용하고, 없으면 uv 및 전용 Python을 준비합니다. 둘 다 실패할 경우 설치 방법을 안내합니다. macOS의 화면 제어에는 화면 기록·손쉬운 사용 권한이 필요합니다.

`/admin/marketplace`에서 [공식 MCP 레지스트리](https://registry.modelcontextprotocol.io)의 npm, PyPI, HTTPS 서버를 검색하거나 직접 등록할 수 있습니다. Docker 전용 서버는 지원하지 않습니다. 플러그인에 입력한 인증정보는 기기에만 저장하며 릴레이에는 저장하지 않습니다. 플러그인은 실행 계정의 권한을 사용하며 내부 동작에는 BRC의 파일 경로 제한이 적용되지 않습니다.

관리 옵션: `--list-plugins`, `--add-plugin <id>`, `--remove-plugin <id>`, `--enable-plugin <id>`, `--disable-plugin <id>`, `--update-plugins`, `--no-plugins`. 사용자 정의 설치는 `--npm pkg@1.2.3`, `--pypi pkg==1.2.3`, `--command "cmd args"`, `--url https://...`, `--env KEY=VALUE`를 사용합니다. `BRC_PLUGINS=none`으로 비활성화하거나 `BRC_PLUGIN_REMOTE_ADMIN=0`으로 원격 관리 변경을 거부할 수 있습니다.

## 설치 및 실행

이 저장소의 수정판과 원본 프로젝트의 npm 패키지·공개 이미지를 구분하세요. 수정판의 빌드 파일은 [Actions](https://github.com/tngkrwlsmd/better-remote-commander/actions)에서 확인합니다. 운영 서버의 업데이트는 [배포 안내](docs/development.ko.md)를 따릅니다.

### 1. 릴레이 설치

새 테스트 환경에서 소스를 받아 직접 빌드하는 예입니다. 운영 환경에서 이미 실행 중인 릴레이를 교체하는 명령이 아닙니다.

```bash
git clone https://github.com/tngkrwlsmd/better-remote-commander.git
cd better-remote-commander
cp .env.example .env
```

.env에 `PUBLIC_URL`, 강한 `BRC_ADMIN_PASSWORD`, 무작위 `BRC_SESSION_SECRET`을 설정합니다. 실제 운영은 HTTPS를 사용합니다. 로컬 시험 또는 환경에 맞는 프로필 하나를 선택합니다.

```bash
docker compose --profile local up -d --build
# VPS와 도메인: docker compose --profile cloud up -d --build
# Cloudflare Tunnel: docker compose --profile tunnel --profile cloudflare up -d --build
# ngrok: docker compose --profile tunnel --profile ngrok up -d --build
```

프로필별 도메인 및 터널 설정은 .env.example과 Compose 파일을 참고합니다. 원본 이미지는 `ghcr.io/shahidx0x/better-remote-commander/relay` 및 `/agent`에 배포되는 별도 산출물입니다. Docker 없이 실행하려면 아래 소스 빌드 방법을 사용하고 WebSocket을 전달하는 HTTPS 역방향 프록시 뒤에서 운영합니다. 프록시를 사용하는 경우 `TRUST_PROXY=true`를 적절히 설정합니다.

### 2. 기기 에이전트 설치·상태 확인·업데이트·삭제

일반 사용자는 Node.js를 따로 설치할 필요가 없습니다. 에이전트 패키지에 실행 환경이 포함되어 있습니다.

**설치** — PowerShell(관리자 권한 불필요):

```powershell
irm https://raw.githubusercontent.com/tngkrwlsmd/better-remote-commander/main/install.ps1 -OutFile install.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

상태 확인·업데이트·삭제도 같은 파일을 `-File .\install.ps1 -Status`처럼 옵션만 바꿔 실행합니다.

Linux/macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/tngkrwlsmd/better-remote-commander/main/install.sh | bash
```

릴레이 주소를 입력하고 브라우저에서 기기 승인을 마치면 로그인 시 자동 시작까지 한 번에 설정됩니다. 설치 위치는 Windows `%LOCALAPPDATA%\Programs\brc-agent`, Linux/macOS `~/.local/share/brc-agent`이고 연결 정보와 설정은 `~/.brc`에 저장됩니다.

**상태 확인** (`install.ps1 -Status` / `install.sh --status` 또는 `brc-agent --status`): 설치 버전·설치 위치·릴레이 연결·자동 시작 등록 여부를 한국어로 보여 줍니다.

**업데이트** (`-Update` / `--update`): 연결 정보와 설정은 그대로 두고 설치 파일만 새 버전으로 교체합니다. 받은 압축파일을 지정하려면 `-Archive <경로>`(`--from-archive <경로>`)를 붙입니다. 압축파일 옆에 `SHA256SUMS.txt`가 있으면 검증하며, 검증이나 교체에 실패하면 기존 버전을 그대로 되돌립니다.

**삭제** (`-Uninstall` / `--uninstall`): 실행 중인 BRC 에이전트만 종료하고 자동 시작을 해제한 뒤 설치 폴더를 삭제합니다. 연결 정보와 설정(`~/.brc`)은 남으며, 함께 지우려면 `-Purge`(`--purge`), 확인 질문을 생략하려면 `-Yes`(`--yes`)를 붙입니다. 오프라인이라 릴레이 등록 해제가 안 되면 `-Force`(`--force`)로 이 컴퓨터에서만 삭제할 수 있습니다. Windows에서는 설정 > 앱 > 설치된 앱의 "Better Remote Commander 에이전트"에서도 삭제할 수 있습니다.

압축파일을 직접 받은 경우 풀어서 Windows는 `install.cmd`, Linux/macOS는 `./install.sh`를 실행하거나 위 스크립트에 `-Archive <경로>`(`--archive <경로>`)를 지정합니다. 아직 공개 릴리스가 게시되지 않았으면 설치 스크립트가 그 사실과 압축파일 지정 방법을 안내합니다.

소스로 빌드한 경우 다음처럼 실행할 수 있습니다.

```bash
node packages/agent/dist/cli.js --relay https://brc.example.com --name "My PC"
```

웹의 `/device/verify`에서 등록 코드를 승인합니다. Linux 컨테이너 에이전트는 `packages/agent/Dockerfile`을 빌드해 사용할 수 있으며 상태 디렉터리를 영속 볼륨에 보존합니다.

### 3. AI 연결

ChatGPT 또는 Claude의 커넥터 설정에서 원격 MCP 서버 주소(예: `https://brc.example.com/mcp`)를 등록하고 로그인 및 접근 동의를 완료합니다. 기기 접근 권한도 관리 화면에서 확인합니다.

관리·등록·연결 점검 경로: `/admin`, `/device/verify`, `/auth/clients`, `/health`.

## 개발 및 빌드

일반 개발은 GitHub Actions에서 진행하므로 개인 PC가 켜져 있을 필요가 없습니다. 로컬에서 시험하려면 Node.js 24 및 저장소가 지정한 pnpm 버전을 사용합니다.

```bash
pnpm install --frozen-lockfile
pnpm build
pnpm test
```

빌드 후 릴레이는 `node packages/relay/dist/cli.js`, 에이전트는 `node packages/agent/dist/cli.js`로 실행합니다. 릴레이 실행 전에 필수 환경 변수를 설정하세요.

[개발 및 산출물 관리](docs/development.ko.md) · [아키텍처](docs/architecture.md)

## 라이선스와 출처

MIT 라이선스 — [LICENSE](LICENSE).

에이전트 도구 코어(`packages/agent/src/core`)는 Eduard Ruzga와 기여자가 개발한 [Desktop Commander MCP](https://github.com/wonderwhy-er/DesktopCommanderMCP)의 MIT 라이선스 코드를 기반으로 합니다. Desktop Commander의 호스팅 릴레이는 독점 서비스이며, BRC는 자체 호스팅 가능한 릴레이, OAuth, 기기 등록 및 웹 관리 기능을 제공합니다. [원본 BRC 프로젝트](https://github.com/shahidx0x/better-remote-commander) 및 [NOTICE](NOTICE)를 참고하세요.
