# brc-agent (기기 에이전트)

제어할 기기에서 실행하며 사용자가 운영하는 BRC 릴레이에 WebSocket으로 연결합니다. 인증 및 권한이 허용된 AI 클라이언트가 파일과 명령 실행 등의 도구를 사용합니다.

## 설치와 등록

이 수정판의 플랫폼별 빌드 파일은 [GitHub Actions](https://github.com/tngkrwlsmd/better-remote-commander/actions)에서 확인합니다. Node.js 24로 빌드·검증한 패키지를 사용하세요. 원본 프로젝트의 npm 패키지는 `npm i -g brc-agent`로 설치할 수 있으나 수정판과 동일하다고 가정하지 마세요.

설치된 CLI의 연결 예:

```bash
brc-agent --relay https://brc.example.com --name "My PC"
```

등록 코드를 확인하고 릴레이의 `/device/verify`에서 승인합니다. 연결 정보는 `~/.brc/device.json`에 저장되며 이후에는 `brc-agent`로 연결할 수 있습니다.

## 자동 시작

```bash
brc-agent --install-service
brc-agent --uninstall-service
```

Windows 작업 스케줄러, Linux 사용자 systemd, macOS launchd를 사용합니다. 먼저 기기를 등록해야 합니다.

## 설정 보존과 업데이트 검증

에이전트 실행 파일과 상태 저장소는 분리합니다. 실제 서비스 계정 및 `BRC_HOME`으로 상태 경로를 확인한 후 업데이트 전 `config.json`과 복구에 필요한 등록 정보를 같은 기기의 접근 제한된 백업에 보존합니다. 기존 상태 경로를 재사용하고 기본 설정으로 덮어쓰지 않습니다. 등록 정보는 다른 기기로 복사하지 않습니다.

설치본을 별도 경로에 준비하고 검증한 뒤 실행 경로를 전환합니다. 실행 계정, 버전, 연결 및 읽기 전용 도구 호출을 확인한 후 다음 검사를 수행합니다.

```bash
node scripts/verify-agent-settings.mjs <업데이트_전_config.json> <현재_config.json>
```

정책 비교만 필요한 경우 `--policy-only`를 사용합니다. 기기마다 별도로 승인된 정책 기준본과 비교하며, 다른 기기의 설정 전체를 자동 복제하지 않습니다. 검사는 기존 사용자 설정의 변경·누락 및 명시적 명령어 정책의 일치 여부를 확인하고 값 자체는 출력하지 않습니다. 사용량·온보딩 등 런타임 기록은 보존 비교에서 제외합니다. 설정이 없거나 잘못된 경우 기본값으로 추정하지 않고 검증을 실패 처리합니다. 실패하면 배포를 중단하고 원인을 조사하거나 이전 정상 실행 경로로 복구합니다.

## 주요 옵션

| 옵션 또는 환경 변수 | 설명 |
| --- | --- |
| `--relay <url>` / `BRC_RELAY` | 릴레이 주소 |
| `--name <name>` / `BRC_NAME` | 기기 표시 이름(기본 호스트명) |
| `--allow-dir <path>` | 파일 도구 허용 디렉터리(반복 지정 가능) |
| `--no-browser` | 등록 주소를 브라우저 대신 콘솔에 표시 |
| `--forget-relay` / `--logout` | 기존 연결 및 등록 해제 처리 |
| `--debug` / `BRC_DEBUG=1` | 호출 메타데이터 표시 |
| `BRC_HOME` | 상태 저장 경로(기본 ~/.brc) |

[전체 안내](../../README.md) · [개인정보 보호 설정](../../docs/privacy-service.ko.md) · [보안 안내](../../SECURITY.md)

MIT 라이선스. 도구 코어는 [Desktop Commander MCP](https://github.com/wonderwhy-er/DesktopCommanderMCP)(MIT)를 기반으로 합니다.
