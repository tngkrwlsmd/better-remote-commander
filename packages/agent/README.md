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
