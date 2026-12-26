# BRC GitHub 개발·빌드·운영

## 개발

이 공개 저장소의 `main` 및 `dev/**` 브랜치에서 GitHub-hosted Runner로 빌드합니다. 개인 PC 또는 Oracle VM이 켜져 있을 필요는 없습니다. [Actions](https://github.com/tngkrwlsmd/better-remote-commander/actions/workflows/ci.yml)의 BRC 자동 빌드 및 검증는 직접 실행할 수도 있습니다.

- Linux와 Windows: 고정된 의존성 설치, 컴파일, 단위·통합·개인정보 보호 검증, 플랫폼별 에이전트 패키지 생성.
- Linux: 관리자 명령 승인, ARC 접근 권한, 배포 보호 장치, 운영 의존성 취약점 검사.
- Linux 컨테이너: BRC 릴레이 및 ARC 게이트웨이 이미지 생성, 로컬 정상 응답과 인증 차단 검증.
- Actions 자체는 검증된 커밋 SHA에 고정합니다.

검증을 통과한 개발 브랜치의 커밋만 기본 브랜치에 반영합니다. 반영 및 최종 검사 완료 후에는 기본 브랜치에 모든 커밋이 포함되었는지 확인하고 해당 작업의 임시 브랜치와 임시 작업 트리를 제거합니다. 미반영 변경, 다른 작업에서 사용 중인 브랜치, 최신 정상 배포본과 직전 복구본은 보존합니다. 공개 저장소의 산출물에는 실제 운영 환경의 인증정보·개인정보·백업을 넣지 않습니다.

## 산출물

| 산출물 | 용도 | 기본 보관 |
|---|---|---|
| brc-agent-Linux-x64 / brc-agent-Windows-x64 | Node.js 24 내장 실행 패키지 | 7일 |
| brc-relay-Linux-x64 | BRC 릴레이 Docker 이미지 | 3일 |
| arc-relay-Linux-x64 | ARC 게이트웨이 Docker 이미지 | 3일 |

산출물은 동일한 작업 실행의 성공 상태, 소스 커밋, SHA-256 목록을 함께 확인해야 합니다. 보관 기한 후에는 해당 소스 커밋으로 다시 빌드할 수 있습니다. 실제 기기에서의 동작 및 연결 시험은 별도 검증입니다.

## 운영 배포

GitHub 빌드는 운영 서버나 기기를 변경하지 않습니다. 운영 환경 변경 승인 후 이전 배포본과 복구 경로, 실행 중인 작업, 자원 상태, 이미지 SHA-256 및 출처를 확인합니다. 기존 `deploy/deploy-platform.py`의 사전 검사와 자동 복구 절차를 사용합니다. 설정·데이터·인증정보는 서버에서 보존하며 저장소나 CI 산출물로 전송하지 않습니다. 배포 후 실제 인증 명령 및 정상 연결을 확인해야 완료입니다.

## 공개 저장소와 운영 설정 분리

실제 설정은 서버 내부의 Git 제외 파일로 유지합니다. [운영 안내 및 설정 예제](../deploy/ORACLE-OPERATIONS.md)를 참고하세요. 현재 소스의 민감정보 검사는 `python3 scripts/check-public-tree.py`로 실행합니다. 공개 이전의 Git 이력에 남은 정보는 현재 파일 삭제만으로 지워지지 않습니다. 인증정보 유출이 의심되면 폐기·교체하고 이력 정리는 별도 승인 후 수행합니다.

에이전트 실행 패키지에는 Node.js 24 런타임과 라이선스가 포함됩니다. 패키지 실행 스크립트는 내장 런타임을 사용하며 `--version`으로 연결 없이 버전을 확인할 수 있습니다. 일반 사용자용 설치·상태 확인·업데이트·삭제는 `packages/agent/src/lifecycle.ts` 공통 모듈과 루트 `install.ps1`·`install.sh`, 패키지의 `install.cmd`/`update.cmd`/`uninstall.cmd`(Linux/macOS는 `.sh`)로 제공합니다. `--update`의 자동 다운로드는 GitHub Releases `latest`의 `brc-agent-<OS>-x64.tar.gz`와 `SHA256SUMS.txt`를 사용하므로, 공개 릴리스가 게시되기 전에는 `--from-archive <경로>`로 받은 압축파일을 지정해 업데이트합니다.
