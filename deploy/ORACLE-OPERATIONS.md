# BRC·ARC 서버 운영 및 배포 안내

이 문서는 범용 운영 방법을 설명합니다. 실제 운영 서버의 주소, 계정, 기기 식별자, 설치·백업 경로 및 현재 실행 중인 이미지 정보는 공개 저장소에 기록하지 않습니다.

## 구성

```mermaid
flowchart LR
    C["AI 클라이언트"] -->|HTTPS / MCP| P["역방향 프록시 또는 터널"]
    P -->|BRC MCP / WebSocket| B["BRC 릴레이"]
    P -->|ARC MCP / WebSocket| A["ARC 릴레이"]
    M["승인된 관리자"] -->|비공개 관리 경로| B
    A -->|Unix 소켓 · 제한된 인증 조회| B
    B <--> D[("BRC 운영 DB")]
    A --> E[("ARC 감사 DB")]
    G["PC 에이전트"] -->|외부 방향 WSS| B
    H["Android ARC 앱"] -->|외부 방향 WSS| A
```

BRC는 `/mcp`와 `/ws`, ARC는 `/arc/mcp`와 `/arc/connect`를 사용합니다. 관리자 경로는 공개 MCP 경로와 분리합니다. 실제 주소와 포트 매핑은 운영자가 관리합니다. 기본 배포 도구는 BRC의 로컬 상태 확인 포트 8788 및 ARC 8889를 사용합니다. BRC 관리 예제는 로컬 8790을 내부 3001로 연결합니다. 이 값들은 예제이며 현재 서버의 설정을 의미하지 않습니다.

## 공개 소스와 실제 운영 설정 분리

| 공개 예제 | 서버에서만 사용하는 파일 |
| --- | --- |
| `.env.example` | `.env` |
| `docker-compose.override.example.yml` | `docker-compose.override.yml` |
| `deploy/arc-gateway/compose.example.yml` | `deploy/arc-gateway/compose.yml` |

실제 파일은 Git에서 제외되며 공개 저장소에 올리지 않습니다. 일반 BRC 로컬 테스트에는 추가 ARC 설정 파일이 필요하지 않습니다. 통합 운영의 신규 환경에서만 예제를 복사합니다. 기존 운영 환경의 파일을 예제로 덮어쓰지 마세요.

```bash
cp .env.example .env
cp docker-compose.override.example.yml docker-compose.override.yml
cp deploy/arc-gateway/compose.example.yml deploy/arc-gateway/compose.yml
chmod 600 .env docker-compose.override.yml deploy/arc-gateway/compose.yml
```

운영자가 실제 HTTPS 공개 주소, 별도 관리 주소, 인증·상태 공유 디렉터리 및 이미지 태그를 지정합니다. 통합 배포에서는 `PORT=8788` 및 루프백 바인딩을 사용하거나 배포 도구의 설정과 일치하도록 조정합니다. ARC의 `ARC_PUBLIC_ORIGIN`은 반드시 명시해야 하며 원본 코드에 실제 주소를 기본값으로 넣지 않습니다. `ARC_AUTH_DIR`·`ARC_STATUS_DIR`은 실제 운영 디렉터리로 지정합니다. `REPLACE_WITH_VERIFIED_REVISION`을 검증한 이미지의 정확한 12자리 Git 리비전으로 바꿉니다. 필수 환경 변수의 예시 비밀번호·비밀값도 교체합니다.

실제 운영 설정, DB, 인증정보, 복구 파일은 접근 제한된 서버 내부 경로에 별도 보관합니다. 기존 설정을 이전할 때는 원본과 비교한 백업을 확보하고 파일 내용과 운영 컨테이너의 구성 해시를 확인한 뒤 적용합니다. 이미 실행 중인 서비스의 설정이나 이미지 태그를 예제값으로 변경하지 않습니다.

## 연결 및 인증 경계

- BRC만 운영 SQLite DB를 읽고 씁니다. ARC는 공유 인증 소켓으로 필요한 인증·인가 조회만 요청하며 BRC 운영 DB를 마운트하지 않습니다. 인증 검증이 불가능하면 신규 요청을 거부합니다.
- 기기 등록은 계정 연결 또는 일회용 코드로 진행합니다. 토큰은 해시로 저장하고 도구 호출 시 사용자, 클라이언트, 대상 기기, 활성 상태 및 접근 정책을 검사합니다.
- ARC 세션은 인증된 사용자·OAuth 클라이언트에 귀속합니다. 기존 BRC 기기 ID와 ARC 기기 ID는 내부 접두사로 구분합니다. 읽기 전용 정책에서는 조회 도구만 허용합니다.
- ARC 상태는 공유 상태 파일에 기록합니다. 오래된 상태는 미확인으로 처리하고 현재 연결 및 등록 상태를 구분합니다.
- ARC 감사 DB는 실행 인자·응답·인증정보를 제외한 결과 메타데이터를 기록합니다. 기록 저장 실패 시 명령 전달을 차단합니다.
- MuMu 호스트 탐색 연동은 운영자가 승인한 ARC 기기·동일 소유자의 호스트 기기·로컬 스크립트 바인딩에 한해 사용합니다. 실제 바인딩 파일은 서버에만 보관하고 등록되지 않은 기기 또는 임의 명령으로 대체 실행하지 않습니다.
- 폐기된 직접 프록시 경로 및 구형 등록 테이블은 무단 복원·삭제하지 않습니다.

## 빌드 및 운영 배포

GitHub Actions의 성공한 실행에서 해당 커밋의 이미지와 해시를 확인합니다. 서버에서 직접 빌드할 때는 변경이 없는 검증된 소스에서 `deploy/build-platform-images.sh brc` 또는 `arc`를 사용합니다. 빌드는 운영 서비스를 교체하지 않습니다.

```bash
python3 deploy/deploy-platform.py brc <검증한_리비전>
python3 deploy/deploy-platform.py arc <검증한_리비전>
```

위 명령은 변경 없는 배포 가능성 검사입니다. 승인 및 복구 가능 여부 확인 후 같은 명령에 `--apply`를 붙여 실행합니다. 관리자 권한이 필요한 배포이므로 임의로 권한을 부여하지 않습니다.

배포에는 검증한 커밋의 이미지와 커밋된 배포 스크립트를 사용합니다. 배포와 무관한 미커밋 소스는 원래 위치에 보존하며, 작업 트리 전체가 깨끗할 필요는 없습니다. BRC 기본 Compose 파일의 미커밋 변경은 별도로 확인합니다.

배포 스크립트 자체를 수정 중이라면 검증한 현재 커밋의 스크립트 사본을 임시 디렉터리에 생성하고 운영 저장소 경로를 명시합니다.

```bash
project="$(git rev-parse --show-toplevel)"
umask 077
work="$(mktemp -d)"
trap 'rm -f -- "$work/deploy-platform.py"; rmdir -- "$work"' EXIT
git show HEAD:deploy/deploy-platform.py > "$work/deploy-platform.py"
python3 "$work/deploy-platform.py" brc <검증한_리비전> --project-root "$project"
```

배포 도구는 실제 로컬 Compose 설정, 이미지 리비전과 트리 해시, 실행 이미지 및 구성 해시, 유지보수 소켓을 확인합니다. 일시적인 작업 또는 기기 상태 미확인은 최대 네 차례 확인하고 여전히 안전하지 않으면 작업 수와 함께 중단합니다. 정상 종료 확인을 생략하지 않습니다. 오프라인 기기 수는 기록하며 확인 가능한 범위와 구분합니다. DB 온라인 백업과 원래 설정을 관리자 전용 위치에 보관합니다. 안전한 종료 및 새 서비스 정상 상태를 검증하고, 안전한 경우에만 이전 이미지로 복구합니다. DB를 과거 백업으로 자동 덮어쓰지 않습니다.

## 운영 검증 및 복구

- `/health`와 `/ready`, 미인증 MCP의 401, 공개 관리 경로 차단, 폐기 경로 404, DB 무결성 및 기기 등록 정보 보존을 확인합니다.
- 유지보수 중 `/ready`와 신규 MCP 요청은 503으로 거부합니다. 유지보수 소켓의 prepare/status/resume은 승인된 배포 도구를 통해 사용합니다.
- 실제 인증된 기기 연결과 도구 호출은 별도 권한 범위에서 확인합니다.
- Watchdog는 실행 중인 unhealthy 컨테이너만 제한적으로 복구합니다. 기기 오프라인은 서비스 재시작 사유가 아닙니다.
- 최신 정상 배포본 및 직전 복구본을 보존합니다. 확인되지 않은 백업은 임의 삭제하지 않습니다.
- 기존 기기 등록 해제는 지원 클라이언트의 로컬 정리 완료 확인 후 확정합니다. 강제 등록 해제는 별도의 승인 및 확인 절차가 필요합니다.

개발·검증 결과는 [한국어 개발 안내](../docs/development.ko.md)에 따라 관리합니다.

### ARC 네트워크 격리

신규 설치 예제는 독립 Docker 브리지 네트워크와 호스트 루프백 포트 게시를 사용합니다. 기존 호스트 네트워크 설치는 검증된 이미지로 `python3 deploy/deploy-platform.py arc <revision> --arc-bridge` 사전 검사를 수행한 뒤 승인된 유지보수 시 `--apply`를 추가해 전환합니다. 이전 설정과 이미지는 배포 복구용으로 보존합니다. 기존 외부 URL은 변경하지 않습니다.
