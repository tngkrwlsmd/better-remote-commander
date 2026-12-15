# brc-relay (릴레이 서버)

ChatGPT·Claude와 brc-agent가 실행 중인 기기 사이에서 인증과 요청 전달을 처리하는 자체 호스팅 서버입니다. SQLite를 사용합니다.

| 경로 | 역할 |
| --- | --- |
| `/mcp` | OAuth 2.0(PKCE·동적 클라이언트 등록) 또는 API 키로 인증하는 원격 MCP |
| `/admin`, `/device/verify` | 기기 등록·일시 중지·등록 해제·감사 관리 |
| `/auth/clients`, `/auth/apikeys` | OAuth 클라이언트 및 API 키 관리 |
| `/ws` | 에이전트의 외부 방향 WebSocket 연결 |

## 설치 및 운영

이 저장소의 릴레이 이미지는 [Actions](https://github.com/tngkrwlsmd/better-remote-commander/actions)에서 확인합니다. [소스 빌드 및 설치](../../README.md#설치-및-실행) 또는 [운영 배포 안내](../../docs/development.ko.md)를 참고하세요. 원본의 `npm i -g brc-relay`는 별도 패키지이며 수정판 배포를 대신하지 않습니다. 실제 운영은 WebSocket을 전달하는 HTTPS 역방향 프록시(Caddy, nginx, Cloudflare Tunnel, ngrok 등)를 사용합니다.

## 환경 변수

| 설정 | 역할 |
| --- | --- |
| `PUBLIC_URL` | 정확한 공개 URL. OAuth 발급자 및 등록 주소에 사용 |
| `PORT`, `HOST` | 수신 포트와 주소(기본 3000 / 0.0.0.0) |
| `TRUST_PROXY` | 신뢰할 역방향 프록시 뒤에서 운영할 때 true |
| `BRC_ADMIN_USER`, `BRC_ADMIN_PASSWORD` | 관리 계정 |
| `BRC_SESSION_SECRET` | 세션 쿠키 서명에 사용하는 비밀값 |
| `BRC_DB` | SQLite DB 경로(기본 data/relay.sqlite) |

AI의 커넥터에 `https://brc.example.com/mcp` 형태로 등록하고 로그인과 접근 권한 승인을 완료합니다.

[전체 안내](../../README.md) · [보안 안내](../../SECURITY.md) · MIT 라이선스
