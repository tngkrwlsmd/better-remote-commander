#!/usr/bin/env bash
# BRC 에이전트 설치·상태 확인·업데이트·삭제를 한 번에 처리합니다.
#   curl -fsSL https://raw.githubusercontent.com/tngkrwlsmd/better-remote-commander/main/install.sh | bash
#   curl -fsSL .../install.sh | bash -s -- --status
#   curl -fsSL .../install.sh | bash -s -- --update
#   curl -fsSL .../install.sh | bash -s -- --uninstall [--purge] [--yes] [--force]
#   curl -fsSL .../install.sh | bash -s -- --archive <압축파일 경로>
#
# Node.js는 따로 설치할 필요가 없습니다. 에이전트 패키지에 실행 환경이 포함되어 있습니다.
set -euo pipefail

REPO="${BRC_UPDATE_REPO:-tngkrwlsmd/better-remote-commander}"
INSTALL_DIR="${BRC_INSTALL_DIR:-$HOME/.local/share/brc-agent}"
INSTALL_DIR="${INSTALL_DIR%/}"
BRC_HOME_DIR="${BRC_HOME:-$HOME/.brc}"
RUNTIME_NODE="$INSTALL_DIR/runtime/node"
CLI_JS="$INSTALL_DIR/dist/cli.js"

ACTION="install"
ARCHIVE=""
PURGE=0
YES=0
FORCE=0
NONINTERACTIVE=0
PASS_ARGS=()

usage() {
  cat <<'USAGE'
사용법: install.sh [--install | --status | --update | --uninstall]
  --install              설치 (기본값): 릴레이 입력 → 브라우저 기기 승인 → 로그인 시 자동 시작
  --status               설치 버전·설치 위치·릴레이·자동 시작 상태 확인
  --update               새 버전으로 업데이트 (연결 정보·설정 유지)
  --uninstall            이 컴퓨터에서 삭제
  --archive <경로>       직접 받은 에이전트 압축파일(.tar.gz) 사용
  --purge                삭제 시 연결 정보와 설정(~/.brc)까지 삭제
  --yes, -y              확인 질문 생략
  --force                오프라인이라 릴레이 등록 해제가 안 돼도 이 컴퓨터에서 삭제
  --relay <주소>         설치 시 릴레이 주소 지정
  --name <이름>          설치 시 기기 이름 지정
  --no-browser           승인 페이지를 브라우저로 자동으로 열지 않음
  --non-interactive      입력을 묻지 않음
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --install) ACTION="install" ;;
    --update) ACTION="update" ;;
    --uninstall) ACTION="uninstall" ;;
    --status) ACTION="status" ;;
    --purge) PURGE=1 ;;
    --yes|-y) YES=1 ;;
    --force) FORCE=1 ;;
    --non-interactive) NONINTERACTIVE=1 ;;
    --no-browser) PASS_ARGS+=("--no-browser") ;;
    --archive)
      [ $# -ge 2 ] || { echo "--archive 경로가 필요합니다." >&2; exit 2; }
      ARCHIVE="$2"; shift ;;
    --archive=*) ARCHIVE="${1#*=}" ;;
    --relay|--name)
      [ $# -ge 2 ] || { echo "$1 값이 필요합니다." >&2; exit 2; }
      PASS_ARGS+=("$1" "$2"); shift ;;
    --relay=*|--name=*) PASS_ARGS+=("$1") ;;
    -h|--help) usage; exit 0 ;;
    *) echo "알 수 없는 옵션: $1 (도움말: --help)" >&2; exit 2 ;;
  esac
  shift
done

is_installed() { [ -x "$RUNTIME_NODE" ] && [ -f "$CLI_JS" ]; }

if [ "$ACTION" = "status" ]; then
  if is_installed; then exec "$RUNTIME_NODE" "$CLI_JS" --status; fi
  echo "BRC 에이전트가 설치되어 있지 않습니다."
  echo "  설치 위치: $INSTALL_DIR"
  exit 0
fi

if [ "$ACTION" = "uninstall" ]; then
  if is_installed; then
    UNINSTALL_ARGS=(--uninstall)
    if [ "$PURGE" = 1 ]; then UNINSTALL_ARGS+=(--purge); fi
    if [ "$YES" = 1 ]; then UNINSTALL_ARGS+=(--yes); fi
    if [ "$FORCE" = 1 ]; then UNINSTALL_ARGS+=(--force); fi
    exec "$RUNTIME_NODE" "$CLI_JS" "${UNINSTALL_ARGS[@]}"
  fi
  if [ "$PURGE" = 1 ] && [ -n "$BRC_HOME_DIR" ] && [ "$BRC_HOME_DIR" != "/" ] && [ -d "$BRC_HOME_DIR" ]; then
    rm -rf -- "$BRC_HOME_DIR"
    echo "BRC 에이전트는 설치되어 있지 않습니다. 남아 있던 연결 정보와 설정($BRC_HOME_DIR)을 삭제했습니다."
    exit 0
  fi
  echo "BRC 에이전트가 설치되어 있지 않습니다."
  exit 0
fi

if [ "$ACTION" = "update" ]; then
  if ! is_installed; then
    echo "BRC 에이전트가 설치되어 있지 않습니다. 먼저 설치하세요." >&2
    exit 1
  fi
  UPDATE_ARGS=(--update)
  if [ -n "$ARCHIVE" ]; then
    [ -f "$ARCHIVE" ] || { echo "압축파일을 찾을 수 없습니다: $ARCHIVE" >&2; exit 1; }
    UPDATE_ARGS+=(--from-archive "$ARCHIVE")
  fi
  exec "$RUNTIME_NODE" "$CLI_JS" "${UPDATE_ARGS[@]}"
fi

# 설치: 압축파일을 준비하고 포터블 에이전트의 --install로 넘긴다.
TMP_DIR=""
cleanup() { if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then rm -rf -- "$TMP_DIR"; fi; }
trap cleanup EXIT

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

if [ -n "$ARCHIVE" ]; then
  [ -f "$ARCHIVE" ] || { echo "압축파일을 찾을 수 없습니다: $ARCHIVE" >&2; exit 1; }
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/brc-install.XXXXXX")"
  EXTRACT_DIR="$TMP_DIR/extracted"
  mkdir -p "$EXTRACT_DIR"
  tar -xzf "$ARCHIVE" -C "$EXTRACT_DIR" || { echo "압축파일을 풀지 못했습니다. 파일이 손상되었거나 올바른 BRC 에이전트 압축파일이 아닙니다." >&2; exit 1; }
else
  case "$(uname -s)" in
    Linux) OS_LABEL="Linux" ;;
    Darwin) OS_LABEL="macOS" ;;
    *) echo "지원하지 않는 운영체제입니다: $(uname -s)" >&2; exit 1 ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) ARCH_LABEL="x64" ;;
    aarch64|arm64) ARCH_LABEL="arm64" ;;
    *) echo "지원하지 않는 프로세서입니다: $(uname -m)" >&2; exit 1 ;;
  esac
  ASSET="brc-agent-${OS_LABEL}-${ARCH_LABEL}.tar.gz"
  BASE_URL="https://github.com/$REPO/releases/latest/download"
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/brc-install.XXXXXX")"
  ARCHIVE_PATH="$TMP_DIR/$ASSET"
  if ! HTTP_CODE="$(curl -sSL --retry 2 -o "$ARCHIVE_PATH" -w '%{http_code}' "$BASE_URL/$ASSET" 2>/dev/null)"; then
    echo "설치 파일을 내려받지 못했습니다. 인터넷 연결을 확인하거나 GitHub Actions에서 받은 압축파일을 '--archive <경로>'로 넘겨 설치하세요." >&2
    exit 1
  fi
  if [ "$HTTP_CODE" = "404" ]; then
    echo "아직 공개 릴리스가 게시되지 않았습니다. GitHub Actions에서 받은 압축파일을 '--archive <경로>'로 넘겨 설치하세요." >&2
    exit 1
  fi
  if [ "$HTTP_CODE" != "200" ]; then
    echo "설치 파일을 내려받지 못했습니다(HTTP $HTTP_CODE). 인터넷 연결을 확인하거나 GitHub Actions에서 받은 압축파일을 '--archive <경로>'로 넘겨 설치하세요." >&2
    exit 1
  fi
  if curl -fsSL -o "$TMP_DIR/SHA256SUMS.txt" "$BASE_URL/SHA256SUMS.txt" 2>/dev/null; then
    EXPECTED="$(awk -v f="$ASSET" '$2==f || $2=="*"f {print $1; exit}' "$TMP_DIR/SHA256SUMS.txt")"
    if [ -n "$EXPECTED" ]; then
      ACTUAL="$(sha256_of "$ARCHIVE_PATH")"
      if [ "$ACTUAL" != "$EXPECTED" ]; then
        echo "압축파일의 SHA-256이 일치하지 않습니다. 다운로드가 손상되었을 수 있습니다." >&2
        exit 1
      fi
    fi
  fi
  EXTRACT_DIR="$TMP_DIR/extracted"
  mkdir -p "$EXTRACT_DIR"
  tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR" || { echo "압축파일을 풀지 못했습니다. 파일이 손상되었거나 올바른 BRC 에이전트 압축파일이 아닙니다." >&2; exit 1; }
fi

SRC_DIR="$EXTRACT_DIR"
if [ ! -x "$SRC_DIR/runtime/node" ]; then
  NESTED="$(find "$EXTRACT_DIR" -mindepth 2 -maxdepth 2 -type d -name runtime 2>/dev/null | head -n 1)"
  if [ -n "$NESTED" ]; then SRC_DIR="$(dirname "$NESTED")"; fi
fi
if [ ! -x "$SRC_DIR/runtime/node" ] || [ ! -f "$SRC_DIR/dist/cli.js" ]; then
  echo "압축파일에서 BRC 에이전트를 찾지 못했습니다. 올바른 에이전트 압축파일인지 확인하세요." >&2
  exit 1
fi

INSTALL_ARGS=(--install)
if [ ${#PASS_ARGS[@]} -gt 0 ]; then INSTALL_ARGS+=("${PASS_ARGS[@]}"); fi
if [ "$YES" = 1 ]; then INSTALL_ARGS+=(--yes); fi
if [ "$NONINTERACTIVE" = 1 ]; then INSTALL_ARGS+=(--non-interactive); fi

if [ ! -t 0 ] && [ -r /dev/tty ] && [ -w /dev/tty ] && [ "$NONINTERACTIVE" != 1 ]; then
  # curl | bash로 실행해도 터미널 입력을 받을 수 있게 /dev/tty를 연결한다.
  "$SRC_DIR/runtime/node" "$SRC_DIR/dist/cli.js" "${INSTALL_ARGS[@]}" < /dev/tty
else
  "$SRC_DIR/runtime/node" "$SRC_DIR/dist/cli.js" "${INSTALL_ARGS[@]}"
fi
