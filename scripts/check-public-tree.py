#!/usr/bin/env python3
"""공개 커밋의 운영 설정 및 대표적인 민감정보 형식을 검사합니다."""
import re
import subprocess
import sys
from pathlib import PurePosixPath

PRIVATE_PATHS = {"docker-compose.override.yml", "deploy/arc-gateway/compose.yml"}
PATTERNS = {
    "Tailscale 실제 도메인 형식": rb"(?i)\b[a-z0-9-]+\.tail[a-z0-9]+\.ts\.net\b",
    "GitHub 토큰 형식": rb"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})",
    "Tailscale 키 형식": rb"tskey-(?:auth|api|client)-[A-Za-z0-9_-]{20,}",
    "개인키 헤더": rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
    "AWS 접근 키 형식": rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
    "BRC 토큰 형식": rb"brc_(?:at|rt|ak)_[A-Za-z0-9_-]{32,}",
}

def blocked_path(path):
    p = PurePosixPath(path)
    if path in PRIVATE_PATHS or any(x in {".brc", ".ssh", "backups"} for x in p.parts):
        return True
    if p.name == ".env" or (p.name.startswith(".env.") and p.name != ".env.example"):
        return True
    return p.name.lower().endswith((".sqlite", ".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm", ".pem", ".key", ".p12", ".pfx", ".gpg", ".bak"))

def findings(path, data):
    issues = ["운영 전용 파일"] if blocked_path(path) else []
    issues.extend(label for label, pattern in PATTERNS.items() if re.search(pattern, data))
    return issues

def main():
    entries = subprocess.check_output(["git", "ls-tree", "-r", "-z", "HEAD"]).split(b"\0")
    total = 0
    count = 0
    for entry in entries:
        if not entry:
            continue
        meta, raw_path = entry.split(b"\t", 1)
        mode, kind, object_id = meta.split()
        path = raw_path.decode("utf-8", "surrogateescape")
        if kind != b"blob":
            print("검사할 수 없는 추적 항목:", repr(path))
            count += 1
            continue
        data = subprocess.check_output(["git", "cat-file", "blob", object_id.decode("ascii")])
        total += 1
        for reason in findings(path, data):
            # 값이나 해당 줄을 출력하지 않습니다.
            print("차단:", repr(path), reason)
            count += 1
    print(f"현재 커밋 파일 {total}개 검사, 발견 {count}건")
    return 1 if count else 0

if __name__ == "__main__":
    # 검사 규칙에 대한 최소 자체 테스트 (가상 데이터).
    assert findings(".env", b"") == ["운영 전용 파일"]
    assert not findings(".env.example", b"PUBLIC_URL=https://relay.example.invalid")
    assert findings("test.txt", b"host.tail" + b"abcd.ts.net")
    assert findings("test.txt", b"ghp_" + b"x" * 36)
    sys.exit(main())
