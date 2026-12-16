#!/usr/bin/python3
"""Catalogue backup originals without exposing file contents."""
import argparse,datetime,hashlib,json,os,stat,tempfile
from pathlib import Path
ROOT=Path("/home/backups")
META=".backup-origins.json"
INDEX="backup-index.json"
DOCS=".descriptions"
def atomic(p,data):
    fd,tmp=tempfile.mkstemp(prefix=".catalog-",dir=p.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.chmod(tmp,0o600);os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def stamp(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def date(t):return datetime.datetime.fromtimestamp(t,datetime.timezone(datetime.timedelta(hours=9))).isoformat(timespec="seconds")
def describe(p):
    n=p.name.lower();s=str(p).lower()
    exact={
      "relay.sqlite":"BRC 릴레이 DB 사본 (기기·작업·운영 상태 복구).",
      "arc-audit.sqlite":"ARC 감사·운영 상태 DB 사본.",
      "pre-migration.sqlite":"DB 이전 전 사본.",
      "post-migration.sqlite":"DB 이전 후 검증 사본.",
      "pre-change.sqlite":"서비스 변경 전 DB 사본.",
      "retention.json":"운영·직전 이미지 ID, DB/Compose 검증 해시.",
      "rollback.json":"현재·직전 에이전트 리비전과 검증 해시.",
      "images.json":"배포 전후 컨테이너 이미지 식별 기록.",
      "intermediate-images.json":"이전 전환 단계의 이미지 식별 기록.",
      "compose.original":"변경 전 Docker Compose 설정.",
      "manifest.json":"백업 구성 및 무결성 목록.",
      "configuration.tar.gz":"복구용 설정 묶음.",
      "package-configs.tar.gz":"패키지 제거 전 설정 및 패키지 DB.",
      "latest.gpg":"최근 검증된 암호화 BRC·ARC DB 및 설정 백업.",
      "previous.gpg":"직전 검증된 암호화 BRC·ARC DB 및 설정 백업.",
      "original.bundle":"Git 이력 재작성 이전 저장소 복구 번들.",
      "commit-map":"이력 재작성 전후 커밋 대응표.",
      "legacy-brc-state.tar.gz":"이전 BRC 사용자 상태·설정·작업 이력.",
      "development-history-20261214.tar.gz":"과거 개발·테스트 자료 및 중복 제거 복원 목록.",
      "actions.jsonl":"정리·이동 원본 경로와 조치 기록.",
      "summary.json":"조사 및 정리 결과 집계.",
      "device.json":"기기 등록 상태 사본. 인증정보 포함 가능.",
      "config.json":"에이전트 또는 서비스 설정 사본.",
      "manual.txt":"수동 설치 패키지 목록.",
      "manual-packages.txt":"패키지 제거 전 수동 설치 목록.",
      "auto.txt":"자동 설치 패키지 목록.",
      "hold.txt":"버전 고정 패키지 목록.",
      "purged-packages.txt":"제거된 패키지 목록.",
      "packages.tsv":"백업 당시 설치 패키지와 버전.",
      "package-versions.txt":"제거 대상 원래 버전.",
      "removal-plan.txt":"패키지 제거 모의 실행 계획.",
      "conffiles.txt":"패키지 설정 파일 목록.",
      "arc_hdr.txt":"이전 ARC HTTP 응답 헤더 진단 자료.",
      "arc_out.json":"이전 ARC 요청 결과 진단 자료.",
      "arc_resp.json":"이전 ARC 응답 진단 자료.",
      "funnel.json":"Tailscale Funnel 설정 사본.",
      "original-serve.json":"Tailscale Serve 전환 전 설정.",
      "listeners.txt":"당시 네트워크 리스너 상태.",
      "ip-addresses.txt":"당시 네트워크 인터페이스 주소.",
      "service-units.txt":"당시 systemd 서비스 구성."
    }
    exact.update({'.env': '이전 서비스 환경 변수 설정. 인증·비밀 정보가 포함될 수 있음.', 'caddyfile': '이전 Caddy 역방향 프록시와 TLS 설정.', 'caddyfile.pre-mai': 'MAI 전환 이전 Caddy 프록시 설정.', 'oracle-operations.md': '당시 운영 절차 및 배포 관리 지침 원본.', 'brc-development-cache.py.before-path-maintenance': '경로 청결성 유지보수 추가 전 개발 캐시 정리 코드.', 'brc-encrypted-backup': '암호화 DB·설정 백업 생성 스크립트의 경로 변경 전 원본.', 'caddy.active': '변경 당시 Caddy 서비스 실행 상태 기록.', 'caddy.enabled': '변경 당시 Caddy 자동 시작 설정 기록.', 'confirmed': '당시 작업 확인 결과의 표시 파일. 구체적인 재사용 조건은 확인되지 않음.', 'connections.txt': '변경 전 네트워크 연결 상태 기록.', 'container-pids-original.txt': '보안 조정 이전 컨테이너 프로세스 제한·상태 기록.', 'db-permissions-original.txt': '보안 조정 이전 데이터베이스 파일 권한 기록.', 'ip6tables.rules': '변경 전 IPv6 방화벽 규칙.', 'live.v4': '변경 당시 적용 중인 IPv4 방화벽 규칙.', 'live.v6': '변경 당시 적용 중인 IPv6 방화벽 규칙.', 'new.v4': '변경을 위해 준비한 IPv4 방화벽 규칙.', 'new.v6': '변경을 위해 준비한 IPv6 방화벽 규칙.', 'owner.id': '이전 ARC 소유자 식별 설정 사본.', 'owner.id.metadata-only': '이전 ARC 소유자 식별 파일의 메타데이터 기록.', 'persistent.v4': '변경 당시 영구 저장된 IPv4 방화벽 규칙.', 'persistent.v6': '변경 당시 영구 저장된 IPv6 방화벽 규칙.', 'resources-original.txt': '리소스 설정 변경 이전 자원·서비스 상태 기록.', 'result': '과거 작업의 결과 기록. 원본과 작업 맥락을 확인 후 활용.', 'routes.txt': '변경 이전 네트워크 라우팅 정보.', 'rpcbind-original.txt': '보안 조정 이전 rpcbind 서비스 상태.', 'runtime-before': '변경 전 런타임 상태 기록. 복구 실행 전 관련 설정과 비교.', 'services.txt': '당시 서비스 상태 목록.'})
    if n in exact:return exact[n]
    if n.endswith(("-wal","-shm")):return "SQLite 보조 파일. 대응 DB와 함께 보존."
    if "sha256" in n:return "대응 파일의 무결성 검증 체크섬."
    if "source-deltas/" in s and n.endswith(".tar.gz"):return "이전 작업본의 고유 소스와 Git 원본 재구성 목록."
    if n.endswith((".token",".key",".shadow",".gshadow")) or "key.backup" in n or "authorized_keys" in n or n.endswith(".env.before"):return "이전 인증·보안 설정 사본. 민감정보 포함 가능."
    if n.endswith((".passwd",".group")):return "폐기된 계정 또는 그룹의 원래 등록 정보."
    if n.endswith((".service",".timer",".conf")) or ".service." in n or ".conf." in n:return "systemd 또는 시스템 설정 사본."
    if "iptables" in n or "nft.rules" in n or n.startswith("rules.v"):return "이전 방화벽 규칙 사본."
    if n.endswith((".sqlite",".db")):return "DB 백업 또는 복구 검증 사본."
    if n.endswith(".log"):return "작업·서비스 전환·검증 로그."
    if n.startswith("readme"):return "해당 백업의 설명과 복구 안내."
    if n.endswith((".mjs",".js",".ts",".py",".sh")) or any(x in n for x in (".js.before","storage-maintenance","brc-managed-pair","brc-merge-oracle","rdc-rescue-control","health-watchdog")):return "변경 전 프로그램·검사·복구 스크립트. 실행 전 검토."
    if n.endswith((".json",".yml",".yaml",".toml",".xml")) or "config" in n or n.endswith((".original",".before",".bak",".previous")):return "이전 설정 또는 상태 기록. 원본 위치와 관련 작업 참조."
    if n.endswith((".tar.gz",".tgz",".zip",".tar")):return "이전 설치·배포·개발 보존 압축본."
    return "이전 작업 보존 파일. 세부 역할 미확인; 백업 설명 및 원래 경로 참조."
def esc(x):return str(x).replace("|","\\|").replace("\n"," ")
def generate(root):
    s=root.lstat()
    if root.resolve()!=root or not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077:raise ValueError("unsafe backup root")
    origins=json.loads((root/META).read_text())
    try:old=json.loads((root/INDEX).read_text())
    except FileNotFoundError:old={}
    prior={x["path"]:x for x in old.get("files",[])}
    docs=root/DOCS;docs.mkdir(mode=0o700,exist_ok=True)
    if docs.resolve()!=docs or docs.stat().st_uid!=os.geteuid() or docs.stat().st_mode&0o077:raise ValueError("unsafe docs directory")
    files=[];groups=[];ignored={META,INDEX,DOCS,"README.md"}
    for group in sorted(root.iterdir()):
        if group.name in ignored or group.name.startswith(".catalog-"):continue
        info=origins.get(group.name,{"original":"미등록 신규 백업","purpose":"생성 작업 및 용도 확인 필요.","status":"검토 필요"})
        rows=[];stack=[group]
        while stack:
            p=stack.pop();s=p.lstat()
            rel=str(p.relative_to(root))
            if stat.S_ISDIR(s.st_mode):
                stack.extend(sorted(p.iterdir(),reverse=True));continue
            r={"path":rel,"modified_kst":date(s.st_mtime),"bytes":s.st_size,"purpose":describe(p),"stamp":stamp(s)}
            if stat.S_ISLNK(s.st_mode):r.update(type="symlink",purpose="원본 백업 심볼릭 링크. 대상은 따라가지 않음.")
            elif stat.S_ISREG(s.st_mode):
                cached=prior.get(rel,{})
                if cached.get("stamp")==r["stamp"] and cached.get("sha256"):h=cached["sha256"]
                else:
                    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                    with os.fdopen(fd,"rb") as f:
                        if stamp(os.fstat(f.fileno()))!=stamp(s):raise ValueError("backup changed during scan")
                        h=hashlib.file_digest(f,"sha256").hexdigest()
                        if stamp(os.fstat(f.fileno()))!=stamp(s):raise ValueError("backup changed during hash")
                    if stamp(p.lstat())!=stamp(s):raise ValueError("backup replaced during hash")
                r.update(type="file",sha256=h)
            else:r.update(type="special",purpose="특수 항목. 자동 복구 금지.")
            rows.append(r)
        files.extend(rows)
        groups.append({"name":group.name,**info,"files":len(rows),"bytes":sum(x["bytes"] for x in rows if x["type"]=="file")})
        lines=["# "+group.name,"",info["purpose"],"",f"- 원래 위치: {info['original']}",f"- 상태: {info['status']}","- 복구: 현재 설정과 비교하고 해시를 검증한 뒤 격리된 위치에서 확인. 운영 서비스에 바로 덮어쓰지 않음.","- 아래 시간은 생성 일시가 아닌 파일 수정 시각(KST).","","| 파일 | 용도 | 바이트 | 수정 시각(KST) |","|---|---|---:|---|"]
        for r in rows:lines.append(f"| {esc(r['path'].split('/',1)[-1])} | {esc(r['purpose'])} | {r['bytes']} | {r['modified_kst']} |")
        if group.name=="brc-encrypted":lines.extend(["","암호화 백업 내부에는 BRC/ARC DB, Compose, 네트워크·SSH·인증 관련 설정 및 내부 해시 목록이 있습니다. 복호화 키는 운영 설정 /etc/brc-backup/key에 별도 유지합니다."])
        if group.name=="development-history":lines.extend(["","내부 중복 파일은 압축본의 .brc-archive-dedup-manifest.json으로 복원합니다."])
        atomic(docs/(group.name+".md"),"\n".join(lines)+"\n")
    lines=["# oracle-vm 백업 관리","","실제 원본 저장 위치: /home/backups/. 관리자 전용. 각 링크에서 백업별 파일 목록과 용도 확인 가능. 기존 검증 규칙을 위해 설명은 원본 외부에 보관.","","| 백업 | 용도 | 상태 | 파일/링크 수 |","|---|---|---|---:|"]
    for g in groups:lines.append(f"| [{esc(g['name'])}]({DOCS}/{g['name']}.md) | {esc(g['purpose'])} | {esc(g['status'])} | {g['files']} |")
    lines.extend(["","## 운영 기준","","- 현재 운영 및 직전 검증 복구본만 활성 복구에 사용.","- 신규 배포·암호화 백업은 통합 경로 사용. 목록은 유지보수 시 갱신.","- Ubuntu 자동 APT/dpkg 백업, 서비스 실행 잠금과 이력 메타데이터, 운영 DB 및 인증 키는 서비스 관리 위치에 유지.","- 외부 업데이트 도구가 별도 백업을 생성하면 확인 후 통합. 임의 삭제 금지.","","파일별 SHA-256 및 원본 위치: backup-index.json, .backup-origins.json.","",f"갱신: {date(datetime.datetime.now().timestamp())}"])
    # Keep the fixed OS-maintained backup location visible without relocating
    # files that apt/dpkg rotate internally. Flag external application writers.
    legacy=[]
    system=[]
    if root==ROOT:
        for p in sorted(Path("/var/backups").iterdir()):
            if p.name.startswith(("alternatives.tar.","apt.extended_states.","dpkg.arch.","dpkg.diversions.","dpkg.statoverride.","dpkg.status.")) and p.is_file() and not p.is_symlink():
                labels={"alternatives.tar.":"명령 대체 링크 설정","apt.extended_states.":"APT 자동 설치 상태","dpkg.arch.":"dpkg 아키텍처","dpkg.diversions.":"dpkg 파일 경로 우회 설정","dpkg.statoverride.":"dpkg 파일 권한 변경 기록","dpkg.status.":"설치 패키지 상태 데이터베이스"}
                purpose=next(v for k,v in labels.items() if p.name.startswith(k))
                system.append({"path":str(p),"purpose":purpose})
            else:legacy.append(str(p))
        for directory,excluded in [(Path("/var/lib/brc-platform-deploy"),{"managed-agent-install.lock","managed-agent-releases","retired-image-ids.json"}),(Path("/home/ubuntu/.brc-oracle-vm/backups"),set())]:
            if directory.is_dir():
                legacy.extend(str(p) for p in directory.iterdir() if p.name not in excluded)
        for name in ("/var/lib/brc-retired-recovery","/home/ubuntu/archive","/etc/arc-oauth-gateway/backups"):
            if os.path.lexists(name):legacy.append(name)
        lines.extend(["","## Ubuntu 자체 관리 백업 (이동 예외)","","| 경로 | 용도 |","|---|---|"])
        lines.extend(f"| {esc(x['path'])} | {esc(x['purpose'])} |" for x in system)
        lines.extend(["","## 기존 경로에 재생성된 백업","","현재 확인된 추가 통합 대상: "+str(len(legacy))+"개."])
        lines.extend("- "+esc(x) for x in sorted(legacy))

    atomic(root/INDEX,json.dumps({"generated_kst":date(datetime.datetime.now().timestamp()),"groups":groups,"files":files,"system_managed_backups":system,"legacy_review_paths":legacy},ensure_ascii=False,indent=2)+"\n")
    atomic(root/"README.md","\n".join(lines)+"\n")
    current={g["name"] for g in groups}
    for g in old.get("groups",[]):
        name=g["name"]
        if name in current or Path(name).name!=name or name in ("",".",".."):continue
        stale=docs/(name+".md")
        try:st=stale.lstat()
        except FileNotFoundError:continue
        if stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and not st.st_mode&0o077:
            stale.unlink()
    return {"groups":len(groups),"entries":len(files),"legacy_review_paths":len(legacy)}
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--root",type=Path,default=ROOT)
    args=parser.parse_args();print(json.dumps(generate(args.root),ensure_ascii=False))
