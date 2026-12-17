#!/bin/sh
# Invoked only in the newly imported WSL2 CI distribution.
set -eu
test "$(id -u)" = 0
case "$(uname -r)" in *WSL2*) ;; *) echo 'Actual WSL2 kernel required'; exit 1;; esac
work=/tmp/brc-wsl-native-build
test ! -e "$work"
mkdir -m 700 "$work"
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
# Verify actual enabled LSM, not merely a compiled kernel option.
if [ ! -r /sys/kernel/security/lsm ]; then mount -t securityfs securityfs /sys/kernel/security; fi
cat /sys/kernel/security/lsm
grep -Eq '(^|,)bpf(,|$)' /sys/kernel/security/lsm || { echo 'BRC_WSL2_BPF_LSM_UNAVAILABLE'; exit 1; }
export DEBIAN_FRONTEND=noninteractive
echo 'BRC_WSL2_STAGE_START linux-toolchain-install'
apt-get -o Acquire::Retries=1 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 update -q
apt-get -o Acquire::Retries=1 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 install -y --no-install-recommends clang gcc make git pkg-config ca-certificates libelf-dev zlib1g-dev
echo 'BRC_WSL2_STAGE_START linux-libbpf-build'
git clone --depth 1 --branch v1.6.3 https://github.com/libbpf/libbpf.git "$work/libbpf"
test "$(git -C "$work/libbpf" rev-parse HEAD)" = 3b4f0ef5a6fa247ce1958d909c0e85e760249840
make -C "$work/libbpf/src" -j2 BUILD_STATIC_ONLY=1 OBJDIR="$work/lib"
make -C "$work/libbpf/src" install_headers DESTDIR="$work/headers"
echo 'BRC_WSL2_STAGE_START linux-actual-kernel-test'
src=$1;shift
clang -target bpf -mcpu=v3 -O2 -g -Wall -Werror -c "$src/../linux/protection.bpf.c" -o "$work/protection.bpf.o"
cc -O2 -Wall -Wextra -Werror -I"$work/headers/usr/include" "$src/shared-kernel-test.c" "$work/lib/libbpf.a" -lelf -lz -o "$work/test"
"$work/test" "$work/protection.bpf.o" "$@"
