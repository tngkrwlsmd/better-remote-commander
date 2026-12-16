#!/bin/sh
# Build and exercise BPF only inside a disposable, diskless, networkless VM.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${BRC_TEST_KERNEL:?Set BRC_TEST_KERNEL to a local x86_64 Linux bzImage with BTF and BPF LSM}"
qemu=${BRC_TEST_QEMU:-/usr/libexec/qemu-kvm}
libbpf=${BRC_TEST_LIBBPF:?Use libbpf >= 1.6, built locally or provided by the development environment}
test -r "$BRC_TEST_KERNEL"
test -x "$qemu"
test -r "$libbpf"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
root=$scratch/root
mkdir -p "$root"
clang -target bpf -O2 -g -Wall -Werror -c "$here/protection.bpf.c" -o "$root/protection.bpf.o"
cc -O2 -Wall -Wextra -Werror "$here/guest-test.c" "$libbpf" /usr/lib64/libelf.so.1 /usr/lib64/libz.so.1 -o "$root/init"
copy_libs(){
 ldd "$1" | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' |
 while IFS= read -r p; do mkdir -p "$root$(dirname "$p")"; cp -L "$p" "$root$p"; done
}
for p in /bin/sh /usr/bin/coreutils /usr/bin/cat /usr/bin/mkdir /usr/bin/rm /usr/bin/git /usr/bin/python3; do
 mkdir -p "$root$(dirname "$p")"; cp -L "$p" "$root$p"
 case "$p" in */cat|*/mkdir|*/rm) ;; *) copy_libs "$p";; esac
done
# Python standard library only, no user packages or settings.
for p in /usr/lib/python3.6 /usr/lib64/python3.6; do
 if [ -d "$p" ]; then mkdir -p "$root$p"; (cd "$p" && tar --exclude=site-packages --exclude=__pycache__ -cf - .) | (cd "$root$p" && tar -xf -); fi
done
copy_libs "$root/init"
mem=768
if [ -n "${BRC_TEST_AGENT_ROOT:-}" ]; then
 repo=$(CDPATH= cd -- "$BRC_TEST_AGENT_ROOT" && pwd)
 test -f "$repo/packages/agent/dist/dispatcher.js"
 test -d "$repo/node_modules/.pnpm"
 for p in node_modules packages/agent/dist packages/agent/node_modules packages/agent/package.json packages/shared/dist packages/shared/package.json; do
  mkdir -p "$root/brc/$(dirname "$p")"; cp -a "$repo/$p" "$root/brc/$p"
 done
 cp -L /usr/bin/node "$root/usr/bin/node"; copy_libs /usr/bin/node
 cp "$here/agent-test.mjs" "$root/brc-test.mjs"
 mem=4096
fi
(cd "$root" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 > "$scratch/initramfs.gz")
set +e
timeout -k 5 120 "$qemu" -no-user-config -nodefaults -display none -serial stdio -monitor none \
 -nic none -no-reboot -machine pc,accel=kvm:tcg -m "$mem" -smp 2 \
 -kernel "$BRC_TEST_KERNEL" -initrd "$scratch/initramfs.gz" \
 -append 'console=ttyS0 rootfstype=ramfs rdinit=/init panic=-1 oops=panic lsm=landlock,lockdown,yama,bpf quiet' > "$scratch/guest.log" 2>&1
rc=$?
set -e
cat "$scratch/guest.log"
test "$rc" -eq 0
grep -q 'BRC_GUEST_PASS' "$scratch/guest.log"
grep -q 'BRC_GUEST_EXIT 0' "$scratch/guest.log"
