#!/bin/sh
# Build and exercise BPF only inside a disposable, diskless, networkless VM.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${BRC_TEST_KERNEL:?Set BRC_TEST_KERNEL to a local x86_64 Linux bzImage with BTF and BPF LSM}"
qemu=${BRC_TEST_QEMU:-$(command -v qemu-system-x86_64 || command -v qemu-kvm || printf /usr/libexec/qemu-kvm)}
libbpf=${BRC_TEST_LIBBPF:?Use libbpf >= 1.6, built locally or provided by the development environment}
test -r "$BRC_TEST_KERNEL"
test -x "$qemu"
test -r "$libbpf"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
root=$scratch/root
mkdir -p "$root"
clang -target bpf -mcpu=v3 -O2 -g -Wall -Werror -c "$here/protection.bpf.c" -o "$root/protection.bpf.o"
cc -O2 -Wall -Wextra -Werror "$here/guest-test.c" "$libbpf" -lelf -lz -o "$root/init"
cc -O2 -Wall -Wextra -Werror "$here/controller-cli.c" "$libbpf" -lelf -lz -o "$root/brc-controller"
cc -O2 -Wall -Wextra -Werror "$here/protection-broker.c" -o "$root/brc-broker"
copy_libs(){
 ldd "$1" | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' |
 while IFS= read -r p; do mkdir -p "$root$(dirname "$p")"; cp -L "$p" "$root$p"; done
}
# Use actual system binaries and their runtime libraries. Rocky may ship
# coreutils dispatch wrappers; Ubuntu ships separate executable files.
for p in /bin/sh /usr/bin/cat /usr/bin/mkdir /usr/bin/rm /usr/bin/git /usr/bin/python3 /usr/bin/flock; do
 test -x "$p"
 mkdir -p "$root$(dirname "$p")"; cp -L "$p" "$root$p"
 if file -Lb "$p" | grep -q 'ELF'; then copy_libs "$p"; fi
done
if [ -x /usr/bin/coreutils ]; then
 cp -L /usr/bin/coreutils "$root/usr/bin/coreutils"; copy_libs /usr/bin/coreutils
fi
# Preserve the interpreter's own stdlib paths, not the runner's user packages.
# Include extension-module runtime dependencies without copying user settings.
/usr/bin/python3 -c 'import sysconfig; print("\n".join(dict.fromkeys([sysconfig.get_path("stdlib"),sysconfig.get_path("platstdlib")])))' |
 while IFS= read -r p; do
  test -d "$p"; mkdir -p "$root$p"
  (cd "$p" && tar --exclude=site-packages --exclude=dist-packages --exclude=__pycache__ -cf - .) | (cd "$root$p" && tar -xf -)
  find "$p/lib-dynload" -type f -name '*.so' 2>/dev/null | while IFS= read -r f; do copy_libs "$f"; done
 done
copy_libs "$root/init"
copy_libs "$root/brc-controller"
copy_libs "$root/brc-broker"
mem=768
if [ -n "${BRC_TEST_AGENT_ROOT:-}" ]; then
 repo=$(CDPATH= cd -- "$BRC_TEST_AGENT_ROOT" && pwd)
 test -f "$repo/packages/agent/dist/dispatcher.js"
 test -d "$repo/node_modules/.pnpm"
 for p in node_modules packages/agent/dist packages/agent/node_modules packages/agent/package.json packages/shared/dist packages/shared/package.json packages/relay/dist packages/relay/node_modules packages/relay/package.json; do
  mkdir -p "$root/brc/$(dirname "$p")"; cp -a "$repo/$p" "$root/brc/$p"
 done
 native_root="$root/brc/packages/agent/native/file-protection/linux"
 mkdir -p "$native_root"
 for module in broker-session.mjs policy-transition.mjs policy-compiler.mjs mount-boundaries.mjs; do cp "$here/$module" "$native_root/$module"; done
 node_bin=$(command -v node); cp -L "$node_bin" "$root/usr/bin/node"; copy_libs "$node_bin"
 cp "$here/agent-test.mjs" "$root/brc-test.mjs"
 cp "$here/launch-agent-test.mjs" "$root/brc-launch-agent-test.mjs"
 cp "$here/live-control-test.mjs" "$root/brc-live-control-test.mjs"
 cp "$here/worker-rpc.mjs" "$root/brc-worker-rpc.mjs"
 cp "$here/broker-client-test.mjs" "$root/brc-broker-client-test.mjs"
 cp "$here/broker-session.mjs" "$root/brc-broker-session.mjs"
 cp "$here/policy-transition.mjs" "$root/policy-transition.mjs"
 cp "$here/policy-plan.mjs" "$root/brc-policy-plan.mjs"
 cp "$here/policy-compiler.mjs" "$root/policy-compiler.mjs"
 cp "$here/mount-boundaries.mjs" "$root/mount-boundaries.mjs"
 cp "$here/mount-boundary-guest.mjs" "$root/brc-mount-boundary-test.mjs"
 mkdir -p "$root/brc/bin"
 cp "$root/brc-controller" "$root/brc-broker" "$root/protection.bpf.o" "$root/brc/bin/"
 cp "$here/managed-service.py" "$root/brc-managed-service.py"
 cp "$here/managed-service-guest.py" "$root/brc-managed-service-guest.py"
 mem=4096
fi
(cd "$root" && find . -print0 | cpio --null -o -H newc --owner=0:0 --quiet | gzip -1 > "$scratch/initramfs.gz")
set +e
timeout -k 5 "${BRC_GUEST_TIMEOUT:-240}" "$qemu" -no-user-config -nodefaults -display none -serial stdio -monitor none \
 -nic none -no-reboot -machine pc,accel=kvm:tcg -m "$mem" -smp 2 \
 -kernel "$BRC_TEST_KERNEL" -initrd "$scratch/initramfs.gz" \
 -append 'console=ttyS0 rootfstype=ramfs rdinit=/init panic=-1 oops=panic lsm=landlock,lockdown,yama,bpf quiet' > "$scratch/guest.log" 2>&1
rc=$?
set -e
cat "$scratch/guest.log"
test "$rc" -eq 0
grep -q 'BRC_GENERATION_LIFECYCLE_COMPLETE' "$scratch/guest.log"
grep -q 'BRC_PINNED_POLICY_RECOVERY_COMPLETE' "$scratch/guest.log"
grep -q 'BRC_FILE_BENCHMARK' "$scratch/guest.log"
grep -q 'BRC_GUEST_PASS' "$scratch/guest.log"
grep -q 'BRC_CONTROL_AUDIT_ROTATION_PASS' "$scratch/guest.log"
grep -q 'BRC_SCM_RIGHTS_RECEIVE_TESTED' "$scratch/guest.log"
grep -q 'BRC_SPECIAL_IO_TESTED' "$scratch/guest.log"
grep -q 'BRC_IO_URING_TESTED' "$scratch/guest.log"
grep -q 'BRC_DYNAMIC_REGULAR_ALIAS_TRACKING_PASS' "$scratch/guest.log"
if [ -n "${BRC_TEST_AGENT_ROOT:-}" ]; then
 grep -q 'BRC_GUEST_WEB_POLICY_SAVED 8' "$scratch/guest.log"
 grep -q 'BRC_DRAFT_POLICY_COMPILED' "$scratch/guest.log"
 grep -q 'BRC_MOUNT_BOUNDARY_PASS bound' "$scratch/guest.log"
 grep -q 'BRC_MOUNT_BOUNDARY_PASS unbound' "$scratch/guest.log"
 grep -q 'BRC_COMPILER_NAMESPACE_CHANGE_REJECTED' "$scratch/guest.log"
 grep -q 'BRC_DRAFT_POLICY_LOADED' "$scratch/guest.log"
 grep -q 'BRC_GENERATION_PLANS_COMPILED' "$scratch/guest.log"
 grep -q 'BRC_ATOMIC_GENERATION_REPLACEMENT_COMPLETE' "$scratch/guest.log"
 grep -q 'BRC_SERIALIZED_CONTROLLER_CRASH_RECOVERY_COMPLETE' "$scratch/guest.log"
 grep -q 'BRC_EXACT_POLICY_MANIFEST_VERIFIED' "$scratch/guest.log"
 grep -q 'BRC_STANDALONE_ENGINE_LIFECYCLE_PASS' "$scratch/guest.log"
 grep -q 'BRC_KERNEL_ACCESS_AUDIT_PASS' "$scratch/guest.log"
 grep -q 'BRC_CONTINUOUS_HEALTH_SUPERVISION_PASS' "$scratch/guest.log"
 grep -q 'BRC_DRAIN_SUPERVISOR_COMPLETION_PASS' "$scratch/guest.log"
 grep -q 'BRC_LIVE_WEB_GENERATION_SWITCH_PASS' "$scratch/guest.log"
 grep -q 'BRC_SERIALIZED_LIVE_ADMISSION_PASS' "$scratch/guest.log"
 grep -q 'BRC_PRIVILEGED_BROKER_REAL_AGENT_PASS' "$scratch/guest.log"
 grep -q 'BRC_NONROOT_BROKER_WEB_RESTART_PASS' "$scratch/guest.log"
 grep -q 'BRC_NATIVE_CLI_POLICY_RESTART_AND_FAIL_CLOSED_PASS' "$scratch/guest.log"
 grep -q 'BRC_NATIVE_CLI_CANCEL_PROPAGATED_PASS' "$scratch/guest.log"
 grep -q 'BRC_CENTRAL_NATIVE_AUDIT_SNAPSHOT_PASS' "$scratch/guest.log"
 grep -q 'BRC_BROKER_ENDURANCE_PASS' "$scratch/guest.log"
 grep -q 'BRC_BROKER_FRESH_PROVISION_PASS' "$scratch/guest.log"
 grep -q 'BRC_PRIVILEGED_BROKER_PEER_AND_CLEANUP_PASS' "$scratch/guest.log"
 grep -q 'BRC_BROKER_CRASH_RESTART_PASS' "$scratch/guest.log"
 grep -q 'BRC_MANAGED_SERVICE_READY_RESTART_AUDIT_PASS' "$scratch/guest.log"
 grep -q 'BRC_MANAGED_AUDIT_ARCHIVE_PASS' "$scratch/guest.log"
 grep -q 'BRC_MANAGED_FRESH_ENGINE_PERSISTENCE_PASS' "$scratch/guest.log"
 grep -q 'BRC_OWNER_IDENTITY_RETIREMENT_PASS' "$scratch/guest.log"
 grep -q 'BRC_BULK_100K_GENERATION_AND_CONCURRENCY_PASS' "$scratch/guest.log"
 grep -q 'BRC_WORKER_PRIVATE_MOUNT_NAMESPACE_PASS' "$scratch/guest.log"
 grep -q 'BRC_NATIVE_WORKER_LAUNCH_COMPLETE' "$scratch/guest.log"
 grep -q 'BRC_NATIVE_LAUNCH_DISPATCHER_PASS' "$scratch/guest.log"
 grep -q 'BRC_NATIVE_AGENT_PASS 13' "$scratch/guest.log"
fi
grep -q 'BRC_GUEST_EXIT 0' "$scratch/guest.log"
