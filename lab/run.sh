#!/bin/bash
# Tries Tetragon's process rules on a hosted runner. As root, in the folder lab.
cd "$(dirname "$0")"; mkdir -p /root/lab/none /opt/r; cp /bin/bash /opt/r/Runner.Worker
chmod 755 . ; sock=unix:///root/lab/t.sock
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN{printf "%.2f", b-a}'; }
start() { # FLAGS
  t=$(now); $TG/bin/tetragon --bpf-lib $TG/lib/tetragon/bpf --tracing-policy-dir /root/lab/none --config-dir /root/lab/none --export-filename /root/lab/ev.json \
    --server-address $sock --health-server-address "" --rb-size-total 16M "$@" > /root/lab/tg.log 2>&1 &
  until $TG/bin/tetra --server-address $sock version > /dev/null 2>&1; do sleep 0.1; done
  echo "started in $(since $t) s ($*)"
}
stop() { pkill -x tetragon; while pgrep -x tetragon > /dev/null; do sleep 0.1; done; }
add() { for p in "$@"; do t=$(now); $TG/bin/tetra --server-address $sock tp add pol/$p.yaml 2>&1 | grep -v "^$" | cut -c1-900; echo "policy $p took $(since $t) s"; done; }
del() { for p in "$@"; do $TG/bin/tetra --server-address $sock tp delete $p; done; }
steps() { : > /root/lab/ev.json; su runner -c "rm -rf ~/lab; mkdir ~/lab; cd ~/lab; /opt/r/Runner.Worker $PWD/$1.sh" 2>&1; sleep 1.5; SHOWEXEC=$2 python3 show.py | cut -c1-330; }

echo "::group::system"; uname -r; cat /sys/kernel/security/lsm; echo
grep -E "CONFIG_BPF_LSM|CONFIG_BPF_KPROBE_OVERRIDE|^CONFIG_LSM=|CONFIG_IMA=" /boot/config-$(uname -r)
sysctl kernel.apparmor_restrict_unprivileged_userns user.max_user_namespaces kernel.yama.ptrace_scope
ls -la /usr/local/bin/node; ls -ld /opt/hostedtoolcache; echo "::endgroup::"
echo "::group::load times"; start --enable-process-cred --enable-ancestors base --enable-ancestors kprobe
for p in programs userns mount setuid tools tools-dentry files-lsm creds environ listen hash unusual tree container; do add $p; done
$TG/bin/tetra --server-address $sock tp list | cut -c1-150; del programs userns mount setuid tools tools-dentry files-lsm creds environ listen hash unusual tree container; echo "::endgroup::"
echo "::group::programs"; add programs; steps programs 1; del programs; echo "::endgroup::"
echo "::group::unusual"; add unusual; steps programs; del unusual; echo "::endgroup::"
echo "::group::privileges and files"; add userns mount setuid tools-dentry creds environ listen; steps files; del userns mount setuid tools-dentry creds environ listen; echo "::endgroup::"
echo "::group::lsm"; add files-lsm hash; steps files | tail -40; del files-lsm hash; echo "::endgroup::"
echo "::group::trees and containers"; add tree container; steps trees; del tree container; echo "::endgroup::"; stop
echo "::group::cost"
bench() { su runner -c "python3 $PWD/bench.py '$1'"; }
bench "without Tetragon"; start --enable-ancestors base --enable-ancestors kprobe; bench "Tetragon alone"
add programs; bench "+ programs"; add tools-dentry; bench "+ tools"; add creds; bench "+ credentials"; add userns mount setuid environ listen; bench "+ all"; add hash; bench "+ hashes"; stop; echo "::endgroup::"
echo "::group::a real build"; start --enable-process-cred; : > /root/lab/ev.json
t=$(now); su runner -c "cd $PWD/.. && /opt/r/Runner.Worker $PWD/build.sh" 2>&1 | tail -5; echo "build took $(since $t) s"; sleep 2; python3 programs.py; stop; echo "::endgroup::"
