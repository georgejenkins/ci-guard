#!/bin/bash
# Tries Tetragon's process rules on a hosted runner. As root, in the folder lab.
cd "$(dirname "$0")"; mkdir -p /root/lab/none /root/lab/pol /opt/r; cp /bin/bash /opt/r/Runner.Worker
sock=unix:///root/lab/t.sock; python3 gen.py "$(dirname "$PWD")"; P=/root/lab/pol
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN{printf "%.2f", b-a}'; }
start() { # FLAGS
  t=$(now); $TG/bin/tetragon --bpf-lib $TG/lib/tetragon/bpf --tracing-policy-dir /root/lab/none --config-dir /root/lab/none --export-filename /root/lab/ev.json \
    --metrics-server 127.0.0.1:21127 --server-address $sock --health-server-address "" --rb-size-total 16M "$@" > /root/lab/tg.log 2>&1 &
  until $TG/bin/tetra --server-address $sock version > /dev/null 2>&1 && [ -S /root/lab/t.sock ]; do sleep 0.1; done; sleep 1
}
stop() { pkill -x tetragon; while pgrep -x tetragon > /dev/null; do sleep 0.1; done; }
add() { for p in "$@"; do t=$(now); $TG/bin/tetra --server-address $sock tp add $P/$p.yaml 2>&1 | grep -v "^$\|added$" | cut -c1-600; echo "policy $p took $(since $t) s"; done; }
del() { for p in "$@"; do $TG/bin/tetra --server-address $sock tp delete $p | grep -v deleted; done; }
steps() { : > /root/lab/ev.json; su runner -c "rm -rf ~/lab; mkdir ~/lab; cd ~/lab; /opt/r/Runner.Worker $PWD/$1.sh" 2>&1; sleep 1.5; SHOWEXEC=$2 python3 show.py | cut -c1-330; }
echo "::group::interpreters"; start --enable-process-cred; add deny; steps scripts; del deny; echo "::endgroup::"
echo "::group::tools without the rule"; su runner -c "/opt/r/Runner.Worker $PWD/tools.sh"; echo "::endgroup::"
echo "::group::tools with the rule"; add hidden; : > /root/lab/ev.json; su runner -c "/opt/r/Runner.Worker $PWD/tools.sh"; sleep 2
$TG/bin/tetra --server-address $sock tp list | cut -c1-160; python3 show.py | cut -c1-250; stop; echo "::endgroup::"
